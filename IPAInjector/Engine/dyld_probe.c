//
//  dyld_probe.c
//  IPAInjector
//
//  【诊断专用】真机探测 dlopen 地址定位链路：
//   task_info(TASK_DYLD_INFO) -> all_image_infos -> 找 libSystem
//   -> 解析 load commands 找 LC_DYLD_EXPORTS_TRIE -> 换算运行时地址
//   -> 遍历 export trie 查 _dlopen -> 得到绝对地址
//
//  每一步数据都填进 DyldProbeResult，由 Swift 自检页显示，便于诊断。
//

#include "dyld_probe.h"

#include <mach/mach.h>
#include <mach-o/dyld_images.h>
#include <mach-o/loader.h>
#include <dlfcn.h>
#include <string.h>
#include <stdio.h>

#define LC_DYLD_EXPORTS_TRIE_LOCAL (0x33U | LC_REQ_DYLD)  // 0x80000033
#define LC_DYLD_INFO_ONLY_LOCAL    (0x22U | LC_REQ_DYLD)  // 0x80000022

static uint64_t rd_uleb(const uint8_t **pp) {
    uint64_t r = 0; int sh = 0;
    for (;;) {
        uint8_t b = *(*pp)++;
        r |= (uint64_t)(b & 0x7f) << sh;
        if (!(b & 0x80)) break;
        sh += 7;
        if (sh > 63) break;
    }
    return r;
}

// 在 export trie 里按名字查符号，返回相对 image base 的 offset（0=没找到）
static uint64_t trie_lookup(const uint8_t *trie, const char *want) {
    const uint8_t *node = trie;
    const char *p = want;
    for (int guard = 0; guard < 1024; guard++) {
        const uint8_t *q = node;
        uint64_t termSize = rd_uleb(&q);
        if (termSize) {
            // terminal payload: flags(ULEB) + value(ULEB) + 按 flag 的额外字段
            const uint8_t *tp = q;
            uint64_t flags = rd_uleb(&tp);
            uint64_t value = rd_uleb(&tp);
            // 若到了完整名字，取 value 作为 offset
            if (*p == 0) {
                // REEXPORT(0x08): value 是 ordinal，需另查；这里只处理 regular/absolute
                if (!(flags & 0x08)) return value;
                return 0;
            }
        }
        uint8_t kids = *q++;
        if (kids > 64) return 0;  // 防御：异常节点
        uint8_t hit = 0;
        for (uint8_t i = 0; i < kids; i++) {
            const uint8_t *edge = q;
            while (*q && (q - trie) < 4 * 1024 * 1024) q++;  // 防越界
            q++;  // 跳过 NUL
            uint64_t off = rd_uleb(&q);
            const uint8_t *e = edge;
            const char *np = p;
            while (*e && *np && *e == *np) { e++; np++; }
            if (*e == 0) {           // 该 edge 完整匹配当前前缀
                if (off == 0) return 0;
                node = trie + off;
                p = np;
                hit = 1;
                break;
            }
        }
        if (!hit) return 0;
    }
    return 0;
}

DyldProbeResult dp_run_probe(void) {
    DyldProbeResult r;
    memset(&r, 0, sizeof(r));
    r.step = 1;

    // ---- 步骤1: task_info 拿 dyld info ----
    struct task_dyld_info di;
    memset(&di, 0, sizeof(di));
    mach_msg_type_number_t cnt = TASK_DYLD_INFO_COUNT;
    kern_return_t kr = task_info(mach_task_self(), TASK_DYLD_INFO,
                                 (task_info_t)&di, &cnt);
    r.kr = (int)kr;
    if (kr != KERN_SUCCESS) {
        snprintf(r.msg, sizeof(r.msg), "task_info 失败 kr=%d", (int)kr);
        return r;
    }
    r.step = 2;
    r.allInfoAddr = (uint64_t)di.all_image_info_addr;
    if (!di.all_image_info_addr) {
        snprintf(r.msg, sizeof(r.msg), "all_image_info_addr 为空");
        return r;
    }

    const struct dyld_all_image_infos *infos =
        (const struct dyld_all_image_infos *)di.all_image_info_addr;
    r.imageCount = infos->infoArrayCount;
    const struct dyld_image_info *arr =
        (const struct dyld_image_info *)infos->infoArray;
    if (!arr || infos->infoArrayCount == 0) {
        snprintf(r.msg, sizeof(r.msg), "infoArray 为空 count=%u", infos->infoArrayCount);
        return r;
    }

    // ---- 步骤3: 找 libSystem.B.dylib ----
    r.step = 3;
    uint64_t libbase = 0;
    const struct mach_header_64 *mh = NULL;
    for (uint32_t i = 0; i < infos->infoArrayCount; i++) {
        const char *path = arr[i].imageFilePath;
        if (!path) continue;
        // libSystem 可能是 libsystem_c.dylib / libSystem.B.dylib，取任一
        if (strstr(path, "libsystem_c.dylib") || strstr(path, "libSystem.B.dylib") ||
            strstr(path, "libdyld.dylib")) {
            libbase = (uint64_t)arr[i].imageLoadAddress;
            mh = (const struct mach_header_64 *)libbase;
            break;
        }
    }
    if (!libbase || !mh) {
        snprintf(r.msg, sizeof(r.msg), "未找到 libSystem/libdyld，count=%u", infos->infoArrayCount);
        return r;
    }
    r.libsysBase = libbase;

    // ---- 步骤4: 解析 load commands，找 LC_DYLD_EXPORTS_TRIE + __LINKEDIT ----
    r.step = 4;
    if (mh->magic != MH_MAGIC_64) {
        snprintf(r.msg, sizeof(r.msg), "libSystem 非 64位 Mach-O magic=0x%x", mh->magic);
        return r;
    }
    uint32_t ncmds = mh->ncmds;
    const uint8_t *p = (const uint8_t *)mh + sizeof(struct mach_header_64);
    uint32_t exportOff = 0, exportSize = 0;
    uint64_t linkeditVMAddr = 0, linkeditFileOff = 0;
    int haveExport = 0, haveLinkedit = 0;
    for (uint32_t i = 0; i < ncmds; i++) {
        const struct load_command *lc = (const struct load_command *)p;
        uint32_t cmdsize = lc->cmdsize;
        if (cmdsize < 8) break;
        uint32_t cmd = lc->cmd & ~LC_REQ_DYLD;
        if (cmd == 0x33) {  // LC_DYLD_EXPORTS_TRIE
            const struct linkedit_data_command *ld = (const struct linkedit_data_command *)p;
            exportOff = ld->dataoff;
            exportSize = ld->datasize;
            haveExport = 1;
        } else if (cmd == 0x22) {  // LC_DYLD_INFO(_ONLY)
            const struct dyld_info_command *di2 = (const struct dyld_info_command *)p;
            exportOff = di2->export_off;
            exportSize = di2->export_size;
            haveExport = 1;
        } else if (lc->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *seg = (const struct segment_command_64 *)p;
            if (strncmp(seg->segname, "__LINKEDIT", 10) == 0) {
                linkeditVMAddr = seg->vmaddr;
                linkeditFileOff = seg->fileoff;
                haveLinkedit = 1;
            }
        }
        p += cmdsize;
    }
    r.exportsCmdOff = exportOff;
    r.exportsCmdSize = exportSize;
    if (!haveExport) {
        snprintf(r.msg, sizeof(r.msg), "未找到 LC_DYLD_EXPORTS_TRIE / LC_DYLD_INFO");
        return r;
    }

    // ---- 步骤5: 换算 trie 运行时地址 ----
    r.step = 5;
    // exportOff 是 __LINKEDIT 内的文件偏移，运行时地址 =
    //   基址 + linkeditVMAddr + (exportOff - linkeditFileOff)
    uint64_t trieAddr = 0;
    if (haveLinkedit && exportOff >= linkeditFileOff) {
        trieAddr = libbase + linkeditVMAddr + (exportOff - linkeditFileOff);
    } else {
        // 兜底：直接 基址+offset（某些情况 exportOff 已是 vm 偏移）
        trieAddr = libbase + exportOff;
    }
    r.trieRuntimeAddr = trieAddr;
    // 读 trie 头 16 字节，分两个 u64（避免 Swift 桥接 C 数组为元组的问题）
    const uint8_t *th = (const uint8_t *)trieAddr;
    uint64_t lo = 0, hi = 0;
    for (int i = 0; i < 8; i++) {
        lo |= (uint64_t)th[i] << (8 * i);
        hi |= (uint64_t)th[8 + i] << (8 * i);
    }
    r.trieHeadLo = lo;
    r.trieHeadHi = hi;

    // ---- 步骤6: 查 _dlopen ----
    r.step = 6;
    uint64_t symoff = trie_lookup((const uint8_t *)trieAddr, "_dlopen");
    r.dlopenOffset = symoff;
    if (!symoff) {
        snprintf(r.msg, sizeof(r.msg), "trie 中未查到 _dlopen（可能地址换算或 trie 格式问题）");
        return r;
    }
    r.dlopenAddr = libbase + symoff;
    snprintf(r.msg, sizeof(r.msg), "成功：dlopen @ 0x%llx", (unsigned long long)r.dlopenAddr);

    // 额外验证：真调一次 dlopen(NULL, RTLD_NOW) 看地址是否可跳转
    void *h = dlopen(NULL, RTLD_NOW);
    snprintf(r.msg, sizeof(r.msg), "成功：dlopen@0x%llx, 自测句柄=%p",
             (unsigned long long)r.dlopenAddr, h);
    return r;
}

//
//  dyld_probe.c
//  IPAInjector
//
//  【诊断专用】真机探测 dlopen 地址定位链路。
//  ★ 所有内存读取走 vm_read_overwrite 安全读取，地址错不崩。
//  v2.9 修正：
//   - trie 地址换算改为 libbase + (exportOff - __TEXT.fileoff)
//     （共享缓存里 vmaddr 是绝对地址，不能再加 libbase）
//   - LC_DYLD_INFO 的 export_off/size 偏移改为 +40/+44
//   - trie 遍历读 terminal 后正确跳过 payload
//   - 增加 dlsym(RTLD_DEFAULT,"dlopen") 对照地址
//

#include "dyld_probe.h"

#include <mach/mach.h>
#include <mach/vm_map.h>
#include <mach-o/dyld_images.h>
#include <mach-o/loader.h>
#include <dlfcn.h>
#include <string.h>
#include <stdio.h>

#define LC_REQ_DYLD_LOCAL 0x80000000u

// trie dump 的全局快照（dp_run_probe 时填充）
static char g_trie_dump_hex[256] = {0};

// 安全读取
static int safe_read(uint64_t addr, void *buf, size_t len) {
    if (!addr) return 0;
    vm_size_t out = 0;
    kern_return_t kr = vm_read_overwrite(mach_task_self(),
                                         (vm_address_t)addr, (vm_size_t)len,
                                         (vm_address_t)buf, &out);
    return (kr == KERN_SUCCESS && out == len);
}
static int safe_u8(uint64_t addr, uint8_t *out) { return safe_read(addr, out, 1); }
static int safe_uleb(uint64_t addr, uint64_t *value, uint64_t *next) {
    uint64_t r = 0; int sh = 0; uint64_t cur = addr;
    for (int i = 0; i < 10; i++) {
        uint8_t b;
        if (!safe_u8(cur, &b)) return 0;
        r |= (uint64_t)(b & 0x7f) << sh;
        cur++;
        if (!(b & 0x80)) break;
        sh += 7;
    }
    *value = r; *next = cur;
    return 1;
}
static int safe_cstr(uint64_t addr, char *out, size_t maxLen, uint64_t *next) {
    size_t i = 0;
    for (; i < maxLen; i++) {
        uint8_t b;
        if (!safe_u8(addr + i, &b)) return 0;
        out[i] = (char)b;
        if (b == 0) break;
    }
    if (i >= maxLen) return 0;
    *next = addr + i + 1;
    return 1;
}

// export trie 查找符号（安全读取）
// 返回相对 image base 的 offset；0=没找到
static uint64_t trie_lookup_safe(uint64_t trieBase, const char *want) {
    uint64_t node = trieBase;
    size_t wantLen = strlen(want);
    size_t p = 0;

    for (int guard = 0; guard < 2048; guard++) {
        uint64_t q, termSize;
        if (!safe_uleb(node, &termSize, &q)) return 0;

        if (termSize) {
            uint64_t flags, value, t = q;
            if (!safe_uleb(t, &flags, &t)) return 0;
            if (!safe_uleb(t, &value, &t)) return 0;
            if (p == wantLen) {
                // regular(kind=0) 或 absolute(kind=2) 才返回 value
                uint64_t kind = flags & 0x03;
                if (kind == 0 || kind == 2) return value;
                return 0;  // REEXPORT / thread-local 不在此处理
            }
            // ★ 修正：跳过 terminal payload（termSize 字节）到 child count
            q = q + termSize;
        }

        uint8_t kids;
        if (!safe_u8(q, &kids)) return 0;
        q++;
        if (kids > 64) return 0;

        uint8_t hit = 0;
        for (uint8_t i = 0; i < kids; i++) {
            char edge[256];
            uint64_t afterEdge;
            if (!safe_cstr(q, edge, sizeof(edge), &afterEdge)) return 0;
            uint64_t childOff, afterOff;
            if (!safe_uleb(afterEdge, &childOff, &afterOff)) return 0;

            size_t eLen = strlen(edge);
            size_t k = 0;
            while (k < eLen && (p + k) < wantLen && edge[k] == want[p + k]) k++;
            if (k == eLen) {
                if (childOff == 0) return 0;
                node = trieBase + childOff;
                p += eLen;
                hit = 1;
                break;
            }
        }
        if (!hit) return 0;
        if (p == wantLen) {
            uint64_t ts, tmp, flags, value;
            if (!safe_uleb(node, &ts, &tmp)) return 0;
            if (ts) {
                if (!safe_uleb(tmp, &flags, &tmp)) return 0;
                if (!safe_uleb(tmp, &value, &tmp)) return 0;
                uint64_t kind = flags & 0x03;
                if (kind == 0 || kind == 2) return value;
            }
            return 0;
        }
    }
    return 0;
}

DyldProbeResult dp_run_probe(void) {
    DyldProbeResult r;
    memset(&r, 0, sizeof(r));
    r.step = 1;

    // 对照地址：系统 API 直接拿 dlopen（真值）
    r.selfDlopenAddr = (uint64_t)(void *)dlsym(RTLD_DEFAULT, "dlopen");

    // 步骤1: task_info
    struct task_dyld_info di;
    memset(&di, 0, sizeof(di));
    mach_msg_type_number_t cnt = TASK_DYLD_INFO_COUNT;
    kern_return_t kr = task_info(mach_task_self(), TASK_DYLD_INFO,
                                 (task_info_t)&di, &cnt);
    r.kr = (int)kr;
    if (kr != KERN_SUCCESS) { snprintf(r.msg, sizeof(r.msg), "task_info 失败"); return r; }

    r.step = 2;
    r.allInfoAddr = (uint64_t)di.all_image_info_addr;
    if (!di.all_image_info_addr) { snprintf(r.msg, sizeof(r.msg), "all_info 空"); return r; }

    uint32_t version, count;
    uint64_t infoArray;
    uint64_t h = r.allInfoAddr;
    if (!safe_read(h, &version, 4) || !safe_read(h + 4, &count, 4) ||
        !safe_read(h + 8, &infoArray, 8)) {
        snprintf(r.msg, sizeof(r.msg), "读 all_image 头失败"); return r;
    }
    r.imageCount = count;
    if (!infoArray || count == 0 || count > 3000) {
        snprintf(r.msg, sizeof(r.msg), "infoArray 异常 count=%u", count); return r;
    }

    // 步骤3: 找真实 dlopen 所在的 image。
    // 遍历所有 image，取"基址 <= dlopenAddr 且最大"的那个（即 dlopen 所属库的基址）。
    // 这比按名字猜 libSystem/libdyld 更可靠——iOS 上 dlopen 可能在任何库。
    r.step = 3;
    uint64_t libbase = 0;
    uint64_t ownerIdx = 0;
    uint64_t dlsymAddr = r.selfDlopenAddr;
    for (uint32_t i = 0; i < count; i++) {
        uint64_t entry = infoArray + (uint64_t)i * 24;
        uint64_t imgLoad;
        if (!safe_read(entry, &imgLoad, 8)) continue;
        if (imgLoad && imgLoad <= dlsymAddr && imgLoad > libbase) {
            libbase = imgLoad;
            ownerIdx = i;
        }
    }
    r.ownerBase = libbase;
    r.ownerIndex = ownerIdx;
    if (!libbase) { snprintf(r.msg, sizeof(r.msg), "未定位 dlopen 所属 image"); return r; }
    r.libsysBase = libbase;  // 复用字段：现在表示 dlopen 所属库基址

    // 步骤4: 解析 load commands（安全读），记录 __TEXT / __LINKEDIT / exports
    r.step = 4;
    uint32_t magic, ncmds;
    if (!safe_read(libbase, &magic, 4) || !safe_read(libbase + 16, &ncmds, 4)) {
        snprintf(r.msg, sizeof(r.msg), "读 header 失败"); return r;
    }
    if (magic != 0xfeedfacf) { snprintf(r.msg, sizeof(r.msg), "magic 0x%x", magic); return r; }

    uint64_t p = libbase + 32;
    uint32_t exportOff = 0, exportSize = 0;
    uint64_t textVMAddr = 0, textFileOff = 0, linkVMAddr = 0, linkFileOff = 0;
    int haveExport = 0;
    for (uint32_t i = 0; i < ncmds && i < 300; i++) {
        uint32_t cmd, cmdsize;
        if (!safe_read(p, &cmd, 4) || !safe_read(p + 4, &cmdsize, 4)) break;
        if (cmdsize < 8 || cmdsize > 0x10000) break;
        uint32_t bare = cmd & ~LC_REQ_DYLD_LOCAL;
        if (bare == 0x33) {  // LC_DYLD_EXPORTS_TRIE
            uint32_t off, size;
            safe_read(p + 8, &off, 4);
            safe_read(p + 12, &size, 4);
            exportOff = off; exportSize = size; haveExport = 1;
        } else if (bare == 0x22) {  // LC_DYLD_INFO(_ONLY)
            uint32_t off, size;
            safe_read(p + 40, &off, 4);   // ★ export_off 在 +40
            safe_read(p + 44, &size, 4);  // ★ export_size 在 +44
            exportOff = off; exportSize = size; haveExport = 1;
        } else if (cmd == 0x19) {  // LC_SEGMENT_64
            char segname[16];
            uint64_t vmaddr, fileoff;
            if (safe_read(p + 8, segname, 16) && safe_read(p + 24, &vmaddr, 8) &&
                safe_read(p + 40, &fileoff, 8)) {
                segname[15] = 0;
                if (strncmp(segname, "__TEXT", 6) == 0) {
                    textVMAddr = vmaddr; textFileOff = fileoff;
                } else if (strncmp(segname, "__LINKEDIT", 10) == 0) {
                    linkVMAddr = vmaddr; linkFileOff = fileoff;
                }
            }
        }
        p += cmdsize;
    }
    r.textVMAddr = textVMAddr; r.textFileOff = textFileOff;
    r.linkVMAddr = linkVMAddr; r.linkFileOff = linkFileOff;
    r.exportsCmdOff = exportOff; r.exportsCmdSize = exportSize;
    r.ownerTextVM = textVMAddr; r.ownerTextFO = textFileOff;
    r.ownerExpOff = exportOff; r.ownerExpSize = exportSize;
    if (!haveExport) { snprintf(r.msg, sizeof(r.msg), "无 exports 命令 owner=%llu", (unsigned long long)ownerIdx); return r; }
    if (!exportSize || exportSize > 16 * 1024 * 1024) {
        snprintf(r.msg, sizeof(r.msg), "exportSize 异常=%u", exportSize); return r;
    }

    // 步骤5: trie 地址换算
    // libbase 是 __TEXT 运行时基址；exportOff 是相对文件起点偏移。
    // 因为 __TEXT.fileoff 通常 0，且 dyld 把整个 image 连续映射：
    //   trieAddr = libbase + (exportOff - textFileOff)
    r.step = 5;
    uint64_t trieAddr = libbase + (exportOff >= textFileOff ? (exportOff - textFileOff) : exportOff);
    r.trieRuntimeAddr = trieAddr;
    r.ownerTrieAddr = trieAddr;
    uint8_t head[16] = {0};
    safe_read(trieAddr, head, 16);
    uint64_t lo = 0, hi = 0;
    for (int i = 0; i < 8; i++) {
        lo |= (uint64_t)head[i] << (8 * i);
        hi |= (uint64_t)head[8 + i] << (8 * i);
    }
    r.trieHeadLo = lo; r.trieHeadHi = hi;
    // dump trie 根前 64 字节（8×u64，小端）用于诊断 edge 结构
    uint8_t dump[64] = {0};
    safe_read(trieAddr, dump, 64);
    for (int i = 0; i < 8; i++) {
        uint64_t v = 0;
        for (int j = 0; j < 8; j++) v |= (uint64_t)dump[i * 8 + j] << (8 * j);
        r.trieDump[i] = v;
    }
    // 同时生成可读的十六进制+ASCII 快照
    {
        int o = 0;
        for (int i = 0; i < 64; i++) {
            uint8_t b = dump[i];
            o += snprintf(g_trie_dump_hex + o, sizeof(g_trie_dump_hex) - o, "%02x ", b);
            if (o >= (int)sizeof(g_trie_dump_hex) - 4) break;
        }
    }

    // 步骤6: 查 dlopen（export trie 里 C 符号通常无下划线，两种都试）
    r.step = 6;
    uint64_t symoff = trie_lookup_safe(trieAddr, "dlopen");
    if (!symoff) symoff = trie_lookup_safe(trieAddr, "_dlopen");
    r.dlopenOffset = symoff;
    r.ownerSymOff = symoff;
    if (!symoff) {
        snprintf(r.msg, sizeof(r.msg), "trie 未查到 dlopen owner=%llu", (unsigned long long)ownerIdx);
        return r;
    }
    r.dlopenAddr = libbase + symoff;
    snprintf(r.msg, sizeof(r.msg), "成功 owner=%llu", (unsigned long long)ownerIdx);
    return r;
}

const char *dp_trie_dump_hex(void) {
    return g_trie_dump_hex;
}

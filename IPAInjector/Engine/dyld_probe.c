//
//  dyld_probe.c
//  IPAInjector
//
//  【诊断专用】真机探测 dlopen 地址定位链路。
//  ★ 所有内存读取一律走 mach_vm_read_overwrite 安全读取：
//    地址算错时只读到失败状态并返回，绝不裸解引用野指针导致闪退。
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

// 安全读取：成功返回1；任何无效地址返回0，不崩溃
static int safe_read(uint64_t addr, void *buf, size_t len) {
    if (!addr) return 0;
    mach_vm_size_t out = 0;
    kern_return_t kr = mach_vm_read_overwrite(mach_task_self(),
                                              (mach_vm_address_t)addr,
                                              (mach_vm_size_t)len,
                                              (mach_vm_address_t)buf,
                                              &out);
    return (kr == KERN_SUCCESS && out == len);
}

// 安全读 1 字节
static int safe_u8(uint64_t addr, uint8_t *out) {
    return safe_read(addr, out, 1);
}

// 安全读 ULEB128：从 addr 开始读，返回解码值，通过 *next 回传下一个地址
static int safe_uleb(uint64_t addr, uint64_t *value, uint64_t *next) {
    uint64_t r = 0;
    int sh = 0;
    uint64_t cur = addr;
    for (int i = 0; i < 10; i++) {
        uint8_t b;
        if (!safe_u8(cur, &b)) return 0;
        r |= (uint64_t)(b & 0x7f) << sh;
        cur++;
        if (!(b & 0x80)) break;
        sh += 7;
    }
    *value = r;
    *next = cur;
    return 1;
}

// 安全读 C 字符串（最多 maxLen），读不到 NUL 视为失败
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

// 在 export trie 里按名字查符号（全程安全读取），返回相对 image base 的 offset
// trieBase = trie 的运行时地址；want 形如 "_dlopen"
static uint64_t trie_lookup_safe(uint64_t trieBase, const char *want) {
    uint64_t node = trieBase;
    size_t wantLen = strlen(want);
    size_t p = 0;  // want 已匹配字符数

    for (int guard = 0; guard < 1024; guard++) {
        uint64_t q;
        uint64_t termSize;
        if (!safe_uleb(node, &termSize, &q)) return 0;

        if (termSize) {
            uint64_t flags, value, tp;
            if (!safe_uleb(q, &flags, &tp)) return 0;
            if (!safe_uleb(tp, &value, &tp)) return 0;
            if (p == wantLen) {
                if (!(flags & 0x08)) return value;  // 非 REEXPORT
                return 0;
            }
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

            // edge 是否匹配 want 从 p 开始的部分
            size_t eLen = strlen(edge);
            size_t k = 0;
            while (k < eLen && (p + k) < wantLen && edge[k] == want[p + k]) k++;
            if (k == eLen) {  // 完整匹配该 edge
                if (childOff == 0) return 0;
                node = trieBase + childOff;
                p += eLen;
                hit = 1;
                break;
            }
        }
        if (!hit) return 0;
        if (p == wantLen) {
            uint64_t ts, v1, v2, tmp;
            if (!safe_uleb(node, &ts, &tmp)) return 0;
            if (ts) {
                if (!safe_uleb(tmp, &v1, &tmp)) return 0;
                if (!safe_uleb(tmp, &v2, &tmp)) return 0;
                return v2;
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

    // ---- 步骤1: task_info ----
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

    // 安全读 all_image_infos 头（version, count, infoArray）
    uint64_t h = r.allInfoAddr;
    uint32_t version, count;
    uint64_t infoArray;
    if (!safe_read(h, &version, 4) ||
        !safe_read(h + 4, &count, 4) ||
        !safe_read(h + 8, &infoArray, 8)) {
        snprintf(r.msg, sizeof(r.msg), "读 all_image_infos 头失败");
        return r;
    }
    r.imageCount = count;
    if (!infoArray || count == 0 || count > 2000) {
        snprintf(r.msg, sizeof(r.msg), "infoArray 异常 count=%u", count);
        return r;
    }

    // ---- 步骤3: 遍历 image 找 libSystem（安全读每个 entry）----
    r.step = 3;
    uint64_t libbase = 0;
    for (uint32_t i = 0; i < count; i++) {
        uint64_t entry = infoArray + (uint64_t)i * 24;  // dyld_image_info = 3*8
        uint64_t imgLoad, imgPath;
        if (!safe_read(entry, &imgLoad, 8)) continue;
        if (!safe_read(entry + 8, &imgPath, 8)) continue;
        if (!imgPath) continue;
        char path[512];
        uint64_t dummy;
        if (!safe_cstr(imgPath, path, sizeof(path), &dummy)) continue;
        if (strstr(path, "libsystem_c.dylib") || strstr(path, "libSystem.B.dylib") ||
            strstr(path, "libdyld.dylib")) {
            libbase = imgLoad;
            break;
        }
    }
    if (!libbase) {
        snprintf(r.msg, sizeof(r.msg), "未找到 libSystem/libdyld count=%u", count);
        return r;
    }
    r.libsysBase = libbase;

    // ---- 步骤4: 解析 load commands（安全读）----
    r.step = 4;
    // 读 mach_header_64
    uint32_t magic, ncmds;
    if (!safe_read(libbase, &magic, 4) || !safe_read(libbase + 16, &ncmds, 4)) {
        snprintf(r.msg, sizeof(r.msg), "读 libSystem header 失败");
        return r;
    }
    if (magic != 0xfeedfacf) {
        snprintf(r.msg, sizeof(r.msg), "magic 非 64位: 0x%x", magic);
        return r;
    }

    uint64_t p = libbase + 32;  // sizeof(mach_header_64)
    uint32_t exportOff = 0, exportSize = 0;
    uint64_t linkeditVMAddr = 0, linkeditFileOff = 0;
    int haveExport = 0, haveLinkedit = 0;
    for (uint32_t i = 0; i < ncmds && i < 200; i++) {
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
            safe_read(p + 48, &off, 4);   // export_off
            safe_read(p + 52, &size, 4);  // export_size
            exportOff = off; exportSize = size; haveExport = 1;
        } else if (cmd == 0x19) {  // LC_SEGMENT_64
            char segname[16];
            uint64_t vmaddr, fileoff;
            if (safe_read(p + 8, segname, 16) && safe_read(p + 24, &vmaddr, 8) &&
                safe_read(p + 40, &fileoff, 8)) {
                segname[15] = 0;
                if (strncmp(segname, "__LINKEDIT", 10) == 0) {
                    linkeditVMAddr = vmaddr; linkeditFileOff = fileoff; haveLinkedit = 1;
                }
            }
        }
        p += cmdsize;
    }
    r.exportsCmdOff = exportOff;
    r.exportsCmdSize = exportSize;
    if (!haveExport) {
        snprintf(r.msg, sizeof(r.msg), "未找到 exports trie/info 命令");
        return r;
    }

    // ---- 步骤5: 换算 trie 地址（安全验证可读）----
    r.step = 5;
    uint64_t trieAddr = 0;
    if (haveLinkedit && exportOff >= linkeditFileOff) {
        trieAddr = libbase + linkeditVMAddr + (exportOff - linkeditFileOff);
    } else {
        trieAddr = libbase + exportOff;
    }
    r.trieRuntimeAddr = trieAddr;
    // 安全读 trie 头 16 字节（读不到就填 0，不崩）
    uint8_t head[16] = {0};
    safe_read(trieAddr, head, 16);
    uint64_t lo = 0, hi = 0;
    for (int i = 0; i < 8; i++) {
        lo |= (uint64_t)head[i] << (8 * i);
        hi |= (uint64_t)head[8 + i] << (8 * i);
    }
    r.trieHeadLo = lo;
    r.trieHeadHi = hi;

    // ---- 步骤6: 查 _dlopen ----
    r.step = 6;
    uint64_t symoff = trie_lookup_safe(trieAddr, "_dlopen");
    r.dlopenOffset = symoff;
    if (!symoff) {
        snprintf(r.msg, sizeof(r.msg), "trie 未查到 _dlopen");
        return r;
    }
    r.dlopenAddr = libbase + symoff;
    snprintf(r.msg, sizeof(r.msg), "成功 dlopen@0x%llx", (unsigned long long)r.dlopenAddr);
    return r;
}

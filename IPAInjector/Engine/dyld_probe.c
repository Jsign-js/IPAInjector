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
#include <dlfcn.h>  // dlsym, dladdr
#include <string.h>
#include <stdio.h>

#define LC_REQ_DYLD_LOCAL 0x80000000u

// trie dump / 候选结果 的全局快照（dp_run_probe 时填充）
static char g_trie_dump_hex[256] = {0};
static char g_candidates_text[512] = {0};
static char g_dlopen_path[512] = {0};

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
    // dladdr 反查 dlopen 真值所属 image（决定性诊断）
    {
        Dl_info info;
        memset(&info, 0, sizeof(info));
        if (r.selfDlopenAddr && dladdr((void *)r.selfDlopenAddr, &info)) {
            r.dladdrBase = (uint64_t)info.dli_fbase;
            r.dladdrAddr = (uint64_t)info.dli_saddr;
            r.dladdrSize = info.dli_sname ? strlen(info.dli_sname) : 0;
            if (info.dli_fname) {
                strncpy(g_dlopen_path, info.dli_fname, sizeof(g_dlopen_path) - 1);
                g_dlopen_path[sizeof(g_dlopen_path) - 1] = 0;
            }
        }
    }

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
        uint64_t imgLoad, imgPath;
        if (!safe_read(entry, &imgLoad, 8)) continue;
        if (imgLoad && imgLoad <= dlsymAddr && imgLoad > libbase) {
            libbase = imgLoad;
            ownerIdx = i;
        }
        // ★ 路径匹配：找 dli_fname 对应的 image 基址
        if (g_dlopen_path[0] && safe_read(entry + 8, &imgPath, 8) && imgPath) {
            char pbuf[512];
            uint64_t dummy;
            if (safe_cstr(imgPath, pbuf, sizeof(pbuf), &dummy)) {
                // dladdr 给的路径可能与 infoArray 路径后缀一致，比较末尾
                size_t lp = strlen(pbuf), lg = strlen(g_dlopen_path);
                if (lp && lg && strcmp(pbuf, g_dlopen_path) == 0) {
                    r.dlMatchedBase = imgLoad;
                }
            }
        }
    }
    // 计算 offset 并复现验证
    if (r.dlMatchedBase && dlsymAddr >= r.dlMatchedBase) {
        r.dlOffset = dlsymAddr - r.dlMatchedBase;
        r.dlVerifyAddr = r.dlMatchedBase + r.dlOffset;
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

    // 步骤5/6: 共享缓存的地址换算方式有多种可能，一次性全试。
    r.step = 5;
    uint64_t slide = libbase - textVMAddr;
    uint64_t cands[6];
    cands[0] = libbase + (exportOff >= textFileOff ? (exportOff - textFileOff) : exportOff);       // A
    cands[1] = (linkVMAddr + slide) + (exportOff >= linkFileOff ? (exportOff - linkFileOff) : exportOff); // B
    cands[2] = libbase + (exportOff >= linkFileOff ? (exportOff - linkFileOff) : exportOff);        // C
    cands[3] = libbase + exportOff;                                                                  // D
    cands[4] = textVMAddr + slide + (exportOff >= textFileOff ? (exportOff - textFileOff) : exportOff); // E
    cands[5] = (linkVMAddr + slide) + exportOff;                                                     // F

    uint64_t bestOff = 0, bestAddr = 0, bestCand = 0, bestComputed = 0;
    for (int c = 0; c < 6; c++) {
        r.candAddr[c] = cands[c];
        uint64_t off = trie_lookup_safe(cands[c], "dlopen");
        if (!off) off = trie_lookup_safe(cands[c], "_dlopen");
        r.candOff[c] = off;
        if (off) {
            uint64_t computed = libbase + off;
            // 优先选算出来和 dlsym 真值一致的
            if (!bestOff || computed == dlsymAddr) {
                bestOff = off; bestAddr = cands[c]; bestCand = c; bestComputed = computed;
                if (computed == dlsymAddr) break;
            }
        }
    }

    // 记录第一个候选的 dump（诊断用）
    uint8_t dump[64] = {0};
    safe_read(cands[0], dump, 64);
    uint64_t lo = 0, hi = 0;
    for (int i = 0; i < 8; i++) {
        lo |= (uint64_t)dump[i] << (8 * i);
        hi |= (uint64_t)dump[8 + i] << (8 * i);
    }
    r.trieHeadLo = lo; r.trieHeadHi = hi;
    int o = 0;
    for (int i = 0; i < 64; i++) {
        o += snprintf(g_trie_dump_hex + o, sizeof(g_trie_dump_hex) - o, "%02x ", dump[i]);
        if (o >= (int)sizeof(g_trie_dump_hex) - 4) break;
    }

    // ★ 先填充 6 候选结果文本（含每个候选的前8字节 dump），任何情况都显示
    {
        int o = 0;
        for (int c = 0; c < 6; c++) {
            uint8_t h[8] = {0};
            safe_read(r.candAddr[c], h, 8);
            o += snprintf(g_candidates_text + o, sizeof(g_candidates_text) - o,
                          "%c addr=%llx head=%02x%02x%02x%02x off=%llx\n",
                          'A' + c, (unsigned long long)r.candAddr[c],
                          h[0], h[1], h[2], h[3],
                          (unsigned long long)r.candOff[c]);
            if (o >= (int)sizeof(g_candidates_text) - 80) break;
        }
    }

    r.step = 6;
    r.trieRuntimeAddr = bestAddr;
    r.ownerTrieAddr = bestAddr;
    r.dlopenOffset = bestOff;
    r.ownerSymOff = bestOff;
    if (!bestOff) {
        snprintf(r.msg, sizeof(r.msg), "6候选均未查到 dlopen");
        return r;
    }
    r.dlopenAddr = bestComputed;
    snprintf(r.msg, sizeof(r.msg), "候选%c成功 computed=%llx dlsym=%llx %s",
             'A' + bestCand, (unsigned long long)bestComputed, (unsigned long long)dlsymAddr,
             bestComputed == dlsymAddr ? "匹配!" : "不匹配");
    return r;
}

const char *dp_trie_dump_hex(void) {
    return g_trie_dump_hex;
}

const char *dp_candidates_text(void) {
    return g_candidates_text;
}

const char *dp_dlopen_path(void) {
    return g_dlopen_path;
}

// ============================================================
// 【方案B诊断】扫描 GOT / la_symbol_ptr 里是否有 dlopen 真值指针
// ============================================================
static char g_got_scan_text[1024] = {0};

// 检查某地址是否是 dlopen 真值或落在其附近（PAC 签名指针需 strip）
static int ptr_matches_dlopen(uint64_t raw, uint64_t target) {
    if (!raw) return 0;
    // arm64e 指针可能带 PAC / 高位 tag，尝试几种掩码
    if (raw == target) return 1;
    if ((raw & 0x0000000FFFFFFFFFUL) == (target & 0x0000000FFFFFFFFFUL)) return 1;
    // 去 PAC top-byte
    if ((raw & 0x00FFFFFFFFFFFFFFUL) == (target & 0x00FFFFFFFFFFFFFFUL)) return 1;
    return 0;
}

// 在一个 section 里扫描槽位
static int scan_section_for_dlopen(uint64_t secAddr, uint64_t secSize, uint32_t slotSize,
                                   uint64_t target, uint64_t *foundSlot, uint64_t *foundValue) {
    if (!secAddr || !secSize || secSize > 4 * 1024 * 1024) return 0;
    if (slotSize != 8) return 0;
    for (uint64_t off = 0; off + 8 <= secSize; off += 8) {
        uint64_t v = 0;
        if (!safe_read(secAddr + off, &v, 8)) continue;
        if (ptr_matches_dlopen(v, target)) {
            *foundSlot = secAddr + off;
            *foundValue = v;
            return 1;
        }
    }
    return 0;
}

const char *dp_scan_got_dlopen(void) {
    g_got_scan_text[0] = 0;
    int o = 0;
    uint64_t target = (uint64_t)(void *)dlsym(RTLD_DEFAULT, "dlopen");
    o += snprintf(g_got_scan_text + o, sizeof(g_got_scan_text) - o,
                  "dlopen真值=%llx\n", (unsigned long long)target);
    if (!target) { snprintf(g_got_scan_text+o, sizeof(g_got_scan_text)-o, "dlsym失败"); return g_got_scan_text; }

    // 拿 all_image_infos
    struct task_dyld_info di; memset(&di, 0, sizeof(di));
    mach_msg_type_number_t cnt = TASK_DYLD_INFO_COUNT;
    if (task_info(mach_task_self(), TASK_DYLD_INFO, (task_info_t)&di, &cnt) != KERN_SUCCESS) {
        o += snprintf(g_got_scan_text+o, sizeof(g_got_scan_text)-o, "task_info失败");
        return g_got_scan_text;
    }
    uint64_t h = (uint64_t)di.all_image_info_addr;
    uint32_t count = 0; uint64_t infoArray = 0;
    safe_read(h+4, &count, 4); safe_read(h+8, &infoArray, 8);
    if (!infoArray || !count) { o += snprintf(g_got_scan_text+o, sizeof(g_got_scan_text)-o, "infoArray空"); return g_got_scan_text; }

    int totalHits = 0;
    for (uint32_t i = 0; i < count && i < 2000; i++) {
        uint64_t entry = infoArray + (uint64_t)i * 24;
        uint64_t imgLoad, imgPath;
        if (!safe_read(entry, &imgLoad, 8)) continue;
        if (!safe_read(entry+8, &imgPath, 8)) continue;
        if (!imgLoad || !imgPath) continue;
        char path[256]; uint64_t dummy;
        if (!safe_cstr(imgPath, path, sizeof(path), &dummy)) continue;

        // 读 mach header
        uint32_t magic, ncmds;
        if (!safe_read(imgLoad, &magic, 4) || !safe_read(imgLoad+16, &ncmds, 4)) continue;
        if (magic != 0xfeedfacf) continue;
        uint64_t p = imgLoad + 32;
        for (uint32_t c = 0; c < ncmds && c < 300; c++) {
            uint32_t cmd, cmdsize;
            if (!safe_read(p, &cmd, 4) || !safe_read(p+4, &cmdsize, 4)) break;
            if (cmdsize < 8 || cmdsize > 0x10000) break;
            if (cmd == 0x19) {  // LC_SEGMENT_64
                char segname[16]; uint32_t nsects;
                safe_read(p+8, segname, 16); segname[15]=0;
                safe_read(p+64, &nsects, 4);
                if (nsects > 0 && nsects < 200) {
                    uint64_t sect = p + 72;
                    for (uint32_t s = 0; s < nsects; s++) {
                        char sectname[16], segn[16];
                        uint64_t addr, size; uint32_t offset, align, flags;
                        safe_read(sect, sectname, 16); sectname[15]=0;
                        safe_read(sect+16, segn, 16); segn[15]=0;
                        safe_read(sect+32, &addr, 8);
                        safe_read(sect+40, &size, 8);
                        safe_read(sect+48, &offset, 4);
                        safe_read(sect+60, &flags, 4);
                        // 仅扫描指针型 section: __got / __la_symbol_ptr / __const (非 stub)
                        int isPtr = (strcmp(segn,"__DATA_CONST")==0 && strcmp(sectname,"__got")==0)
                                 || (strcmp(segn,"__DATA")==0 && strcmp(sectname,"__la_symbol_ptr")==0)
                                 || (strcmp(segn,"__DATA")==0 && strcmp(sectname,"__got")==0);
                        if (isPtr && addr && size) {
                            uint64_t slot=0, val=0;
                            if (scan_section_for_dlopen(addr, size, 8, target, &slot, &val)) {
                                totalHits++;
                                o += snprintf(g_got_scan_text+o, sizeof(g_got_scan_text)-o,
                                              "HIT#%d img%u %s | %s,%s slot=%llx val=%llx deltaFromImg=%llx\n",
                                              totalHits, i, path, segn, sectname,
                                              (unsigned long long)slot, (unsigned long long)val,
                                              (unsigned long long)(slot - imgLoad));
                                if (o > sizeof(g_got_scan_text) - 200) break;
                            }
                        }
                        sect += 80;  // section_64 size
                    }
                }
            }
            p += cmdsize;
        }
        if (o > sizeof(g_got_scan_text) - 200) break;
    }
    if (totalHits == 0) {
        o += snprintf(g_got_scan_text+o, sizeof(g_got_scan_text)-o,
                      "未找到 dlopen 指针槽位（可能符号未绑定或非GOT引用）");
    } else {
        o += snprintf(g_got_scan_text+o, sizeof(g_got_scan_text)-o, "共 %d 处命中", totalHits);
    }
    return g_got_scan_text;
}

// ============================================================
// 【方案A验证】纯 syscall 调 task_info，验证 MIG 消息格式
// ============================================================
static char g_raw_task_info_text[1024] = {0};

// mach_reply_port: trap -26
static mach_port_t svc_reply_port_local(void) {
    register long x0 asm("x0");
    register long x16 asm("x16") = -26;
    asm volatile("svc #0x80" : "=r"(x0) : "r"(x16) : "memory");
    return (mach_port_t)x0;
}
// mach_msg_trap: trap -31, 7 args (x0-x6)
// 依据 XNU osfmk/mach/syscall_sw.h: kernel_trap(mach_msg_trap,-31,7)
static kern_return_t svc_mach_msg_local(uintptr_t msg, uint32_t opt,
                                        uint32_t ss, uint32_t rs,
                                        mach_port_t rp, int32_t tm,
                                        mach_port_t notify) {
    register uintptr_t x0 asm("x0") = msg;
    register uint32_t x1 asm("x1") = opt;
    register uint32_t x2 asm("x2") = ss;
    register uint32_t x3 asm("x3") = rs;
    register mach_port_t x4 asm("x4") = rp;
    register int32_t x5 asm("x5") = tm;
    register mach_port_t x6 asm("x6") = notify;
    register long x16 asm("x16") = -31;
    asm volatile("svc #0x80" : "+r"(x0) : "r"(x1),"r"(x2),"r"(x3),"r"(x4),"r"(x5),"r"(x6),"r"(x16) : "memory");
    return (kern_return_t)(long)x0;
}

const char *dp_test_raw_task_info(void) {
    g_raw_task_info_text[0] = 0;
    int o = 0;

    // 真值：libc task_info
    struct task_dyld_info di; memset(&di, 0, sizeof(di));
    mach_msg_type_number_t cnt = TASK_DYLD_INFO_COUNT;
    kern_return_t krLibc = task_info(mach_task_self(), TASK_DYLD_INFO, (task_info_t)&di, &cnt);
    uint64_t truth = (uint64_t)di.all_image_info_addr;
    o += snprintf(g_raw_task_info_text + o, sizeof(g_raw_task_info_text) - o,
                  "libc: kr=%d addr=%llx\n", (int)krLibc, (unsigned long long)truth);

    // MIG 请求结构（task_info 标准）
    struct {
        mach_msg_header_t Head;
        uint32_t NDR;        // NDR_record: mig_VERS=0,ifVERS=0,reserved=0,encoding=0 => 0
        uint32_t flavor;     // TASK_DYLD_INFO = 20
        uint32_t flavorCnt;  // 1
    } req;
    // MIG 响应结构：head + NDR + task_dyld_info(16 bytes: 2×u64) + count + RetCode
    struct {
        mach_msg_header_t Head;
        uint32_t NDR;
        uint64_t all_image_info_addr;
        uint64_t all_image_info_size;
        int32_t  all_image_info_format;
        uint32_t pad;
        uint32_t outCnt;
        kern_return_t RetCode;
    } rep;

    mach_port_t self = mach_task_self();
    // 试多个 msgh_id 候选
    uint32_t idCandidates[] = {3412, 3413, 3411, 3410, 3414, 3415};
    for (unsigned k = 0; k < sizeof(idCandidates)/sizeof(idCandidates[0]); k++) {
        memset(&req, 0, sizeof(req)); memset(&rep, 0, sizeof(rep));
        mach_port_t reply = svc_reply_port_local();
        req.Head.msgh_bits = MACH_MSGH_BITS(19, 18);  // COPY_SEND, MAKE_SEND_ONCE
        req.Head.msgh_size = sizeof(req);
        req.Head.msgh_remote_port = self;
        req.Head.msgh_local_port = reply;
        req.Head.msgh_id = idCandidates[k];
        req.NDR = 0;
        req.flavor = 20;
        req.flavorCnt = 1;

        // MACH_SEND_MSG|MACH_RCV_MSG|MACH_RCV_TIMEOUT = 0x1|0x2|0x10 = 0x13
        // 用 1000ms 超时，避免万一失败时永久阻塞
        kern_return_t kr = svc_mach_msg_local((uintptr_t)&req.Head, 0x13,
                                              sizeof(req), sizeof(rep), reply, 1000, 0);
        uint64_t got = rep.all_image_info_addr;
        int match = (kr == 0 && got == truth && truth != 0);
        o += snprintf(g_raw_task_info_text + o, sizeof(g_raw_task_info_text) - o,
                      "id=%u kr=%d ret=%d got=%llx %s\n",
                      idCandidates[k], (int)kr, (int)rep.RetCode,
                      (unsigned long long)got, match ? "✅MATCH" : "");
        // 第 1 个候选额外 dump 响应原始 32 字节，便于诊断 MIG body 布局
        if (k == 0) {
            uint8_t *rb = (uint8_t *)&rep;
            o += snprintf(g_raw_task_info_text + o, sizeof(g_raw_task_info_text) - o,
                          "rep[0:32]:");
            for (int z = 0; z < 32; z++)
                o += snprintf(g_raw_task_info_text + o, sizeof(g_raw_task_info_text) - o,
                              " %02x", rb[z]);
            o += snprintf(g_raw_task_info_text + o, sizeof(g_raw_task_info_text) - o, "\n");
        }
        if (o > sizeof(g_raw_task_info_text) - 200) break;
        if (match) break;
    }
    o += snprintf(g_raw_task_info_text + o, sizeof(g_raw_task_info_text) - o,
                  "trueAddr=%llx", (unsigned long long)truth);
    return g_raw_task_info_text;
}

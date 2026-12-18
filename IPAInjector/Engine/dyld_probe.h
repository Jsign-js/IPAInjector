//
//  dyld_probe.h
//  IPAInjector
//
//  【诊断专用】在真机上探测 dlopen 地址定位链路的每一步数据。
//  仅用于验证 iOS 版本兼容性，不参与实际注入流程。
//

#ifndef DYLD_PROBE_H
#define DYLD_PROBE_H

#include <stdint.h>

typedef struct {
    int   step;              // 失败在第几步（1..6），6=全部成功
    int   kr;                // task_info 返回码
    uint64_t imageCount;     // infoArrayCount
    uint64_t allInfoAddr;    // all_image_info_addr
    uint64_t libsysBase;     // libSystem.B.dylib 基址
    uint64_t textVMAddr;     // __TEXT.vmaddr（共享缓存内绝对地址）
    uint64_t textFileOff;    // __TEXT.fileoff（通常 0）
    uint64_t linkVMAddr;     // __LINKEDIT.vmaddr
    uint64_t linkFileOff;    // __LINKEDIT.fileoff
    uint64_t exportsCmdOff;  // LC_DYLD_EXPORTS_TRIE 的 dataoff
    uint64_t exportsCmdSize; // 其 datasize
    uint64_t trieRuntimeAddr;// 计算出的 trie 运行时地址
    uint64_t trieHeadLo;     // trie 头前 8 字节（小端，诊断编码）
    uint64_t trieHeadHi;     // trie 头后 8 字节（小端，诊断编码）
    uint64_t dlopenOffset;   // 查到的 _dlopen 相对偏移
    uint64_t dlopenAddr;     // 最终 dlopen 绝对地址
    uint64_t selfDlopenAddr; // 对照：dlsym(RTLD_DEFAULT,"dlopen") 真实地址
    uint64_t ownerBase;      // 真实 dlopen 所在 image 的基址
    uint64_t ownerIndex;     // 真实 dlopen 所在 image 的序号
    uint64_t ownerTextVM;    // 该 image 的 __TEXT.vmaddr
    uint64_t ownerTextFO;    // 该 image 的 __TEXT.fileoff
    uint64_t ownerExpOff;    // 该 image 的 exports dataoff
    uint64_t ownerExpSize;   // 该 image 的 exports datasize
    uint64_t ownerTrieAddr;  // 该 image 算出的 trie 地址
    uint64_t ownerSymOff;    // 该 image trie 查到的 _dlopen 偏移
    uint64_t trieDump[8];    // trie 根节点前 64 字节（8 个小端 u64，诊断 edge 结构）
    // 6 个候选 trie 地址的解析结果：addr[i]=地址, off[i]=查到的 dlopen 偏移(0=失败)
    uint64_t candAddr[6];
    uint64_t candOff[6];
    // dladdr 反查 dlopen 真值所属 image
    uint64_t dladdrBase;     // dladdr 返回 dli_fbase
    uint64_t dladdrAddr;     // dladdr 返回 dli_saddr（符号实际地址）
    uint64_t dladdrSize;     // dli_sname 长度（辅助）
    uint64_t dlOffset;       // dlopen 相对所属 image 基址的偏移
    uint64_t dlVerifyAddr;   // 用"路径匹配+偏移"复现的地址
    uint64_t dlMatchedBase;  // 路径匹配到的 image 基址
    char     msg[256];       // 可读说明
} DyldProbeResult;

/*
 * 在真机上运行探测。返回填充好的结果结构体。
 * 注意：此为诊断函数，只在自检页手动触发，不影响注入引擎。
 */
DyldProbeResult dp_run_probe(void);

/* 返回上次探测的 trie 根 64 字节十六进制字符串（静态缓冲，勿释放） */
const char *dp_trie_dump_hex(void);

/* 返回 6 个候选 trie 地址的解析结果文本（静态缓冲，勿释放） */
const char *dp_candidates_text(void);

/* 返回上次探测中 dlopen 所属 image 的路径（dli_fname） */
const char *dp_dlopen_path(void);

/* 【方案B诊断】扫描所有 image 的 __got/__la_symbol_ptr，找值等于 dlopen 真值的槽位，
 * 报告位置（image 名/section/偏移）。返回文本（静态缓冲，勿释放）。 */
const char *dp_scan_got_dlopen(void);

/* 【方案A验证】纯 syscall 调 task_info(TASK_DYLD_INFO)，与 libc 版本对照，
 * 验证 PIC 加载器里手写的 MIG 消息是否正确。返回诊断文本。 */
const char *dp_test_raw_task_info(void);

#endif /* DYLD_PROBE_H */

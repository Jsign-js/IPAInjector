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
    uint64_t selfDlopenAddr; // 对照：dlopen(NULL) 自测返回的同名函数地址
    char     msg[256];       // 可读说明
} DyldProbeResult;

/*
 * 在真机上运行探测。返回填充好的结果结构体。
 * 注意：此为诊断函数，只在自检页手动触发，不影响注入引擎。
 */
DyldProbeResult dp_run_probe(void);

#endif /* DYLD_PROBE_H */

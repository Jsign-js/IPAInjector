//
//  macho_engine.h
//  IPAInjector
//
//  Mach-O 二进制处理引擎：load command 注入、install name 改写、签名剥离。
//  纯 C 实现，不依赖任何第三方库。
//

#ifndef MACHO_ENGINE_H
#define MACHO_ENGINE_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#pragma mark - 错误码

typedef enum {
    ME_OK              =  0,
    ME_ERR_NULL        = -1,   // 空指针
    ME_ERR_MAGIC       = -2,   // 不是 64 位 Mach-O
    ME_ERR_FILETYPE    = -3,   // filetype 不符
    ME_ERR_TRUNCATED   = -4,   // 文件被截断
    ME_ERR_NO_SPACE    = -5,   // header padding 不足
    ME_ERR_NOT_FOUND   = -6,   // 找不到目标 load command / 符号
    ME_ERR_FAT         = -7,   // Universal(Fat) 二进制，暂不支持
    ME_ERR_OVERFLOW    = -8,   // 整数溢出
    ME_ERR_INVALID_ARG = -9,   // 参数非法
    ME_ERR_IO          = -10,  // 文件读写错误
    ME_ERR_ALLOC       = -11   // 内存分配失败
} MEResult;

#pragma mark - 注入配置

typedef struct {
    // 注入到主程序的 dylib 加载路径，例如 @"executable_path/Frameworks/Guard.dylib"
    // 注意：不带开头的 @，引擎内部会拼接；如需原样传入请使用 fullLoadPath
    const char *loadPath;

    // 冗余加载命令数量（1~5）。0 表示只注入 1 条。
    // 每条使用不同的路径写法，增加清理工具遗漏概率。
    int redundantCount;

    // 是否使用「伪装系统路径」作为其中一条冗余命令
    int useDisguisedPath;

    // 伪装路径字符串，例如 @"rpath/Frameworks/UIKit.framework/UIKit"
    const char *disguisedPath;

    // 是否植入「入口守卫」shellcode（1=启用，0=关闭）。
    // 原理：篡改 LC_MAIN 入口，启动时用纯 syscall 检查授权 dylib 文件是否存在，
    // 不存在则直接崩溃。全能签移除库不会还原被篡改的入口，守卫因此残留。
    int installGuard;

    // 是否「隐藏」dylib（1=启用，0=关闭）。
    // 原理：主加载命令用 LC_LOAD_WEAK_DYLIB 代替 LC_LOAD_DYLIB。
    // dyld 照常加载 weak 库，但多数签名工具的「移除第三方库」只枚举标准
    // LC_LOAD_DYLIB，从而让该库不出现在移除列表里。
    // 注意：weak 库被移除时 App 本身不崩，防移除依赖入口守卫兜底。
    int hideDylib;
} MEInjectConfig;

#pragma mark - 诊断

typedef struct {
    char    message[512];   // 可读的诊断信息
    int     code;           // MEResult
    uint32_t cmdCountBefore;
    uint32_t cmdCountAfter;
    uint32_t bytesWritten;
} MEDiagnostic;

#pragma mark - API

/**
 * 把 dylib 加载命令注入到主程序 Mach-O。
 *
 * @param buf        可写的 Mach-O 缓冲区（调用方负责 mmap / malloc）
 * @param len        当前有效长度
 * @param cap        缓冲区容量（必须 >= len + 需要的空间）
 * @param config     注入配置
 * @param diag       诊断输出（可传 NULL）
 * @return MEResult
 *
 * 说明：
 *  - 只处理 thin arm64 (MH_MAGIC_64 + CPU_TYPE_ARM64)
 *  - 遇到 Fat/Universal 二进制返回 ME_ERR_FAT
 *  - 写入后调用方应重新计算并写回文件（本函数只改 buffer）
 */
MEResult me_inject_load_commands(uint8_t *buf, size_t len, size_t cap,
                                 const MEInjectConfig *config,
                                 MEDiagnostic *diag);

/**
 * 改写 dylib 的 LC_ID_DYLIB (install name)。
 * 原地覆盖，要求新路径长度 <= 旧字符串可用空间。
 */
MEResult me_rewrite_dylib_id(uint8_t *buf, size_t len,
                             const char *newInstallName,
                             MEDiagnostic *diag);

/**
 * 剥离 Mach-O 的 LC_CODE_SIGNATURE（代码签名）。
 * 签名数据区清零，保持文件大小不变。
 */
MEResult me_strip_code_signature(uint8_t *buf, size_t len,
                                 MEDiagnostic *diag);

/**
 * 植入「入口守卫」：把 ARM64 shellcode 写入 header padding，篡改 LC_MAIN 的
 * entryoff 指向 shellcode，并把 shellcode 末尾的跳转 patch 回原入口。
 *
 * shellcode 启动时会用纯 syscall(open) 检查同目录下授权 dylib 是否存在，
 * 不存在则以 brk #0 触发 SIGTRAP 崩溃；存在则跳回原 main 正常启动。
 *
 * 必须在 me_inject_load_commands 之后调用（需要 dylib 已确定落点同目录）。
 *
 * @param buf            可写 Mach-O 缓冲区
 * @param len            当前有效长度
 * @param cap            缓冲区容量
 * @param dylibFileName  授权 dylib 的文件名（如 "Guard.dylib"，不含路径）
 * @param patchBackOff   shellcode 内占位跳转指令的偏移（字节），供自检读取
 * @param diag           诊断输出
 */
MEResult me_install_guard(uint8_t *buf, size_t len, size_t cap,
                          const char *dylibFileName,
                          uint32_t *patchBackOff,
                          MEDiagnostic *diag);

/**
 * 检查 Mach-O 是否为可处理的 thin arm64 主程序。
 * @return ME_OK 表示可处理
 */
MEResult me_check_executable(const uint8_t *buf, size_t len,
                             MEDiagnostic *diag);

/**
 * 检查是否为合法 dylib。
 */
MEResult me_check_dylib(const uint8_t *buf, size_t len,
                        MEDiagnostic *diag);

/**
 * 把错误码转成中文描述。
 */
const char *me_error_string(MEResult result);

/**
 * 安全读取诊断消息（返回 C 字符串指针，Swift 用 String(cString:) 转换）。
 */
const char *me_diag_message(const MEDiagnostic *diag);

/**
 * 生成默认注入配置（调用方负责释放 loadPath / disguisedPath 指向的内存，
 * 如使用本函数返回的静态字符串则无需释放）。
 */
void me_default_config(MEInjectConfig *config);

#ifdef __cplusplus
}
#endif

#endif /* MACHO_ENGINE_H */

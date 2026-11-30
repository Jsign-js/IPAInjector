//
//  zip_engine.h
//  IPAInjector
//
//  基于系统 libz 的 ZIP 流式读写引擎，零第三方依赖。
//  支持 deflate(8) 与 store(0)，支持 ZIP64 之外的常规 IPA。
//

#ifndef ZIP_ENGINE_H
#define ZIP_ENGINE_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    ZE_OK              =  0,
    ZE_ERR_NULL        = -1,
    ZE_ERR_OPEN        = -2,
    ZE_ERR_INVALID     = -3,   // 非法/损坏的 zip
    ZE_ERR_ZLIB        = -4,
    ZE_ERR_IO          = -5,
    ZE_ERR_MEMORY      = -6,
    ZE_ERR_UNSUPPORTED = -7,   // 不支持的压缩方法 / ZIP64
    ZE_ERR_PATH        = -8    // 路径不安全（zip slip）
} ZEResult;

/**
 * 解压 ZIP 到目标目录（逐条目流式写磁盘，防 OOM）。
 * @param zipPath   zip 文件路径
 * @param destDir   目标目录（会创建）
 * @param errMsg    错误缓冲区（可 NULL）
 * @param errMsgLen 错误缓冲区长度
 */
ZEResult ze_unzip(const char *zipPath, const char *destDir,
                  char *errMsg, size_t errMsgLen);

/**
 * 把目录打包成 ZIP（逐条目流式读磁盘，防 OOM）。
 * @param dirPath         源目录
 * @param zipPath         输出 zip 路径
 * @param compressionLevel 0-9（建议 6）
 */
ZEResult ze_zip_directory(const char *dirPath, const char *zipPath,
                          int compressionLevel,
                          char *errMsg, size_t errMsgLen);

const char *ze_error_string(ZEResult r);

#ifdef __cplusplus
}
#endif

#endif /* ZIP_ENGINE_H */

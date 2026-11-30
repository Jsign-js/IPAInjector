//
//  engine_api.h
//  IPAInjector
//
//  引擎统一入口：Swift 层通过桥接头调用这些函数。
//

#ifndef ENGINE_API_H
#define ENGINE_API_H

#include "macho_engine.h"
#include "zip_engine.h"

/*
 * 一步完成：把加载命令注入到主程序文件。
 * 直接对磁盘文件操作：读取 -> mmap 风格处理 -> 写回。
 *
 * @param executablePath  主程序可执行文件路径
 * @param config          注入配置
 * @param diag            诊断输出
 */
MEResult me_inject_file(const char *executablePath,
                        const MEInjectConfig *config,
                        MEDiagnostic *diag);

/*
 * 一步完成：改写 dylib 的 install name 并剥离签名。
 */
MEResult me_prepare_dylib_file(const char *dylibPath,
                               const char *newInstallName,
                               MEDiagnostic *diag);

#endif /* ENGINE_API_H */

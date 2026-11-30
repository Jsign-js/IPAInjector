//
//  engine_api.c
//  IPAInjector
//
//  文件级统一入口实现。
//

#include "engine_api.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

static void api_set_diag(MEDiagnostic *diag, MEResult code, const char *msg) {
    if (!diag) return;
    diag->code = code;
    if (msg) snprintf(diag->message, sizeof(diag->message), "%s", msg);
    else snprintf(diag->message, sizeof(diag->message), "%s", me_error_string(code));
}

/* 读取整个文件到内存（调用方 free） */
static uint8_t *api_read_file(const char *path, size_t *outLen) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    if (fseeko(f, 0, SEEK_END) != 0) { fclose(f); return NULL; }
    off_t size = ftello(f);
    if (size <= 0) { fclose(f); return NULL; }
    if (fseeko(f, 0, SEEK_SET) != 0) { fclose(f); return NULL; }

    uint8_t *buf = (uint8_t *)malloc((size_t)size + 64 * 1024); /* 预留空间 */
    if (!buf) { fclose(f); return NULL; }
    size_t got = fread(buf, 1, (size_t)size, f);
    fclose(f);
    if (got != (size_t)size) { free(buf); return NULL; }
    *outLen = (size_t)size;
    return buf; /* 容量 = size + 64K，足够注入几条命令 */
}

/* 写回文件 */
static int api_write_file(const char *path, const uint8_t *buf, size_t len) {
    FILE *f = fopen(path, "wb");
    if (!f) return -1;
    size_t written = fwrite(buf, 1, len, f);
    fclose(f);
    return (written == len) ? 0 : -1;
}

MEResult me_inject_file(const char *executablePath,
                        const MEInjectConfig *config,
                        MEDiagnostic *diag) {
    if (!executablePath || !config) {
        api_set_diag(diag, ME_ERR_NULL, NULL);
        return ME_ERR_NULL;
    }

    size_t len = 0;
    uint8_t *buf = api_read_file(executablePath, &len);
    if (!buf) {
        api_set_diag(diag, ME_ERR_IO, "无法读取主程序文件");
        return ME_ERR_IO;
    }

    /* 容量 = 文件长度 + 预留 64K */
    size_t cap = len + 64 * 1024;

    MEResult r = me_inject_load_commands(buf, len, cap, config, diag);
    if (r == ME_OK) {
        /* 剥离签名 */
        MEDiagnostic stripDiag;
        memset(&stripDiag, 0, sizeof(stripDiag));
        me_strip_code_signature(buf, len, &stripDiag);
        /* 注意：剥离签名后 sizeofcmds 变化，但 len 不变，写回 len 字节即可 */

        if (api_write_file(executablePath, buf, len) != 0) {
            api_set_diag(diag, ME_ERR_IO, "写回主程序文件失败");
            r = ME_ERR_IO;
        }
    }

    free(buf);
    return r;
}

MEResult me_prepare_dylib_file(const char *dylibPath,
                               const char *newInstallName,
                               MEDiagnostic *diag) {
    if (!dylibPath || !newInstallName) {
        api_set_diag(diag, ME_ERR_NULL, NULL);
        return ME_ERR_NULL;
    }

    size_t len = 0;
    uint8_t *buf = api_read_file(dylibPath, &len);
    if (!buf) {
        api_set_diag(diag, ME_ERR_IO, "无法读取 dylib 文件");
        return ME_ERR_IO;
    }

    MEResult r = me_rewrite_dylib_id(buf, len, newInstallName, diag);
    if (r == ME_OK) {
        MEDiagnostic stripDiag;
        memset(&stripDiag, 0, sizeof(stripDiag));
        me_strip_code_signature(buf, len, &stripDiag);

        if (api_write_file(dylibPath, buf, len) != 0) {
            api_set_diag(diag, ME_ERR_IO, "写回 dylib 文件失败");
            r = ME_ERR_IO;
        }
    }

    free(buf);
    return r;
}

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

/* ---- Fat/Universal 二进制支持（v2.3）：提取 arm64 thin slice ---- */
#define API_FAT_MAGIC      0xcafebabeU
#define API_FAT_CIGAM      0xbebafecaU
#define API_FAT_MAGIC_64   0xcafebabfU
#define API_FAT_CIGAM_64   0xbfbafecaU
#define API_CPU_TYPE_ARM64 0x0100000cU

static uint32_t api_rd_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  | (uint32_t)p[3];
}
static uint64_t api_rd_be64(const uint8_t *p) {
    return ((uint64_t)api_rd_be32(p) << 32) | api_rd_be32(p + 4);
}
static uint32_t api_rd_le32(const uint8_t *p) {
    return ((uint32_t)p[3] << 24) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[1] << 8)  | (uint32_t)p[0];
}

/*
 * 若 buf 是 Fat/Universal 二进制，分配并返回其中的 arm64 thin slice；
 * 若已是 thin Mach-O，则 *outIsFat=0 并返回原 buf（调用方不要重复 free）。
 * @return ME_OK 成功；其它为错误码。成功且 *outIsFat=1 时，调用方需 free(*outBuf)。
 */
static MEResult api_extract_arm64_slice(const uint8_t *buf, size_t len,
                                         uint8_t **outBuf, size_t *outLen,
                                         int *outIsFat, MEDiagnostic *diag) {
    *outIsFat = 0;
    if (!buf || len < 8) {
        api_set_diag(diag, ME_ERR_TRUNCATED, NULL);
        return ME_ERR_TRUNCATED;
    }
    uint32_t raw = api_rd_le32(buf); /* 文件头 magic 的原始 32 位 */
    int is64 = 0, be = 1;
    if (raw == API_FAT_CIGAM || raw == API_FAT_CIGAM_64) {
        /* 文件按大端存储，CPU 读到的是字节交换值 */
        be = 1;
        is64 = (raw == API_FAT_CIGAM_64);
    } else if (raw == API_FAT_MAGIC || raw == API_FAT_MAGIC_64) {
        /* 文件按小端存储（罕见） */
        be = 0;
        is64 = (raw == API_FAT_MAGIC_64);
    } else {
        return ME_OK; /* 不是 Fat，交给后续 thin 校验 */
    }

    uint32_t nfat = be ? api_rd_be32(buf + 4) : api_rd_le32(buf + 4);
    if (nfat == 0 || nfat > 64) {
        api_set_diag(diag, ME_ERR_TRUNCATED, "Fat 架构数量异常");
        return ME_ERR_TRUNCATED;
    }
    size_t archSize = is64 ? 32 : 20;
    if (8 + (size_t)nfat * archSize > len) {
        api_set_diag(diag, ME_ERR_TRUNCATED, "Fat 头超出文件长度");
        return ME_ERR_TRUNCATED;
    }

    for (uint32_t i = 0; i < nfat; i++) {
        const uint8_t *a = buf + 8 + (size_t)i * archSize;
        uint32_t cputype = be ? api_rd_be32(a) : api_rd_le32(a);
        if (cputype != API_CPU_TYPE_ARM64) continue;

        uint64_t off, size;
        if (is64) {
            off  = be ? api_rd_be64(a + 8)  : ((uint64_t)api_rd_le32(a + 8)  | ((uint64_t)api_rd_le32(a + 12) << 32));
            size = be ? api_rd_be64(a + 16) : ((uint64_t)api_rd_le32(a + 16) | ((uint64_t)api_rd_le32(a + 20) << 32));
        } else {
            off  = be ? api_rd_be32(a + 8)  : api_rd_le32(a + 8);
            size = be ? api_rd_be32(a + 12) : api_rd_le32(a + 12);
        }
        if (off == 0 || size == 0 || off > len || size > len || off + size > len) {
            api_set_diag(diag, ME_ERR_TRUNCATED, "Fat arm64 slice 越界");
            return ME_ERR_TRUNCATED;
        }
        uint8_t *thin = (uint8_t *)malloc((size_t)size + 64 * 1024);
        if (!thin) {
            api_set_diag(diag, ME_ERR_ALLOC, NULL);
            return ME_ERR_ALLOC;
        }
        memcpy(thin, buf + off, (size_t)size);
        *outBuf = thin;
        *outLen = (size_t)size;
        *outIsFat = 1;
        char msg[256];
        snprintf(msg, sizeof(msg), "已从 Universal(Fat) 提取 arm64 切片（偏移 %llu，大小 %llu 字节）",
                 (unsigned long long)off, (unsigned long long)size);
        api_set_diag(diag, ME_OK, msg);
        return ME_OK;
    }
    api_set_diag(diag, ME_ERR_NOT_FOUND, "Fat 二进制中未找到 arm64 架构");
    return ME_ERR_NOT_FOUND;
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
        /* 剥离签名（会 memmove 重排 load commands，必须放在 guard 之前） */
        MEDiagnostic stripDiag;
        memset(&stripDiag, 0, sizeof(stripDiag));
        me_strip_code_signature(buf, len, &stripDiag);

        /* 植入入口守卫：篡改 LC_MAIN，启动时检查授权 dylib 是否存在 */
        if (config->installGuard) {
            /* 从 loadPath 提取 basename 作为守卫检查的文件名 */
            const char *base = config->loadPath;
            const char *slash = strrchr(config->loadPath, '/');
            if (slash) base = slash + 1;
            char nameBuf[128];
            snprintf(nameBuf, sizeof(nameBuf), "%s", base);

            MEDiagnostic guardDiag;
            memset(&guardDiag, 0, sizeof(guardDiag));
            MEResult gr = me_install_guard(buf, len, cap, nameBuf, NULL, &guardDiag);
            if (gr != ME_OK) {
                /* 守卫植入失败不阻断主流程，但把诊断写回供 UI 显示 */
                char msg[600];
                snprintf(msg, sizeof(msg),
                         "加载命令注入成功，但入口守卫植入失败（码 %d）：%s。移除 dylib 将不会触发闪退。",
                         gr, me_diag_message(&guardDiag));
                api_set_diag(diag, gr, msg);
                r = gr;
            }
        }

        /* 注意：所有改动都在 header padding 内，len 不变，写回 len 字节即可 */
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

    /* v2.3：若是 Universal(Fat) dylib，先提取 arm64 thin 切片 */
    uint8_t *thinBuf = NULL;
    size_t thinLen = 0;
    int isFat = 0;
    MEResult fr = api_extract_arm64_slice(buf, len, &thinBuf, &thinLen, &isFat, diag);
    if (fr != ME_OK) {
        free(buf);
        return fr;
    }
    if (isFat) {
        free(buf);
        buf = thinBuf;
        len = thinLen;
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

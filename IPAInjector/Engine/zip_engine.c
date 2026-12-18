//
//  zip_engine.c
//  IPAInjector
//
//  基于系统 libz 的 ZIP 流式读写实现。
//  - 解压：读 central directory，逐条目 inflate 到磁盘
//  - 压缩：逐文件 deflate，使用 data descriptor 支持大文件
//  所有多字节字段手动按小端序列化，避免结构体对齐差异。
//

#include "zip_engine.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <errno.h>
#include <sys/stat.h>
#include <dirent.h>
#include <limits.h>
#include <zlib.h>

#pragma mark - 常量

#define ZE_SIG_LOCAL   0x04034b50U
#define ZE_SIG_CENTRAL 0x02014b50U
#define ZE_SIG_EOCD    0x06054b50U
#define ZE_SIG_DATA_DESC 0x08074b50U

#define ZE_METHOD_STORE   0
#define ZE_METHOD_DEFLATE 8

#define ZE_FLAG_DATA_DESCRIPTOR 0x08U
#define ZE_FLAG_UTF8            0x800U

#define ZE_BUF_SIZE (64 * 1024)

#pragma mark - 小端读写

static uint16_t ze_get_u16(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}
static uint32_t ze_get_u32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static void ze_put_u16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xff); p[1] = (uint8_t)(v >> 8);
}
static void ze_put_u32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xff);
    p[1] = (uint8_t)((v >> 8) & 0xff);
    p[2] = (uint8_t)((v >> 16) & 0xff);
    p[3] = (uint8_t)((v >> 24) & 0xff);
}

static void ze_set_err(char *errMsg, size_t len, ZEResult r, const char *detail) {
    if (!errMsg || len == 0) return;
    if (detail) snprintf(errMsg, len, "%s：%s", ze_error_string(r), detail);
    else snprintf(errMsg, len, "%s", ze_error_string(r));
}

const char *ze_error_string(ZEResult r) {
    switch (r) {
        case ZE_OK:              return "成功";
        case ZE_ERR_NULL:        return "空指针参数";
        case ZE_ERR_OPEN:        return "文件打开失败";
        case ZE_ERR_INVALID:     return "ZIP 文件损坏或格式非法";
        case ZE_ERR_ZLIB:        return "解压缩失败";
        case ZE_ERR_IO:          return "文件读写错误";
        case ZE_ERR_MEMORY:      return "内存分配失败";
        case ZE_ERR_UNSUPPORTED: return "不支持的压缩方式（仅支持 deflate/store）";
        case ZE_ERR_PATH:        return "压缩包含不安全路径";
        default:                 return "未知错误";
    }
}

#pragma mark - 路径工具

/* 确保目录存在 */
static int ze_mkdir_p(const char *path) {
    char tmp[PATH_MAX];
    size_t len = strlen(path);
    if (len == 0 || len >= sizeof(tmp)) return -1;
    memcpy(tmp, path, len + 1);
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(tmp, 0755) != 0 && errno != EEXIST) return -1;
            *p = '/';
        }
    }
    if (mkdir(tmp, 0755) != 0 && errno != EEXIST) return -1;
    return 0;
}

/* 校验 zip 内条目名安全：拒绝绝对路径与 .. */
static int ze_safe_name(const char *name) {
    if (!name || name[0] == '\0') return 0;
    if (name[0] == '/' || name[0] == '\\') return 0;
    if (strstr(name, "..") != NULL) return 0;
    return 1;
}

/* 拼接 destDir + name */
static int ze_join_path(char *out, size_t outLen, const char *dir, const char *name) {
    int n = snprintf(out, outLen, "%s/%s", dir, name);
    return (n > 0 && (size_t)n < outLen) ? 0 : -1;
}

#pragma mark - 解压

typedef struct {
    uint16_t method;
    uint32_t compSize;
    uint32_t uncompSize;
    uint32_t localOffset;
    uint16_t flags;
    char     name[PATH_MAX];
} ze_entry;

/* 查找 EOCD，返回EOCD在文件中的偏移；失败返回 -1 */
static int64_t ze_find_eocd(FILE *f, int64_t fileSize, uint8_t *eocdOut, size_t eocdOutLen) {
    if (fileSize < 22) return -1;
    int64_t searchStart = fileSize - 22;
    if (searchStart > 65535 + 22) searchStart = fileSize - (65535 + 22);
    if (searchStart < 0) searchStart = 0;

    uint8_t buf[1024];
    int64_t pos = fileSize;
    while (pos > searchStart) {
        int64_t chunk = pos - searchStart;
        if (chunk > (int64_t)sizeof(buf)) chunk = sizeof(buf);
        int64_t start = pos - chunk;
        if (fseeko(f, (off_t)start, SEEK_SET) != 0) return -1;
        size_t got = fread(buf, 1, (size_t)chunk, f);
        if (got == 0) return -1;
        for (int64_t i = (int64_t)got - 22; i >= 0; i--) {
            if (ze_get_u32(buf + i) == ZE_SIG_EOCD) {
                size_t copyLen = 22;
                if (eocdOutLen < copyLen) copyLen = eocdOutLen;
                memcpy(eocdOut, buf + i, copyLen);
                return start + i;
            }
        }
        pos = start;
    }
    return -1;
}

/* 流式 inflate 一个条目 */
static ZEResult ze_inflate_entry(FILE *fin, FILE *fout, uint32_t compSize,
                                 uint16_t method, char *errMsg, size_t errMsgLen) {
    if (method == ZE_METHOD_STORE) {
        uint8_t buf[ZE_BUF_SIZE];
        uint32_t remain = compSize;
        while (remain > 0) {
            size_t want = remain > sizeof(buf) ? sizeof(buf) : remain;
            size_t got = fread(buf, 1, want, fin);
            if (got == 0) return ZE_ERR_IO;
            if (fwrite(buf, 1, got, fout) != got) return ZE_ERR_IO;
            remain -= (uint32_t)got;
        }
        return ZE_OK;
    }

    if (method != ZE_METHOD_DEFLATE) return ZE_ERR_UNSUPPORTED;

    z_stream zs;
    memset(&zs, 0, sizeof(zs));
    int zr = inflateInit2(&zs, -15); /* raw deflate */
    if (zr != Z_OK) return ZE_ERR_ZLIB;

    uint8_t in[ZE_BUF_SIZE], out[ZE_BUF_SIZE];
    uint32_t remain = compSize;
    ZEResult result = ZE_OK;

    while (remain > 0) {
        size_t want = remain > sizeof(in) ? sizeof(in) : remain;
        size_t got = fread(in, 1, want, fin);
        if (got == 0) { result = ZE_ERR_IO; break; }
        remain -= (uint32_t)got;

        zs.next_in = in;
        zs.avail_in = (uInt)got;
        while (zs.avail_in > 0) {
            zs.next_out = out;
            zs.avail_out = sizeof(out);
            zr = inflate(&zs, Z_NO_FLUSH);
            size_t produced = sizeof(out) - zs.avail_out;
            if (produced > 0) {
                if (fwrite(out, 1, produced, fout) != produced) {
                    result = ZE_ERR_IO; break;
                }
            }
            if (zr == Z_STREAM_END) break;
            if (zr != Z_OK) {
                ze_set_err(errMsg, errMsgLen, ZE_ERR_ZLIB, zs.msg ? zs.msg : NULL);
                result = ZE_ERR_ZLIB; break;
            }
            if (zs.avail_in == 0 && produced == 0) break; /* 防止死循环 */
        }
        if (result != ZE_OK) break;
    }

    inflateEnd(&zs);
    return result;
}

ZEResult ze_unzip_progress(const char *zipPath, const char *destDir,
                           ZEProgress progress, char *errMsg, size_t errMsgLen) {
    if (!zipPath || !destDir) {
        ze_set_err(errMsg, errMsgLen, ZE_ERR_NULL, NULL);
        return ZE_ERR_NULL;
    }

    FILE *f = fopen(zipPath, "rb");
    if (!f) { ze_set_err(errMsg, errMsgLen, ZE_ERR_OPEN, zipPath); return ZE_ERR_OPEN; }
    if (fseeko(f, 0, SEEK_END) != 0) { fclose(f); return ZE_ERR_IO; }
    int64_t fileSize = ftello(f);

    uint8_t eocd[22];
    int64_t eocdOff = ze_find_eocd(f, fileSize, eocd, sizeof(eocd));
    if (eocdOff < 0) { fclose(f); ze_set_err(errMsg, errMsgLen, ZE_ERR_INVALID, "找不到 EOCD"); return ZE_ERR_INVALID; }

    uint16_t diskNo = ze_get_u16(eocd + 4);
    uint16_t cdDisk = ze_get_u16(eocd + 6);
    uint16_t entriesThisDisk = ze_get_u16(eocd + 8);
    uint16_t entriesTotal = ze_get_u16(eocd + 10);
    uint32_t cdSize = ze_get_u32(eocd + 12);
    uint32_t cdOffset = ze_get_u32(eocd + 16);

    /* 简易 ZIP64 检测：字段为 0xFFFF 时不支持 */
    if (diskNo != 0 || cdDisk != 0 || entriesTotal == 0xFFFF ||
        cdSize == 0xFFFFFFFFU || cdOffset == 0xFFFFFFFFU) {
        fclose(f);
        ze_set_err(errMsg, errMsgLen, ZE_ERR_UNSUPPORTED, "ZIP64 暂不支持");
        return ZE_ERR_UNSUPPORTED;
    }

    if (ze_mkdir_p(destDir) != 0) { fclose(f); ze_set_err(errMsg, errMsgLen, ZE_ERR_IO, "无法创建目标目录"); return ZE_ERR_IO; }

    if (fseeko(f, (off_t)cdOffset, SEEK_SET) != 0) { fclose(f); return ZE_ERR_INVALID; }

    uint8_t *cdBuf = (uint8_t *)malloc(cdSize ? cdSize : 1);
    if (!cdBuf) { fclose(f); ze_set_err(errMsg, errMsgLen, ZE_ERR_MEMORY, NULL); return ZE_ERR_MEMORY; }
    if (fread(cdBuf, 1, cdSize, f) != cdSize) {
        free(cdBuf); fclose(f); ze_set_err(errMsg, errMsgLen, ZE_ERR_INVALID, "central directory 读取失败");
        return ZE_ERR_INVALID;
    }

    /* 先汇总总字节数用于进度 */
    uint64_t totalBytes = 0;
    {
        size_t tp = 0;
        for (uint16_t i = 0; i < entriesTotal; i++) {
            if (tp + 46 > cdSize) break;
            totalBytes += ze_get_u32(cdBuf + tp + 24); /* uncompSize */
            uint16_t nl = ze_get_u16(cdBuf + tp + 28);
            uint16_t el = ze_get_u16(cdBuf + tp + 30);
            uint16_t cl = ze_get_u16(cdBuf + tp + 32);
            tp += 46 + (size_t)nl + el + cl;
        }
    }
    uint64_t doneBytes = 0;
    if (progress) progress(0, totalBytes);

    size_t pos = 0;
    for (uint16_t i = 0; i < entriesTotal; i++) {
        if (pos + 46 > cdSize || ze_get_u32(cdBuf + pos) != ZE_SIG_CENTRAL) {
            free(cdBuf); fclose(f); ze_set_err(errMsg, errMsgLen, ZE_ERR_INVALID, "central directory 条目损坏");
            return ZE_ERR_INVALID;
        }
        ze_entry e;
        memset(&e, 0, sizeof(e));
        e.flags       = ze_get_u16(cdBuf + pos + 8);
        e.method      = ze_get_u16(cdBuf + pos + 10);
        e.compSize    = ze_get_u32(cdBuf + pos + 20);
        e.uncompSize  = ze_get_u32(cdBuf + pos + 24);
        uint16_t nameLen  = ze_get_u16(cdBuf + pos + 28);
        uint16_t extraLen = ze_get_u16(cdBuf + pos + 30);
        uint16_t commentLen = ze_get_u16(cdBuf + pos + 32);
        e.localOffset = ze_get_u32(cdBuf + pos + 42);

        if (pos + 46 + nameLen > cdSize) { free(cdBuf); fclose(f); return ZE_ERR_INVALID; }
        const char *rawName = (const char *)(cdBuf + pos + 46);
        if (nameLen >= sizeof(e.name)) { free(cdBuf); fclose(f); ze_set_err(errMsg, errMsgLen, ZE_ERR_INVALID, "文件名过长"); return ZE_ERR_INVALID; }
        memcpy(e.name, rawName, nameLen);
        e.name[nameLen] = '\0';

        /* 目录条目：以 / 结尾 */
        int isDir = (nameLen > 0 && e.name[nameLen - 1] == '/');

        if (!ze_safe_name(e.name)) {
            free(cdBuf); fclose(f); ze_set_err(errMsg, errMsgLen, ZE_ERR_PATH, e.name);
            return ZE_ERR_PATH;
        }

        char outPath[PATH_MAX];
        if (ze_join_path(outPath, sizeof(outPath), destDir, e.name) != 0) {
            free(cdBuf); fclose(f); ze_set_err(errMsg, errMsgLen, ZE_ERR_PATH, e.name);
            return ZE_ERR_PATH;
        }

        if (isDir) {
            ze_mkdir_p(outPath);
        } else {
            char parent[PATH_MAX];
            memcpy(parent, outPath, sizeof(parent));
            char *slash = strrchr(parent, '/');
            if (slash) { *slash = '\0'; ze_mkdir_p(parent); }

            if (fseeko(f, (off_t)e.localOffset, SEEK_SET) != 0) { free(cdBuf); fclose(f); return ZE_ERR_INVALID; }
            uint8_t lh[30];
            if (fread(lh, 1, 30, f) != 30 || ze_get_u32(lh) != ZE_SIG_LOCAL) {
                free(cdBuf); fclose(f); ze_set_err(errMsg, errMsgLen, ZE_ERR_INVALID, "local header 损坏");
                return ZE_ERR_INVALID;
            }
            uint16_t lhNameLen = ze_get_u16(lh + 26);
            uint16_t lhExtraLen = ze_get_u16(lh + 28);
            if (fseeko(f, (off_t)lhNameLen + lhExtraLen, SEEK_CUR) != 0) { free(cdBuf); fclose(f); return ZE_ERR_IO; }

            FILE *fout = fopen(outPath, "wb");
            if (!fout) { free(cdBuf); fclose(f); ze_set_err(errMsg, errMsgLen, ZE_ERR_OPEN, outPath); return ZE_ERR_OPEN; }
            ZEResult zr = ze_inflate_entry(f, fout, e.compSize, e.method, errMsg, errMsgLen);
            fclose(fout);
            if (zr != ZE_OK) { free(cdBuf); fclose(f); return zr; }

            /* 可执行文件添加执行位（Payload 下 .app 内的主程序） */
            if (strstr(e.name, ".app/") != NULL && strchr(strrchr(e.name, '/') ? strrchr(e.name, '/') : e.name, '.') == NULL) {
                chmod(outPath, 0755);
            }
        }

        /* 进度：累加本条目解压后的字节数 */
        if (progress) {
            doneBytes += e.uncompSize;
            if (doneBytes > totalBytes) doneBytes = totalBytes;
            progress(doneBytes, totalBytes);
        }

        pos += 46 + nameLen + extraLen + commentLen;
    }

    free(cdBuf);
    fclose(f);
    (void)entriesThisDisk;
    (void)eocdOff;
    return ZE_OK;
}

ZEResult ze_unzip(const char *zipPath, const char *destDir,
                  char *errMsg, size_t errMsgLen) {
    return ze_unzip_progress(zipPath, destDir, NULL, errMsg, errMsgLen);
}

#pragma mark - 压缩

typedef struct {
    char    name[PATH_MAX];  // 相对路径
    off_t   localOffset;
    uint32_t crc32;
    uint32_t compSize;
    uint32_t uncompSize;
    uint16_t method;
} ze_out_entry;

/* 递归收集文件 */
static int ze_collect_files(const char *base, const char *rel,
                            ze_out_entry **arr, int *count, int *cap,
                            char *errMsg, size_t errMsgLen) {
    char dirPath[PATH_MAX];
    if (rel[0] == '\0') snprintf(dirPath, sizeof(dirPath), "%s", base);
    else snprintf(dirPath, sizeof(dirPath), "%s/%s", base, rel);

    DIR *d = opendir(dirPath);
    if (!d) { ze_set_err(errMsg, errMsgLen, ZE_ERR_OPEN, dirPath); return -1; }

    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) continue;
        char childRel[PATH_MAX];
        if (rel[0] == '\0') snprintf(childRel, sizeof(childRel), "%s", ent->d_name);
        else snprintf(childRel, sizeof(childRel), "%s/%s", rel, ent->d_name);

        char full[PATH_MAX];
        snprintf(full, sizeof(full), "%s/%s", base, childRel);

        struct stat st;
        if (lstat(full, &st) != 0) continue;
        if (S_ISDIR(st.st_mode)) {
            if (ze_collect_files(base, childRel, arr, count, cap, errMsg, errMsgLen) != 0) {
                closedir(d); return -1;
            }
        } else if (S_ISREG(st.st_mode)) {
            if (*count >= *cap) {
                *cap = (*cap) * 2;
                ze_out_entry *tmp = (ze_out_entry *)realloc(*arr, sizeof(ze_out_entry) * (size_t)*cap);
                if (!tmp) { closedir(d); ze_set_err(errMsg, errMsgLen, ZE_ERR_MEMORY, NULL); return -1; }
                *arr = tmp;
            }
            ze_out_entry *e = &(*arr)[*count];
            memset(e, 0, sizeof(*e));
            snprintf(e->name, sizeof(e->name), "%s", childRel);
            e->uncompSize = (uint32_t)st.st_size;
            e->method = ZE_METHOD_DEFLATE;
            (*count)++;
        }
    }
    closedir(d);
    return 0;
}

/* 比较函数：保证 Payload/ 目录顺序稳定 */
static int ze_cmp(const void *a, const void *b) {
    const ze_out_entry *ea = (const ze_out_entry *)a;
    const ze_out_entry *eb = (const ze_out_entry *)b;
    return strcmp(ea->name, eb->name);
}

ZEResult ze_zip_directory_progress(const char *dirPath, const char *zipPath,
                                   int compressionLevel, ZEProgress progress,
                                   char *errMsg, size_t errMsgLen) {
    if (!dirPath || !zipPath) { ze_set_err(errMsg, errMsgLen, ZE_ERR_NULL, NULL); return ZE_ERR_NULL; }
    if (compressionLevel < 0) compressionLevel = 0;
    if (compressionLevel > 9) compressionLevel = 9;

    int cap = 64, count = 0;
    ze_out_entry *entries = (ze_out_entry *)malloc(sizeof(ze_out_entry) * (size_t)cap);
    if (!entries) { ze_set_err(errMsg, errMsgLen, ZE_ERR_MEMORY, NULL); return ZE_ERR_MEMORY; }

    if (ze_collect_files(dirPath, "", &entries, &count, &cap, errMsg, errMsgLen) != 0) {
        free(entries); return ZE_ERR_IO;
    }
    qsort(entries, (size_t)count, sizeof(ze_out_entry), ze_cmp);

    /* 汇总待压缩总字节数用于进度（用 uint64 避免 >4GB 溢出） */
    uint64_t totalBytes = 0, doneBytes = 0;
    for (int i = 0; i < count; i++) totalBytes += (uint64_t)entries[i].uncompSize;
    if (progress) progress(0, totalBytes);

    FILE *f = fopen(zipPath, "wb");
    if (!f) { free(entries); ze_set_err(errMsg, errMsgLen, ZE_ERR_OPEN, zipPath); return ZE_ERR_OPEN; }

    uint8_t in[ZE_BUF_SIZE], compBuf[ZE_BUF_SIZE];
    ZEResult result = ZE_OK;

    for (int i = 0; i < count; i++) {
        ze_out_entry *e = &entries[i];
        char full[PATH_MAX];
        snprintf(full, sizeof(full), "%s/%s", dirPath, e->name);

        FILE *fin = fopen(full, "rb");
        if (!fin) { result = ZE_ERR_OPEN; break; }

        off_t localOff = ftello(f);
        e->localOffset = localOff;

        uint16_t nameLen = (uint16_t)strlen(e->name);
        uint8_t lh[30];
        memset(lh, 0, sizeof(lh));
        ze_put_u32(lh, ZE_SIG_LOCAL);
        ze_put_u16(lh + 4, 20);                          // version needed
        ze_put_u16(lh + 6, ZE_FLAG_DATA_DESCRIPTOR | ZE_FLAG_UTF8);
        ze_put_u16(lh + 8, e->method);
        ze_put_u16(lh + 10, 0); ze_put_u16(lh + 12, 0);  // time/date
        ze_put_u32(lh + 14, 0); ze_put_u32(lh + 18, 0);  // crc/csize/usize 由 data descriptor 提供
        ze_put_u16(lh + 26, nameLen);
        ze_put_u16(lh + 28, 0);
        if (fwrite(lh, 1, 30, f) != 30 || fwrite(e->name, 1, nameLen, f) != nameLen) {
            fclose(fin); result = ZE_ERR_IO; break;
        }

        /* 流式 deflate */
        z_stream zs;
        memset(&zs, 0, sizeof(zs));
        if (deflateInit2(&zs, compressionLevel, Z_DEFLATED, -15, 8, Z_DEFAULT_STRATEGY) != Z_OK) {
            fclose(fin); result = ZE_ERR_ZLIB; break;
        }

        uLong crc = crc32(0L, Z_NULL, 0);
        uint32_t compSize = 0, uncompSize = 0;
        int zr;
        do {
            size_t got = fread(in, 1, sizeof(in), fin);
            if (got > 0) {
                crc = crc32(crc, in, (uInt)got);
                uncompSize += (uint32_t)got;
                zs.next_in = in; zs.avail_in = (uInt)got;
                while (zs.avail_in > 0) {
                    zs.next_out = compBuf; zs.avail_out = sizeof(compBuf);
                    zr = deflate(&zs, Z_NO_FLUSH);
                    size_t produced = sizeof(compBuf) - zs.avail_out;
                    if (produced > 0) {
                        if (fwrite(compBuf, 1, produced, f) != produced) {
                            deflateEnd(&zs); fclose(fin); result = ZE_ERR_IO; break;
                        }
                        compSize += (uint32_t)produced;
                    }
                    if (zr != Z_OK) break;
                }
                if (result != ZE_OK) break;
            }
            if (got < sizeof(in)) {
                /* 结束流 */
                zs.next_in = Z_NULL; zs.avail_in = 0;
                do {
                    zs.next_out = compBuf; zs.avail_out = sizeof(compBuf);
                    zr = deflate(&zs, Z_FINISH);
                    size_t produced = sizeof(compBuf) - zs.avail_out;
                    if (produced > 0) {
                        if (fwrite(compBuf, 1, produced, f) != produced) { result = ZE_ERR_IO; break; }
                        compSize += (uint32_t)produced;
                    }
                } while (zr == Z_OK);
                break;
            }
        } while (result == ZE_OK);

        deflateEnd(&zs);
        fclose(fin);
        if (result != ZE_OK) break;

        e->crc32 = (uint32_t)crc;
        e->compSize = compSize;
        e->uncompSize = uncompSize;

        /* data descriptor */
        uint8_t dd[16];
        ze_put_u32(dd, ZE_SIG_DATA_DESC);
        ze_put_u32(dd + 4, e->crc32);
        ze_put_u32(dd + 8, e->compSize);
        ze_put_u32(dd + 12, e->uncompSize);
        if (fwrite(dd, 1, 16, f) != 16) { result = ZE_ERR_IO; break; }

        /* 进度：累加本文件已处理字节 */
        if (progress) {
            doneBytes += (uint64_t)e->uncompSize;
            if (doneBytes > totalBytes) doneBytes = totalBytes;
            progress(doneBytes, totalBytes);
        }
    }

    if (result != ZE_OK) { fclose(f); free(entries); return result; }

    /* central directory */
    off_t cdStart = ftello(f);
    for (int i = 0; i < count; i++) {
        ze_out_entry *e = &entries[i];
        uint16_t nameLen = (uint16_t)strlen(e->name);
        uint8_t cd[46];
        memset(cd, 0, sizeof(cd));
        ze_put_u32(cd, ZE_SIG_CENTRAL);
        ze_put_u16(cd + 4, 20);       // version made by
        ze_put_u16(cd + 6, 20);       // version needed
        ze_put_u16(cd + 8, ZE_FLAG_DATA_DESCRIPTOR | ZE_FLAG_UTF8);
        ze_put_u16(cd + 10, e->method);
        ze_put_u16(cd + 12, 0); ze_put_u16(cd + 14, 0);
        ze_put_u32(cd + 16, e->crc32);
        ze_put_u32(cd + 20, e->compSize);
        ze_put_u32(cd + 24, e->uncompSize);
        ze_put_u16(cd + 28, nameLen);
        ze_put_u16(cd + 30, 0); ze_put_u16(cd + 32, 0);
        ze_put_u16(cd + 34, 0); ze_put_u16(cd + 36, 0);
        ze_put_u32(cd + 38, 0);
        ze_put_u32(cd + 42, (uint32_t)e->localOffset);
        if (fwrite(cd, 1, 46, f) != 46 || fwrite(e->name, 1, nameLen, f) != nameLen) {
            fclose(f); free(entries); ze_set_err(errMsg, errMsgLen, ZE_ERR_IO, NULL); return ZE_ERR_IO;
        }
    }
    off_t cdEnd = ftello(f);
    uint32_t cdSize = (uint32_t)(cdEnd - cdStart);

    /* EOCD */
    uint8_t eocd[22];
    memset(eocd, 0, sizeof(eocd));
    ze_put_u32(eocd, ZE_SIG_EOCD);
    ze_put_u16(eocd + 4, 0); ze_put_u16(eocd + 6, 0);
    ze_put_u16(eocd + 8, (uint16_t)count);
    ze_put_u16(eocd + 10, (uint16_t)count);
    ze_put_u32(eocd + 12, cdSize);
    ze_put_u32(eocd + 16, (uint32_t)cdStart);
    ze_put_u16(eocd + 20, 0);
    if (fwrite(eocd, 1, 22, f) != 22) {
        fclose(f); free(entries); ze_set_err(errMsg, errMsgLen, ZE_ERR_IO, NULL); return ZE_ERR_IO;
    }

    fclose(f);
    free(entries);
    return ZE_OK;
}

ZEResult ze_zip_directory(const char *dirPath, const char *zipPath,
                          int compressionLevel, char *errMsg, size_t errMsgLen) {
    return ze_zip_directory_progress(dirPath, zipPath, compressionLevel, NULL, errMsg, errMsgLen);
}

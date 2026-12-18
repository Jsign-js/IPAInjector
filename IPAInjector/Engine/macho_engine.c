//
//  macho_engine.c
//  IPAInjector
//
//  Mach-O 二进制处理引擎实现。
//

#include "macho_engine.h"

#include <string.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>

#pragma mark - Mach-O 常量（不依赖系统头文件，便于独立编译）

#define MH_MAGIC_64     0xfeedfacfU
#define MH_CIGAM_64     0xcffaedfeU
#define FAT_MAGIC       0xcafebabeU
#define FAT_CIGAM       0xbebafecaU
#define FAT_MAGIC_64    0xcafebabfU
#define FAT_CIGAM_64    0xbfbafecaU

#define CPU_TYPE_ARM64  0x0100000cU

#define MH_EXECUTE      0x2U
#define MH_DYLIB        0x6U

/* load command 类型 */
#define LC_SEGMENT_64       0x19U
#define LC_SYMTAB           0x2U
#define LC_DYSYMTAB         0xbU
#define LC_LOAD_DYLIB       0xcU
#define LC_ID_DYLIB         0xdU
#define LC_LOAD_WEAK_DYLIB  0x18U
/* 标准弱加载命令值：dyld 用 cmd & ~LC_REQ_DYLD 识别，但写入时带 LC_REQ_DYLD 位
 * 才是合法的 LC_LOAD_WEAK_DYLIB（0x80000018），避免工具链误判为未知命令。 */
#define LC_LOAD_WEAK_DYLIB_REQ (LC_LOAD_WEAK_DYLIB | LC_REQ_DYLD)
#define LC_REEXPORT_DYLIB   0x1fU
/* 标准重导出命令值：0x1f | LC_REQ_DYLD = 0x8000001f。
 * dyld 会正常加载该库；多数签名工具的"移除库"只枚举 LC_LOAD_DYLIB /
 * LC_LOAD_WEAK_DYLIB，不枚举 REEXPORT，因此可隐藏。 */
#define LC_REEXPORT_DYLIB_REQ (LC_REEXPORT_DYLIB | LC_REQ_DYLD)
/* v3.9 隐藏命令：LC_LOAD_UPWARD_DYLIB (0x23 | LC_REQ_DYLD = 0x80000023)。
 * 这是第四种、也是语义最特殊的 dylib 加载命令（framework 向上依赖）。
 * 签名工具的"移除库"通常只枚举 LOAD/WEAK/REEXPORT，UPWARD 极少被枚举，
 * 因此列表隐藏概率最高。dyld 对普通可执行文件仍会正常加载其依赖。 */
#define LC_LOAD_UPWARD_DYLIB    0x23U
#define LC_LOAD_UPWARD_DYLIB_REQ (LC_LOAD_UPWARD_DYLIB | LC_REQ_DYLD)
#define LC_RPATH            0x1cU
#define LC_CODE_SIGNATURE   0x1dU
#define LC_MAIN             0x28U

#define LC_REQ_DYLD         0x80000000U

/* 结构体定义（按 64 位对齐） */
typedef struct {
    uint32_t magic;
    int32_t  cputype;
    int32_t  cpusubtype;
    uint32_t filetype;
    uint32_t ncmds;
    uint32_t sizeofcmds;
    uint32_t flags;
    uint32_t reserved;
} me_mach_header_64;

typedef struct {
    uint32_t cmd;
    uint32_t cmdsize;
} me_load_command;

typedef struct {
    uint32_t offset;
} me_lc_str;

typedef struct {
    me_lc_str name;
    uint32_t timestamp;
    uint32_t current_version;
    uint32_t compatibility_version;
} me_dylib;

typedef struct {
    uint32_t cmd;
    uint32_t cmdsize;
    me_dylib  dylib;
} me_dylib_command;

typedef struct {
    uint32_t cmd;
    uint32_t cmdsize;
    uint32_t dataoff;
    uint32_t datasize;
} me_linkedit_data_command;

typedef struct {
    uint64_t segname_offset; /* 占位，实际用不到完整结构 */
} me_segment_dummy;

#define ME_HEADER_SIZE  sizeof(me_mach_header_64)
#define ME_LC_SIZE      sizeof(me_load_command)
#define ME_DYLIB_CMD_BASE sizeof(me_dylib_command)

#pragma mark - 内部工具函数

static uint32_t me_align(uint32_t value, uint32_t alignment) {
    if (alignment == 0) return value;
    return (value + alignment - 1) & ~(alignment - 1);
}

static void me_set_diag(MEDiagnostic *diag, MEResult code, const char *msg) {
    if (!diag) return;
    diag->code = code;
    if (msg) {
        snprintf(diag->message, sizeof(diag->message), "%s", msg);
    } else {
        snprintf(diag->message, sizeof(diag->message), "%s", me_error_string(code));
    }
}

/* 读取小端 uint32（本环境为小端，直接 memcpy 即可；这里显式处理更稳妥） */
static uint32_t me_read_u32(const uint8_t *p) {
    uint32_t v;
    memcpy(&v, p, sizeof(v));
    return v;
}

static void me_write_u32(uint8_t *p, uint32_t v) {
    memcpy(p, &v, sizeof(v));
}

/* 判断 host 是否大端；iOS/arm64 恒为小端，保留此函数便于移植 */
static int me_host_is_little_endian(void) {
    uint16_t x = 1;
    return *((uint8_t *)&x) == 1;
}

/* 如果 host 是大端而 Mach-O 是小端，需要字节交换；iOS 不会发生 */
static uint32_t me_le32(uint32_t v) {
    if (me_host_is_little_endian()) return v;
    return ((v & 0xffU) << 24) | ((v & 0xff00U) << 8) |
           ((v >> 8) & 0xff00U) | ((v >> 24) & 0xffU);
}

#pragma mark - 错误描述

const char *me_error_string(MEResult result) {
    switch (result) {
        case ME_OK:              return "成功";
        case ME_ERR_NULL:        return "空指针参数";
        case ME_ERR_MAGIC:       return "不是有效的 64 位 Mach-O 文件";
        case ME_ERR_FILETYPE:    return "Mach-O filetype 不匹配";
        case ME_ERR_TRUNCATED:   return "Mach-O 文件被截断或结构损坏";
        case ME_ERR_NO_SPACE:    return "Header 与第一段数据之间空间不足，无法注入加载命令";
        case ME_ERR_NOT_FOUND:   return "未找到目标 load command";
        case ME_ERR_FAT:         return "Universal(Fat) 二进制暂不支持，请提供 thin arm64 主程序";
        case ME_ERR_OVERFLOW:    return "整数溢出，文件结构异常";
        case ME_ERR_INVALID_ARG: return "参数非法";
        case ME_ERR_IO:          return "文件读写错误";
        case ME_ERR_ALLOC:       return "内存分配失败";
        default:                 return "未知错误";
    }
}

const char *me_diag_message(const MEDiagnostic *diag) {
    if (!diag) return "";
    return diag->message;
}

void me_default_config(MEInjectConfig *config) {
    if (!config) return;
    memset(config, 0, sizeof(*config));
    config->loadPath = "@executable_path/Guard.dylib";
    config->redundantCount = 1;
    config->useDisguisedPath = 0;
    config->disguisedPath = "@rpath/Frameworks/UIKit.framework/UIKit";
    config->installGuard = 1;
    config->hideDylib = 0;  /* 默认不隐藏，走标准 LC_LOAD_DYLIB */
}

#pragma mark - 校验

MEResult me_check_executable(const uint8_t *buf, size_t len, MEDiagnostic *diag) {
    if (!buf) {
        me_set_diag(diag, ME_ERR_NULL, NULL);
        return ME_ERR_NULL;
    }
    if (len < ME_HEADER_SIZE) {
        me_set_diag(diag, ME_ERR_TRUNCATED, NULL);
        return ME_ERR_TRUNCATED;
    }

    uint32_t magic = me_le32(me_read_u32(buf));

    /* Fat 二进制检测 */
    if (magic == FAT_MAGIC || magic == FAT_CIGAM ||
        magic == FAT_MAGIC_64 || magic == FAT_CIGAM_64) {
        me_set_diag(diag, ME_ERR_FAT, NULL);
        return ME_ERR_FAT;
    }

    if (magic != MH_MAGIC_64 && magic != MH_CIGAM_64) {
        me_set_diag(diag, ME_ERR_MAGIC, NULL);
        return ME_ERR_MAGIC;
    }

    me_mach_header_64 mh;
    memcpy(&mh, buf, ME_HEADER_SIZE);
    mh.magic = me_le32(mh.magic);
    mh.cputype = (int32_t)me_le32((uint32_t)mh.cputype);
    mh.filetype = me_le32(mh.filetype);

    if ((uint32_t)mh.cputype != CPU_TYPE_ARM64) {
        me_set_diag(diag, ME_ERR_FILETYPE, "仅支持 arm64 架构");
        return ME_ERR_FILETYPE;
    }
    if (mh.filetype != MH_EXECUTE) {
        me_set_diag(diag, ME_ERR_FILETYPE, "目标不是可执行文件（MH_EXECUTE）");
        return ME_ERR_FILETYPE;
    }

    /* 校验 load commands 区域完整性 */
    uint64_t lcEnd = (uint64_t)ME_HEADER_SIZE + me_le32(mh.sizeofcmds);
    if (lcEnd > len) {
        me_set_diag(diag, ME_ERR_TRUNCATED, "load commands 区域超出文件长度");
        return ME_ERR_TRUNCATED;
    }

    me_set_diag(diag, ME_OK, "校验通过：thin arm64 可执行文件");
    return ME_OK;
}

MEResult me_check_dylib(const uint8_t *buf, size_t len, MEDiagnostic *diag) {
    if (!buf) {
        me_set_diag(diag, ME_ERR_NULL, NULL);
        return ME_ERR_NULL;
    }
    if (len < ME_HEADER_SIZE) {
        me_set_diag(diag, ME_ERR_TRUNCATED, NULL);
        return ME_ERR_TRUNCATED;
    }

    uint32_t magic = me_le32(me_read_u32(buf));
    if (magic == FAT_MAGIC || magic == FAT_CIGAM ||
        magic == FAT_MAGIC_64 || magic == FAT_CIGAM_64) {
        me_set_diag(diag, ME_ERR_FAT, NULL);
        return ME_ERR_FAT;
    }
    if (magic != MH_MAGIC_64 && magic != MH_CIGAM_64) {
        me_set_diag(diag, ME_ERR_MAGIC, NULL);
        return ME_ERR_MAGIC;
    }

    me_mach_header_64 mh;
    memcpy(&mh, buf, ME_HEADER_SIZE);
    mh.filetype = me_le32(mh.filetype);
    if (mh.filetype != MH_DYLIB) {
        me_set_diag(diag, ME_ERR_FILETYPE, "目标不是 dylib（MH_DYLIB）");
        return ME_ERR_FILETYPE;
    }

    me_set_diag(diag, ME_OK, "校验通过：64 位 dylib");
    return ME_OK;
}

#pragma mark - 查找第一段数据偏移

/*
 * 找到 load commands 之后第一段实际数据的文件偏移。
 * 做法：遍历 load commands，找 LC_SEGMENT_64 中最小的 fileoff（>0），
 * 或 __TEXT 段中第一个 section 的 offset。
 * 这样可确定 header padding 的安全上界。
 */
static uint32_t me_find_first_data_offset(const uint8_t *buf, size_t len) {
    me_mach_header_64 mh;
    memcpy(&mh, buf, ME_HEADER_SIZE);
    uint32_t ncmds = me_le32(mh.ncmds);

    uint64_t minOffset = (uint64_t)len; /* 默认到文件末尾 */
    uint8_t *p = (uint8_t *)buf + ME_HEADER_SIZE;

    /* segment_command_64 结构 */
    typedef struct {
        uint32_t cmd;
        uint32_t cmdsize;
        char     segname[16];
        uint64_t vmaddr;
        uint64_t vmsize;
        uint64_t fileoff;
        uint64_t filesize;
        int32_t  maxprot;
        int32_t  initprot;
        uint32_t nsects;
        uint32_t flags;
    } me_segment_command_64;

    /* section_64 结构 */
    typedef struct {
        char     sectname[16];
        char     segname[16];
        uint64_t addr;
        uint64_t size;
        uint32_t offset;
        uint32_t align;
        uint32_t reloff;
        uint32_t nreloc;
        uint32_t flags;
        uint32_t reserved1;
        uint32_t reserved2;
        uint32_t reserved3;
    } me_section_64;

    for (uint32_t i = 0; i < ncmds; i++) {
        if ((uint8_t *)p + ME_LC_SIZE > buf + len) break;
        me_load_command lc;
        memcpy(&lc, p, ME_LC_SIZE);
        lc.cmd = me_le32(lc.cmd);
        lc.cmdsize = me_le32(lc.cmdsize);
        if (lc.cmdsize < ME_LC_SIZE || (uint8_t *)p + lc.cmdsize > buf + len) break;

        if (lc.cmd == LC_SEGMENT_64 && lc.cmdsize >= sizeof(me_segment_command_64)) {
            me_segment_command_64 seg;
            memcpy(&seg, p, sizeof(seg));
            seg.fileoff = me_le32((uint32_t)seg.fileoff); /* 低 32 位，arm64 文件通常 < 4GB */
            uint64_t fo = seg.fileoff;
            if (fo > 0 && fo < minOffset) {
                minOffset = fo;
            }

            /* 遍历 section，取最小 offset */
            uint8_t *sectPtr = p + sizeof(me_segment_command_64);
            uint32_t nsects = me_le32(seg.nsects);
            for (uint32_t j = 0; j < nsects; j++) {
                if (sectPtr + sizeof(me_section_64) > p + lc.cmdsize) break;
                me_section_64 s;
                memcpy(&s, sectPtr, sizeof(s));
                uint32_t so = me_le32(s.offset);
                /* 只考虑有实际文件数据的 section（非 zerofill） */
                if (so > 0 && so < minOffset) {
                    minOffset = so;
                }
                sectPtr += sizeof(me_section_64);
            }
        }
        p += lc.cmdsize;
    }

    return (uint32_t)minOffset;
}

#pragma mark - load command 注入

/*
 * 构造一条 dylib_command，写入到 dst。
 * 返回命令大小（8 字节对齐）。
 */
static uint32_t me_write_dylib_command(uint8_t *dst, uint32_t cmdType,
                                       const char *path, uint32_t version,
                                       uint32_t compat) {
    size_t pathLen = strlen(path);
    uint32_t rawSize = (uint32_t)(ME_DYLIB_CMD_BASE + pathLen + 1); /* +1 for '\0' */
    uint32_t cmdSize = me_align(rawSize, 8);

    memset(dst, 0, cmdSize);

    me_dylib_command dc;
    memset(&dc, 0, sizeof(dc));
    dc.cmd = me_le32(cmdType);
    dc.cmdsize = me_le32(cmdSize);
    dc.dylib.name.offset = me_le32((uint32_t)ME_DYLIB_CMD_BASE);
    dc.dylib.timestamp = me_le32(2); /* 固定时间戳，等价 1970-01-02 */
    dc.dylib.current_version = me_le32(version);
    dc.dylib.compatibility_version = me_le32(compat);

    memcpy(dst, &dc, ME_DYLIB_CMD_BASE);
    memcpy(dst + ME_DYLIB_CMD_BASE, path, pathLen);
    dst[ME_DYLIB_CMD_BASE + pathLen] = '\0';

    return cmdSize;
}

MEResult me_inject_load_commands(uint8_t *buf, size_t len, size_t cap,
                                 const MEInjectConfig *config,
                                 MEDiagnostic *diag) {
    if (!buf || !config) {
        me_set_diag(diag, ME_ERR_NULL, NULL);
        return ME_ERR_NULL;
    }
    if (!config->loadPath || strlen(config->loadPath) == 0) {
        me_set_diag(diag, ME_ERR_INVALID_ARG, "加载路径为空");
        return ME_ERR_INVALID_ARG;
    }

    MEResult r = me_check_executable(buf, len, diag);
    if (r != ME_OK) return r;

    if (diag) {
        me_mach_header_64 *mh0 = (me_mach_header_64 *)buf;
        diag->cmdCountBefore = me_le32(mh0->ncmds);
        diag->cmdCountAfter = 0;
        diag->bytesWritten = 0;
    }

    int count = config->redundantCount;
    if (count < 1) count = 1;
    if (count > 5) count = 5;

    /* 计算所有命令总大小 */
    uint32_t totalSize = 0;
    uint32_t *sizes = (uint32_t *)malloc(sizeof(uint32_t) * (size_t)count);
    if (!sizes) {
        me_set_diag(diag, ME_ERR_ALLOC, "内存分配失败");
        return ME_ERR_ALLOC;
    }

    for (int i = 0; i < count; i++) {
        const char *path = config->loadPath;
        if (i == count - 1 && config->useDisguisedPath && config->disguisedPath) {
            path = config->disguisedPath;
        }
        size_t pathLen = strlen(path);
        uint32_t rawSize = (uint32_t)(ME_DYLIB_CMD_BASE + pathLen + 1);
        sizes[i] = me_align(rawSize, 8);
        totalSize += sizes[i];
    }

    /* 找到插入点：所有 load commands 的末尾 */
    me_mach_header_64 mh;
    memcpy(&mh, buf, ME_HEADER_SIZE);
    uint32_t ncmds = me_le32(mh.ncmds);
    uint32_t sizeofcmds = me_le32(mh.sizeofcmds);

    uint8_t *insertPoint = (uint8_t *)buf + ME_HEADER_SIZE + sizeofcmds;

    /* 找到第一段数据偏移，作为空间上界 */
    uint32_t firstDataOffset = me_find_first_data_offset(buf, len);

    /* 校验空间：插入点 + 新命令总大小 必须 <= 第一段数据偏移 */
    uint64_t insertOffset = (uint64_t)insertPoint - (uint64_t)buf;
    if (insertOffset + totalSize > firstDataOffset) {
        free(sizes);
        char msg[256];
        snprintf(msg, sizeof(msg),
                 "Header padding 不足：需要 %u 字节，可用 %u 字节（第一段数据偏移 %u）",
                 totalSize, (uint32_t)(firstDataOffset - insertOffset), firstDataOffset);
        me_set_diag(diag, ME_ERR_NO_SPACE, msg);
        return ME_ERR_NO_SPACE;
    }

    /* 校验容量 */
    if (cap < len + totalSize) {
        free(sizes);
        me_set_diag(diag, ME_ERR_NO_SPACE, "缓冲区容量不足，请扩容后重试");
        return ME_ERR_NO_SPACE;
    }

    /*
     * 注入策略：
     * 因为写入点在 load commands 末尾（padding 区），这段区域通常是零填充，
     * 直接在 insertPoint 顺序写入各条命令即可，不会覆盖任何有效数据。
     * 注意：写入前该区域应为 0，若非 0 说明 padding 判断有误——但 firstDataOffset
     * 检查已保证安全。
     */
    uint8_t *w = insertPoint;
    for (int i = 0; i < count; i++) {
        /* 命令类型：
         * - 默认：标准 LC_LOAD_DYLIB（0xc）。
         * - 「隐藏」开启：全部改用 LC_LOAD_UPWARD_DYLIB（0x80000023）。
         *   v3.9：LOAD/WEAK/REEXPORT 三种已被全能签全部枚举，改用语义最特殊的
         *   UPWARD（framework 向上依赖），签名工具的移除列表极少枚举它。
         *   dyld 对普通可执行文件仍会正常加载；若实测启动异常则回退 REEXPORT。
         *   库被移除不会崩，防移除由入口守卫兜底。 */
        const char *path = config->loadPath;
        uint32_t cmdType = config->hideDylib ? LC_LOAD_UPWARD_DYLIB_REQ : LC_LOAD_DYLIB;

        if (i == count - 1 && config->useDisguisedPath && config->disguisedPath) {
            path = config->disguisedPath;
        }

        char adjusted[512];
        if (strlen(path) >= sizeof(adjusted)) {
            free(sizes);
            me_set_diag(diag, ME_ERR_INVALID_ARG, "加载路径过长");
            return ME_ERR_INVALID_ARG;
        }
        snprintf(adjusted, sizeof(adjusted), "%s", path);

        uint32_t written = me_write_dylib_command(w, cmdType, adjusted,
                                                  0x10000, 0x10000);
        if (written != sizes[i]) {
            /* 实际写入大小与预估不符（理论上不会），以实际为准 */
            sizes[i] = written;
        }
        w += written;
    }

    /* 更新 header */
    uint32_t newNcmds = ncmds + (uint32_t)count;
    uint32_t newSizeofcmds = sizeofcmds + totalSize;

    me_write_u32((uint8_t *)buf + offsetof(me_mach_header_64, ncmds), newNcmds);
    me_write_u32((uint8_t *)buf + offsetof(me_mach_header_64, sizeofcmds), newSizeofcmds);

    if (diag) {
        diag->cmdCountAfter = newNcmds;
        diag->bytesWritten = totalSize;
        snprintf(diag->message, sizeof(diag->message),
                 "注入成功：新增 %d 条加载命令，共 %u 字节；ncmds %u -> %u",
                 count, totalSize, ncmds, newNcmds);
    }

    free(sizes);
    return ME_OK;
}

#pragma mark - install name 改写

MEResult me_rewrite_dylib_id(uint8_t *buf, size_t len,
                             const char *newInstallName,
                             MEDiagnostic *diag) {
    if (!buf || !newInstallName) {
        me_set_diag(diag, ME_ERR_NULL, NULL);
        return ME_ERR_NULL;
    }

    MEResult r = me_check_dylib(buf, len, diag);
    if (r != ME_OK) return r;

    me_mach_header_64 mh;
    memcpy(&mh, buf, ME_HEADER_SIZE);
    uint32_t ncmds = me_le32(mh.ncmds);

    uint8_t *p = (uint8_t *)buf + ME_HEADER_SIZE;
    for (uint32_t i = 0; i < ncmds; i++) {
        if (p + ME_LC_SIZE > buf + len) {
            me_set_diag(diag, ME_ERR_TRUNCATED, NULL);
            return ME_ERR_TRUNCATED;
        }
        me_load_command lc;
        memcpy(&lc, p, ME_LC_SIZE);
        lc.cmd = me_le32(lc.cmd);
        lc.cmdsize = me_le32(lc.cmdsize);
        if (lc.cmdsize < ME_LC_SIZE || p + lc.cmdsize > buf + len) {
            me_set_diag(diag, ME_ERR_TRUNCATED, NULL);
            return ME_ERR_TRUNCATED;
        }

        if (lc.cmd == LC_ID_DYLIB) {
            if (lc.cmdsize < sizeof(me_dylib_command)) {
                me_set_diag(diag, ME_ERR_TRUNCATED, "LC_ID_DYLIB 结构异常");
                return ME_ERR_TRUNCATED;
            }
            me_dylib_command dc;
            memcpy(&dc, p, sizeof(dc));
            uint32_t off = me_le32(dc.dylib.name.offset);
            if (off >= lc.cmdsize) {
                me_set_diag(diag, ME_ERR_TRUNCATED, "LC_ID_DYLIB name offset 越界");
                return ME_ERR_TRUNCATED;
            }

            char *str = (char *)p + off;
            size_t avail = lc.cmdsize - off;   /* 含尾部对齐填充 */

            /* install name 智能降级：
             * LC_ID_DYLIB 的字符串是原地覆盖，不能加长。若目标名字比可用空间长，
             * 依次降级为 basename、短名 "G"，保证一定能写入。
             * 注意：主程序是按注入的 LC_LOAD_DYLIB 路径定位 dylib 文件的，
             * install name 只是 dylib 自身标识，降级不影响 dyld 加载。 */
            const char *effective = newInstallName;
            size_t need = strlen(effective) + 1;
            if (need > avail) {
                const char *slash = strrchr(newInstallName, '/');
                const char *base = slash ? (slash + 1) : newInstallName;
                size_t baseNeed = strlen(base) + 1;
                if (baseNeed <= avail && baseNeed > 1) {
                    effective = base;
                } else if (avail > 1) {
                    effective = "G";
                } else {
                    char msg[256];
                    snprintf(msg, sizeof(msg),
                             "LC_ID_DYLIB 可用空间仅 %zu 字节，无法写入标识", avail);
                    me_set_diag(diag, ME_ERR_NO_SPACE, msg);
                    return ME_ERR_NO_SPACE;
                }
                need = strlen(effective) + 1;
            }

            memset(str, 0, avail);
            memcpy(str, effective, need);

            char msg[512];
            if (strcmp(effective, newInstallName) == 0) {
                snprintf(msg, sizeof(msg), "install name 已改为 %s", effective);
            } else {
                snprintf(msg, sizeof(msg),
                         "install name 空间不足，已降级为 %s（不影响加载）", effective);
            }
            me_set_diag(diag, ME_OK, msg);
            return ME_OK;
        }
        p += lc.cmdsize;
    }

    me_set_diag(diag, ME_ERR_NOT_FOUND, "dylib 中没有 LC_ID_DYLIB");
    return ME_ERR_NOT_FOUND;
}

#pragma mark - 签名剥离

MEResult me_strip_code_signature(uint8_t *buf, size_t len, MEDiagnostic *diag) {
    if (!buf) {
        me_set_diag(diag, ME_ERR_NULL, NULL);
        return ME_ERR_NULL;
    }
    if (len < ME_HEADER_SIZE) {
        me_set_diag(diag, ME_ERR_TRUNCATED, NULL);
        return ME_ERR_TRUNCATED;
    }

    me_mach_header_64 mh;
    memcpy(&mh, buf, ME_HEADER_SIZE);
    uint32_t ncmds = me_le32(mh.ncmds);
    uint32_t sizeofcmds = me_le32(mh.sizeofcmds);

    uint8_t *p = (uint8_t *)buf + ME_HEADER_SIZE;
    for (uint32_t i = 0; i < ncmds; i++) {
        if (p + ME_LC_SIZE > buf + len) {
            me_set_diag(diag, ME_ERR_TRUNCATED, NULL);
            return ME_ERR_TRUNCATED;
        }
        me_load_command lc;
        memcpy(&lc, p, ME_LC_SIZE);
        lc.cmd = me_le32(lc.cmd);
        lc.cmdsize = me_le32(lc.cmdsize);
        if (lc.cmdsize < ME_LC_SIZE || p + lc.cmdsize > buf + len) {
            me_set_diag(diag, ME_ERR_TRUNCATED, NULL);
            return ME_ERR_TRUNCATED;
        }

        if (lc.cmd == LC_CODE_SIGNATURE) {
            if (lc.cmdsize < sizeof(me_linkedit_data_command)) {
                me_set_diag(diag, ME_ERR_TRUNCATED, "LC_CODE_SIGNATURE 结构异常");
                return ME_ERR_TRUNCATED;
            }
            me_linkedit_data_command ld;
            memcpy(&ld, p, sizeof(ld));
            uint32_t dataoff = me_le32(ld.dataoff);
            uint32_t datasize = me_le32(ld.datasize);

            /* 清零签名数据区，保持文件大小不变 */
            if ((uint64_t)dataoff + datasize <= len) {
                memset(buf + dataoff, 0, datasize);
            }

            /* 从 load command 数组中移除该命令 */
            uint32_t consumed = (uint32_t)(p - buf - ME_HEADER_SIZE) + lc.cmdsize;
            uint32_t tailLen = sizeofcmds - consumed;
            if (tailLen > 0) {
                memmove(p, p + lc.cmdsize, tailLen);
            }

            uint32_t newNcmds = ncmds - 1;
            uint32_t newSizeofcmds = sizeofcmds - lc.cmdsize;
            me_write_u32((uint8_t *)buf + offsetof(me_mach_header_64, ncmds), newNcmds);
            me_write_u32((uint8_t *)buf + offsetof(me_mach_header_64, sizeofcmds), newSizeofcmds);

            char msg[256];
            snprintf(msg, sizeof(msg),
                     "签名已剥离：清零 %u 字节，ncmds %u -> %u",
                     datasize, ncmds, newNcmds);
            me_set_diag(diag, ME_OK, msg);
            return ME_OK;
        }
        p += lc.cmdsize;
    }

    me_set_diag(diag, ME_OK, "文件本身无签名，无需剥离");
    return ME_OK;
}

#pragma mark - 入口守卫（ARM64 shellcode）

/*
 * 位置无关 ARM64 shellcode（clang -target arm64-apple-ios15.0 编译，llvm-objdump 校验）。
 * v1.6：修复 argv[0] 为 /var/... 符号链接路径时 open 返回 ENOENT 的问题——
 *       第一次 open 失败后，检测 /var/ 前缀，插入 /private 变 /private/var/ 再 open。
 *
 * 入口约定（LC_MAIN）：x0=argc, x1=argv, x2=envp, x3=apple（全部 stp 保存、ldp 恢复）。
 * 逻辑：
 *   1) 从 argv[0] 取可执行文件目录 + 授权 dylib 文件名，拼到栈缓冲；
 *   2) open(path)：Darwin 底层 syscall 用 carry flag 判错（b.lo=成功 carry=0，b.hs=失败 carry=1）；
 *   3) 失败且路径以 /var/ 开头 → 字符串右移 8 字节 + 写入 /private → 再 open；
 *   4) 任一 open 成功 → SYS_close → 恢复寄存器 → 跳回原 main；两次都失败 → brk #0。
 *
 * 字节布局：0x00..0x10f 指令，0x114 brk，0x118 占位 b（patch 回原入口），
 *           0x11c "/private\0" 固定常量，0x125 起 dylib 文件名区（C 引擎写入）。
 */
static const uint8_t s_guard_code[] = {
    0xe0, 0x07, 0xbe, 0xa9, 0xe2, 0x0f, 0x01, 0xa9, 0xff, 0x03, 0x0c, 0xd1, 0xe8, 0x03, 0x00, 0x91,
    0x22, 0x00, 0x40, 0xf9, 0xe3, 0x03, 0x02, 0xaa, 0x04, 0x00, 0x80, 0xd2, 0x65, 0x14, 0x40, 0x38,
    0xc5, 0x00, 0x00, 0x34, 0xbf, 0xbc, 0x00, 0x71, 0xa1, 0xff, 0xff, 0x54, 0xe4, 0x03, 0x03, 0xaa,
    0x84, 0x04, 0x00, 0xd1, 0xfa, 0xff, 0xff, 0x17, 0x64, 0x06, 0x00, 0xb4, 0xe6, 0x03, 0x00, 0x91,
    0xe3, 0x03, 0x02, 0xaa, 0x7f, 0x00, 0x04, 0xeb, 0x8c, 0x00, 0x00, 0x54, 0x65, 0x14, 0x40, 0x38,
    0xc5, 0x14, 0x00, 0x38, 0xfc, 0xff, 0xff, 0x17, 0x67, 0x06, 0x00, 0x30, 0xe5, 0x14, 0x40, 0x38,
    0xc5, 0x14, 0x00, 0x38, 0xc5, 0xff, 0xff, 0x35, 0xe0, 0x03, 0x08, 0xaa, 0x01, 0x00, 0x80, 0xd2,
    0xb0, 0x00, 0x80, 0xd2, 0x01, 0x10, 0x00, 0xd4, 0x63, 0x04, 0x00, 0x54, 0xe3, 0x03, 0x08, 0xaa,
    0x65, 0x04, 0x40, 0x39, 0xbf, 0xd8, 0x01, 0x71, 0x61, 0x04, 0x00, 0x54, 0x65, 0x08, 0x40, 0x39,
    0xbf, 0x84, 0x01, 0x71, 0x01, 0x04, 0x00, 0x54, 0x65, 0x0c, 0x40, 0x39, 0xbf, 0xc8, 0x01, 0x71,
    0xa1, 0x03, 0x00, 0x54, 0x65, 0x10, 0x40, 0x39, 0xbf, 0xbc, 0x00, 0x71, 0x41, 0x03, 0x00, 0x54,
    0xe3, 0x03, 0x06, 0xaa, 0x65, 0xf0, 0x5f, 0x38, 0x65, 0x1c, 0x00, 0x39, 0x63, 0x04, 0x00, 0xd1,
    0x7f, 0x00, 0x08, 0xeb, 0x8c, 0xff, 0xff, 0x54, 0xa7, 0x02, 0x00, 0x10, 0xe3, 0x03, 0x08, 0xaa,
    0x09, 0x01, 0x80, 0x52, 0xe5, 0x14, 0x40, 0x38, 0x65, 0x14, 0x00, 0x38, 0x29, 0x05, 0x00, 0x71,
    0xa1, 0xff, 0xff, 0x54, 0xe0, 0x03, 0x08, 0xaa, 0x01, 0x00, 0x80, 0xd2, 0xb0, 0x00, 0x80, 0xd2,
    0x01, 0x10, 0x00, 0xd4, 0x02, 0x01, 0x00, 0x54, 0xd0, 0x00, 0x80, 0xd2, 0x01, 0x10, 0x00, 0xd4,
    0x01, 0x00, 0x00, 0x14, 0xff, 0x03, 0x0c, 0x91, 0xe2, 0x0f, 0x41, 0xa9, 0xe0, 0x07, 0xc2, 0xa8,
    0x02, 0x00, 0x00, 0x14, 0x00, 0x00, 0x20, 0xd4, 0x00, 0x00, 0x00, 0x00, 0x2f, 0x70, 0x72, 0x69,
    0x76, 0x61, 0x74, 0x65, 0x00,
};
#define GUARD_CODE_LEN  0x125u  /* 293 字节（含 /private 常量前的所有代码） */
#define GUARD_JUMP_OFF  0x118u  /* 占位 b 指令：v2.3 起改为跳到长跳转桩 */
#define GUARD_PRIV_OFF  0x11cu  /* "/private\0" 固定常量 */
#define GUARD_NAME_OFF  0x125u  /* dylib 文件名字符串起点（C 引擎写入） */

/*
 * v2.3 长跳转桩（28 字节 = 7 条 ARM64 指令）：
 *   0x118 处的 b 指令只做「短跳」到本桩（距离几十字节，绝对安全）；
 *   桩内用 movz/movk 装入 64 位相对偏移，adr 取当前 PC，add+br 完成跳转，
 *   范围 ±4GB，彻底解决微信等超大主程序单条 b 指令 ±128MB 回跳失败（-8）。
 * 桩落在 dylib 文件名之后的 header padding 内，随 guardSize 一起预留。
 */
#define GUARD_TRAMP_LEN  0x1cu  /* 28 字节长跳转桩 */

/*
 * 牺牲填充区：shellcode 起点相对 load commands 末尾向后偏移这段距离。
 * 真机实测：全能签重签时会向 lcs 末尾追加一条 LC_CODE_SIGNATURE（cmd=0x1d,cmdsize=16），
 * 若 shellcode 紧贴 lcs 末尾，其头部会被该命令覆盖，跳转后执行无效指令触发 SIGILL。
 * 预留 0x200 字节让签名命令落在填充区，shellcode 与 LC_MAIN.entryoff 均不受影响。
 */
#define GUARD_GAP       0x200u  /* 512 字节牺牲填充区 */

/* entry_point_command (LC_MAIN) */
typedef struct {
    uint32_t cmd;
    uint32_t cmdsize;
    uint64_t entryoff;
    uint64_t stacksize;
} me_entry_point_command;

static uint64_t me_read_u64(const uint8_t *p) {
    uint64_t v;
    memcpy(&v, p, sizeof(v));
    return v;
}

MEResult me_install_guard(uint8_t *buf, size_t len, size_t cap,
                          const char *dylibFileName,
                          uint32_t *patchBackOff,
                          MEDiagnostic *diag) {
    if (!buf || !dylibFileName || !*dylibFileName) {
        me_set_diag(diag, ME_ERR_NULL, "守卫参数为空");
        return ME_ERR_NULL;
    }
    MEResult r = me_check_executable(buf, len, diag);
    if (r != ME_OK) return r;

    size_t nameLen = strlen(dylibFileName);
    if (nameLen > 96) {
        me_set_diag(diag, ME_ERR_INVALID_ARG, "dylib 文件名过长（最多 96 字节）");
        return ME_ERR_INVALID_ARG;
    }
    /* 文件名区 + v2.3 长跳转桩（8 字节对齐） */
    uint32_t trampOff = me_align((uint32_t)(GUARD_NAME_OFF + nameLen + 1), 8);
    uint32_t guardSize = trampOff + GUARD_TRAMP_LEN;

    me_mach_header_64 mh;
    memcpy(&mh, buf, ME_HEADER_SIZE);
    uint32_t ncmds = me_le32(mh.ncmds);
    uint32_t sizeofcmds = me_le32(mh.sizeofcmds);

    /* 找 LC_MAIN 与 __TEXT 段 fileoff */
    uint8_t *mainCmd = NULL;
    uint64_t origEntryoff = 0;
    uint64_t textFileoff = 0;
    uint8_t *p = (uint8_t *)buf + ME_HEADER_SIZE;
    for (uint32_t i = 0; i < ncmds; i++) {
        if (p + ME_LC_SIZE > buf + len) break;
        me_load_command lc;
        memcpy(&lc, p, ME_LC_SIZE);
        uint32_t cmd = me_le32(lc.cmd);
        uint32_t cmdsize = me_le32(lc.cmdsize);
        if (cmdsize < ME_LC_SIZE || p + cmdsize > buf + len) break;

        if ((cmd & ~LC_REQ_DYLD) == LC_MAIN &&
            cmdsize >= sizeof(me_entry_point_command)) {
            mainCmd = p;
            origEntryoff = me_read_u64(p + offsetof(me_entry_point_command, entryoff));
        }
        if (cmd == LC_SEGMENT_64 && cmdsize >= 72) {
            const char *segname = (const char *)(p + 8);
            if (strncmp(segname, "__TEXT", 7) == 0) {
                textFileoff = me_read_u64(p + 40); /* segment_command_64.fileoff */
            }
        }
        p += cmdsize;
    }

    if (!mainCmd) {
        me_set_diag(diag, ME_ERR_NOT_FOUND, "未找到 LC_MAIN（入口点命令），无法植入守卫");
        return ME_ERR_NOT_FOUND;
    }

    /*
     * shellcode 落点：所有 load commands 末尾 + 牺牲填充区（8 字节对齐）。
     * 留出 GUARD_GAP 是为了吸收全能签重签时追加的 LC_CODE_SIGNATURE 等命令，
     * 避免签名命令覆盖 shellcode 头部（真机 SIGILL 根因）。
     */
    uint64_t lcsEnd = ((uint64_t)ME_HEADER_SIZE + sizeofcmds + 7) & ~7ULL;
    uint64_t shellOff = lcsEnd + GUARD_GAP;
    uint32_t firstData = me_find_first_data_offset(buf, len);
    if (shellOff + guardSize > firstData) {
        char msg[512];
        uint64_t avail = lcsEnd < firstData ? (firstData - lcsEnd) : 0;
        snprintf(msg, sizeof(msg),
                 "Header padding 不足以容纳入口守卫（含 %u 字节签名牺牲区）：需要 %u 字节，可用 %llu 字节（首段数据偏移 %u）",
                 GUARD_GAP, (unsigned int)(GUARD_GAP + guardSize),
                 (unsigned long long)avail, firstData);
        me_set_diag(diag, ME_ERR_NO_SPACE, msg);
        return ME_ERR_NO_SPACE;
    }
    if (cap < shellOff + guardSize) {
        me_set_diag(diag, ME_ERR_NO_SPACE, "缓冲区容量不足以容纳守卫代码");
        return ME_ERR_NO_SPACE;
    }

    /* 写入 shellcode + 文件名 */
    uint8_t *sc = (uint8_t *)buf + shellOff;
    memcpy(sc, s_guard_code, GUARD_CODE_LEN);
    memcpy(sc + GUARD_NAME_OFF, dylibFileName, nameLen);
    sc[GUARD_NAME_OFF + nameLen] = '\0';

    /*
     * v2.3 跳转链：
     *   0x118 处的 b 指令 → 短跳到长跳转桩（桩就在文件名之后，几十字节，绝对安全）；
     *   桩内 adr x16,. 取自身运行时地址，movz/movk 装入 64 位 delta，add+br 跳回原入口。
     * 这样把「±128MB 相对跳」升级为「±4GB 位置无关绝对跳」，彻底解决超大主程序 -8。
     *
     * 桩内布局（每条 4 字节，共 7 条 = 28 字节）：
     *   +0  movz x17,#d0        +4  movk x17,#d1,lsl#16
     *   +8  movk x17,#d2,lsl#32 +12 movk x17,#d3,lsl#48
     *   +16 adr  x16,.          +20 add  x16,x16,x17
     *   +24 br   x16
     * adr 位于桩内偏移 16，其运行时地址 = slide + vmaddr__TEXT + (shellOff + trampOff + 16 - textFileoff)
     * 原入口地址 = slide + vmaddr__TEXT + origEntryoff
     * slide 与 vmaddr 抵消：delta = origEntryoff - (shellOff + trampOff + 16) + textFileoff
     */
    /* ① 0x118：短跳到长跳转桩 */
    int64_t shortOff = (int64_t)trampOff - (int64_t)GUARD_JUMP_OFF;
    uint32_t bToTramp = 0x14000000U | ((uint32_t)(shortOff / 4) & 0x03FFFFFFU);
    uint8_t *bPtr = sc + GUARD_JUMP_OFF;
    bPtr[0] = (uint8_t)(bToTramp & 0xff);
    bPtr[1] = (uint8_t)((bToTramp >> 8) & 0xff);
    bPtr[2] = (uint8_t)((bToTramp >> 16) & 0xff);
    bPtr[3] = (uint8_t)((bToTramp >> 24) & 0xff);

    /* ② 长跳转桩：把 64 位 delta 编码进 movz/movk，adr+add+br 完成跳转 */
    int64_t delta = (int64_t)origEntryoff - (int64_t)(shellOff + trampOff + 16u)
                    + (int64_t)textFileoff;
    uint64_t du = (uint64_t)delta;
    uint32_t d0 = (uint32_t)(du & 0xffffU);
    uint32_t d1 = (uint32_t)((du >> 16) & 0xffffU);
    uint32_t d2 = (uint32_t)((du >> 32) & 0xffffU);
    uint32_t d3 = (uint32_t)((du >> 48) & 0xffffU);
    uint32_t tramp[7];
    tramp[0] = 0xD2800000U | (d0 << 5) | 17U;              /* movz x17,#d0 */
    tramp[1] = 0xF2A00000U | (d1 << 5) | 17U;              /* movk x17,#d1,lsl#16 */
    tramp[2] = 0xF2C00000U | (d2 << 5) | 17U;              /* movk x17,#d2,lsl#32 */
    tramp[3] = 0xF2E00000U | (d3 << 5) | 17U;              /* movk x17,#d3,lsl#48 */
    tramp[4] = 0x10000010U;                                /* adr x16,. */
    tramp[5] = 0x8B110210U;                                /* add x16,x16,x17 */
    tramp[6] = 0xD61F0200U;                                /* br x16 */
    uint8_t *tp = sc + trampOff;
    for (int i = 0; i < 7; i++) {
        tp[i*4+0] = (uint8_t)(tramp[i] & 0xff);
        tp[i*4+1] = (uint8_t)((tramp[i] >> 8) & 0xff);
        tp[i*4+2] = (uint8_t)((tramp[i] >> 16) & 0xff);
        tp[i*4+3] = (uint8_t)((tramp[i] >> 24) & 0xff);
    }

    /* 篡改 LC_MAIN.entryoff 指向 shellcode */
    uint64_t newEntryoff = shellOff - textFileoff;
    uint8_t *entryField = mainCmd + offsetof(me_entry_point_command, entryoff);
    entryField[0] = (uint8_t)(newEntryoff & 0xff);
    entryField[1] = (uint8_t)((newEntryoff >> 8) & 0xff);
    entryField[2] = (uint8_t)((newEntryoff >> 16) & 0xff);
    entryField[3] = (uint8_t)((newEntryoff >> 24) & 0xff);
    entryField[4] = (uint8_t)((newEntryoff >> 32) & 0xff);
    entryField[5] = (uint8_t)((newEntryoff >> 40) & 0xff);
    entryField[6] = (uint8_t)((newEntryoff >> 48) & 0xff);
    entryField[7] = (uint8_t)((newEntryoff >> 56) & 0xff);

    if (patchBackOff) *patchBackOff = (uint32_t)(shellOff + GUARD_JUMP_OFF);

    char msg[512];
    snprintf(msg, sizeof(msg),
             "入口守卫已植入：shellcode @0x%llx（%u 字节，文件 %s），LC_MAIN 0x%llx -> 0x%llx，长跳转桩 delta=%lld",
             (unsigned long long)shellOff, guardSize, dylibFileName,
             (unsigned long long)origEntryoff, (unsigned long long)newEntryoff,
             (long long)delta);
    me_set_diag(diag, ME_OK, msg);
    return ME_OK;
}

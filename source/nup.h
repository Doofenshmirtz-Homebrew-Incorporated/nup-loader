// SPDX-License-Identifier: MIT
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <switch.h>

#define NUP_MAX_EXEFS_FILES 24
#define NUP_MAX_NAME 64

typedef struct {
    char name[NUP_MAX_NAME + 1];
    u64 size;
} NupFileInfo;

typedef struct {
    volatile int locked;
} NupSpinLock;

static inline void nupSpinInit(NupSpinLock* l) {
    __atomic_store_n(&l->locked, 0, __ATOMIC_RELAXED);
}

static inline void nupSpinLock(NupSpinLock* l) {
    while (__atomic_exchange_n(&l->locked, 1, __ATOMIC_ACQUIRE))
        svcSleepThread(1000000ULL);
}

static inline void nupSpinUnlock(NupSpinLock* l) {
    __atomic_store_n(&l->locked, 0, __ATOMIC_RELEASE);
}

// TLS-safe raw FS IPC helpers (safe to call from game-created nn::os threads
// that do not have libnx ThreadVars / __aarch64_read_tp initialized).
static inline bool nup_copy_fs_path(char dst[FS_MAX_PATH], const char* src) {
    if (!dst || !src || !src[0])
        return false;
    size_t len = 0;
    while (len < FS_MAX_PATH && src[len] != '\0')
        len++;
    if (len >= FS_MAX_PATH)
        return false;
    memset(dst, 0, FS_MAX_PATH);
    memcpy(dst, src, len);
    return true;
}

static inline Result nupRawFileRead(FsFile* f, s64 offset, void* dst, u64 size, u64* out_read) {
    if (!f || !out_read || (size > 0 && !dst))
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    if (offset < 0 || size > (u64)(INT64_MAX - offset))
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    const struct {
        u32 option;
        u32 pad;
        s64 offset;
        u64 size;
    } in = { FsReadOption_None, 0, offset, size };
    u64 got = 0;
    const Result rc = serviceDispatchInOut(&f->s, 0, in, got,
        .buffer_attrs = { SfBufferAttr_HipcMapAlias | SfBufferAttr_Out | SfBufferAttr_HipcMapTransferAllowsNonSecure },
        .buffers = { { dst, (size_t)size } });
    if (R_FAILED(rc))
        return rc;
    if (got > size)
        return MAKERESULT(Module_Libnx, LibnxError_IoError);
    *out_read = got;
    return 0;
}

static inline Result nupRawFileWrite(FsFile* f, s64 offset, const void* src, u64 size, u32 option) {
    if (!f || (size > 0 && !src))
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    if (offset < 0 || size > (u64)(INT64_MAX - offset))
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    const struct {
        u32 option;
        u32 pad;
        s64 offset;
        u64 size;
    } in = { option, 0, offset, size };
    return serviceDispatchIn(&f->s, 1, in,
        .buffer_attrs = { SfBufferAttr_HipcMapAlias | SfBufferAttr_In | SfBufferAttr_HipcMapTransferAllowsNonSecure },
        .buffers = { { src, (size_t)size } });
}

static inline Result nupRawFsCommit(FsFileSystem* fs) {
    if (!fs)
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    return serviceDispatch(&fs->s, 10);
}

static inline Result nupRawFsGetEntryType(FsFileSystem* fs, const char* path, u32* out_type) {
    char pbuf[FS_MAX_PATH];
    if (!fs || !out_type || !nup_copy_fs_path(pbuf, path))
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    u32 et = 0;
    const Result rc = serviceDispatchOut(&fs->s, 7, et,
        .buffer_attrs = { SfBufferAttr_HipcPointer | SfBufferAttr_In },
        .buffers = { { pbuf, FS_MAX_PATH } });
    if (R_FAILED(rc))
        return rc;
    *out_type = et;
    return 0;
}

static inline Result nupRawFsOpenFile(FsFileSystem* fs, const char* path, u32 mode, FsFile* out) {
    char pbuf[FS_MAX_PATH];
    if (!fs || !out || !nup_copy_fs_path(pbuf, path))
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    return serviceDispatchIn(&fs->s, 8, mode,
        .buffer_attrs = { SfBufferAttr_HipcPointer | SfBufferAttr_In },
        .buffers = { { pbuf, FS_MAX_PATH } },
        .out_num_objects = 1,
        .out_objects = &out->s);
}

static inline Result nupRawFsOpenDir(FsFileSystem* fs, const char* path, u32 mode, FsDir* out) {
    char pbuf[FS_MAX_PATH];
    if (!fs || !out || !nup_copy_fs_path(pbuf, path))
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    return serviceDispatchIn(&fs->s, 9, mode,
        .buffer_attrs = { SfBufferAttr_HipcPointer | SfBufferAttr_In },
        .buffers = { { pbuf, FS_MAX_PATH } },
        .out_num_objects = 1,
        .out_objects = &out->s);
}

static inline Result nupRawFileFlush(FsFile* f) {
    if (!f)
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    return serviceDispatch(&f->s, 2);
}

static inline Result nupRawFileSetSize(FsFile* f, s64 size) {
    if (!f || size < 0)
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    return serviceDispatchIn(&f->s, 3, size);
}

static inline Result nupRawFileGetSize(FsFile* f, s64* out_size) {
    if (!f || !out_size)
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    s64 sz = 0;
    const Result rc = serviceDispatchOut(&f->s, 4, sz);
    if (R_FAILED(rc))
        return rc;
    if (sz < 0)
        return MAKERESULT(Module_Libnx, LibnxError_IoError);
    *out_size = sz;
    return 0;
}

static inline Result nupRawFsCreateFile(FsFileSystem* fs, const char* path, s64 size, u32 option) {
    char pbuf[FS_MAX_PATH];
    if (!fs || size < 0 || !nup_copy_fs_path(pbuf, path))
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    const struct {
        u32 option;
        u32 pad;
        s64 size;
    } in = { option, 0, size };
    return serviceDispatchIn(&fs->s, 0, in,
        .buffer_attrs = { SfBufferAttr_HipcPointer | SfBufferAttr_In },
        .buffers = { { pbuf, FS_MAX_PATH } });
}

static inline Result nupRawFsDeleteFile(FsFileSystem* fs, const char* path) {
    char pbuf[FS_MAX_PATH];
    if (!fs || !nup_copy_fs_path(pbuf, path))
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    return serviceDispatch(&fs->s, 1,
        .buffer_attrs = { SfBufferAttr_HipcPointer | SfBufferAttr_In },
        .buffers = { { pbuf, FS_MAX_PATH } });
}

static inline Result nupRawFsCreateDir(FsFileSystem* fs, const char* path) {
    char pbuf[FS_MAX_PATH];
    if (!fs || !nup_copy_fs_path(pbuf, path))
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    return serviceDispatch(&fs->s, 2,
        .buffer_attrs = { SfBufferAttr_HipcPointer | SfBufferAttr_In },
        .buffers = { { pbuf, FS_MAX_PATH } });
}

static inline Result nupRawFsDeleteDir(FsFileSystem* fs, const char* path) {
    char pbuf[FS_MAX_PATH];
    if (!fs || !nup_copy_fs_path(pbuf, path))
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    return serviceDispatch(&fs->s, 3,
        .buffer_attrs = { SfBufferAttr_HipcPointer | SfBufferAttr_In },
        .buffers = { { pbuf, FS_MAX_PATH } });
}

static inline Result nupRawFsDeleteDirRec(FsFileSystem* fs, const char* path) {
    char pbuf[FS_MAX_PATH];
    if (!fs || !nup_copy_fs_path(pbuf, path))
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    return serviceDispatch(&fs->s, 4,
        .buffer_attrs = { SfBufferAttr_HipcPointer | SfBufferAttr_In },
        .buffers = { { pbuf, FS_MAX_PATH } });
}

static inline Result nupRawFsRenameFile(FsFileSystem* fs, const char* cur_path, const char* new_path) {
    char p1[FS_MAX_PATH], p2[FS_MAX_PATH];
    if (!fs || !nup_copy_fs_path(p1, cur_path) || !nup_copy_fs_path(p2, new_path))
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    return serviceDispatch(&fs->s, 5,
        .buffer_attrs = {
            SfBufferAttr_HipcPointer | SfBufferAttr_In,
            SfBufferAttr_HipcPointer | SfBufferAttr_In,
        },
        .buffers = {
            { p1, FS_MAX_PATH },
            { p2, FS_MAX_PATH },
        });
}

static inline Result nupRawFsRenameDir(FsFileSystem* fs, const char* cur_path, const char* new_path) {
    char p1[FS_MAX_PATH], p2[FS_MAX_PATH];
    if (!fs || !nup_copy_fs_path(p1, cur_path) || !nup_copy_fs_path(p2, new_path))
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    return serviceDispatch(&fs->s, 6,
        .buffer_attrs = {
            SfBufferAttr_HipcPointer | SfBufferAttr_In,
            SfBufferAttr_HipcPointer | SfBufferAttr_In,
        },
        .buffers = {
            { p1, FS_MAX_PATH },
            { p2, FS_MAX_PATH },
        });
}

static inline Result nupRawFsGetFreeSpace(FsFileSystem* fs, const char* path, s64* out_size) {
    char pbuf[FS_MAX_PATH];
    if (!fs || !out_size || !nup_copy_fs_path(pbuf, path))
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    s64 sz = 0;
    const Result rc = serviceDispatchOut(&fs->s, 11, sz,
        .buffer_attrs = { SfBufferAttr_HipcPointer | SfBufferAttr_In },
        .buffers = { { pbuf, FS_MAX_PATH } });
    if (R_FAILED(rc))
        return rc;
    if (sz < 0)
        return MAKERESULT(Module_Libnx, LibnxError_IoError);
    *out_size = sz;
    return 0;
}

static inline Result nupRawFsGetTotalSpace(FsFileSystem* fs, const char* path, s64* out_size) {
    char pbuf[FS_MAX_PATH];
    if (!fs || !out_size || !nup_copy_fs_path(pbuf, path))
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    s64 sz = 0;
    const Result rc = serviceDispatchOut(&fs->s, 12, sz,
        .buffer_attrs = { SfBufferAttr_HipcPointer | SfBufferAttr_In },
        .buffers = { { pbuf, FS_MAX_PATH } });
    if (R_FAILED(rc))
        return rc;
    if (sz < 0)
        return MAKERESULT(Module_Libnx, LibnxError_IoError);
    *out_size = sz;
    return 0;
}

static inline Result nupRawFsCleanDirRec(FsFileSystem* fs, const char* path) {
    char pbuf[FS_MAX_PATH];
    if (!fs || !nup_copy_fs_path(pbuf, path))
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    return serviceDispatch(&fs->s, 13,
        .buffer_attrs = { SfBufferAttr_HipcPointer | SfBufferAttr_In },
        .buffers = { { pbuf, FS_MAX_PATH } });
}

static inline Result nupRawDirRead(FsDir* d, s64* out_cnt, FsDirectoryEntry* buf, u64 max_cnt) {
    if (!d || !out_cnt || (max_cnt > 0 && !buf))
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    if (max_cnt > (u64)(SIZE_MAX / sizeof(FsDirectoryEntry)))
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    s64 cnt = 0;
    const Result rc = serviceDispatchOut(&d->s, 0, cnt,
        .buffer_attrs = { SfBufferAttr_HipcMapAlias | SfBufferAttr_Out },
        .buffers = { { buf, (size_t)(max_cnt * sizeof(FsDirectoryEntry)) } });
    if (R_FAILED(rc))
        return rc;
    if (cnt < 0 || (u64)cnt > max_cnt)
        return MAKERESULT(Module_Libnx, LibnxError_IoError);
    *out_cnt = cnt;
    return 0;
}

static inline Result nupRawDirGetEntryCount(FsDir* d, s64* out_cnt) {
    if (!d || !out_cnt)
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    s64 cnt = 0;
    const Result rc = serviceDispatchOut(&d->s, 1, cnt);
    if (R_FAILED(rc))
        return rc;
    if (cnt < 0)
        return MAKERESULT(Module_Libnx, LibnxError_IoError);
    *out_cnt = cnt;
    return 0;
}

typedef struct {
    bool open;
    bool raw_is_subprogram;
    FsFileSystem* raw_sd;
    char raw_app_root[0x300];
    char raw_root[0x300];
    char raw_romfs_root[0x300];
    u64 title_id;
    bool has_romfs;
} NupArchive;

bool nupProbeRaw(FsFileSystem* sd, const char* dir_path, u64* out_title_id,
                 NupFileInfo* out_exefs, u32* out_exefs_count);
Result nupOpenRaw(NupArchive* nup, FsFileSystem* sd, const char* dir_path);
void nupClose(NupArchive* nup);
Result nupReadExefs(NupArchive* nup, const NupFileInfo* fi, u64 offset, void* dst, size_t size);
void nupFormatRawRomPath(const NupArchive* nup, const char* rel_path, char* out, size_t out_sz);

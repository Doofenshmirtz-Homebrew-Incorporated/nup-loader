// SPDX-License-Identifier: MIT
// Just enough of libounce/libnx for source/vfs_romfs.c (and later nup.c and nup_romfs.c) to build
// on a PC unmodified. The raw IPC helpers in nup.h end in serviceDispatchImpl, which host_fs.c
// answers from host files, so the code under test runs its real fsp-srv command sequences.
// Values and layouts follow libounce's headers; Service gains one shim-only pointer.
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int8_t s8;
typedef int16_t s16;
typedef int32_t s32;
typedef int64_t s64;
typedef u32 Result;
typedef u32 Handle;

#define BIT(n) (1U << (n))
#define NX_INLINE __attribute__((always_inline)) static inline
#define INVALID_HANDLE ((Handle)0)

#define R_SUCCEEDED(res) ((res) == 0)
#define R_FAILED(res) ((res) != 0)
#define R_MODULE(res) ((res) & 0x1FF)
#define R_DESCRIPTION(res) (((res) >> 9) & 0x1FFF)
#define R_VALUE(res) ((res) & 0x3FFFFF)
#define MAKERESULT(module, description) ((((module) & 0x1FF)) | ((description) & 0x1FFF) << 9)

enum {
    Module_Kernel = 1,
    Module_Libnx = 345,
};

enum {
    KernelError_InvalidHandle = 114,
};

enum {
    LibnxError_BadReloc = 1,
    LibnxError_OutOfMemory,
    LibnxError_AlreadyMapped,
    LibnxError_BadGetInfo_Stack,
    LibnxError_BadGetInfo_Heap,
    LibnxError_BadQueryMemory,
    LibnxError_AlreadyInitialized,
    LibnxError_NotInitialized,
    LibnxError_NotFound,
    LibnxError_IoError,
    LibnxError_BadInput,
};

// --- sf/service.h ---

typedef struct Service {
    Handle session;
    u32 own_handle;
    u32 object_id;
    u16 pointer_buffer_size;
    void* host;  // Shim only: the host object (file, directory or SD root) behind the session
} Service;

enum {
    SfBufferAttr_In                             = BIT(0),
    SfBufferAttr_Out                            = BIT(1),
    SfBufferAttr_HipcMapAlias                   = BIT(2),
    SfBufferAttr_HipcPointer                    = BIT(3),
    SfBufferAttr_FixedSize                      = BIT(4),
    SfBufferAttr_HipcAutoSelect                 = BIT(5),
    SfBufferAttr_HipcMapTransferAllowsNonSecure = BIT(6),
    SfBufferAttr_HipcMapTransferAllowsNonDevice = BIT(7),
};

typedef struct SfBufferAttrs {
    u32 attr0;
    u32 attr1;
    u32 attr2;
    u32 attr3;
    u32 attr4;
    u32 attr5;
    u32 attr6;
    u32 attr7;
} SfBufferAttrs;

typedef struct SfBuffer {
    const void* ptr;
    size_t size;
} SfBuffer;

typedef enum SfOutHandleAttr {
    SfOutHandleAttr_None     = 0,
    SfOutHandleAttr_HipcCopy = 1,
    SfOutHandleAttr_HipcMove = 2,
} SfOutHandleAttr;

typedef struct SfOutHandleAttrs {
    SfOutHandleAttr attr0;
    SfOutHandleAttr attr1;
    SfOutHandleAttr attr2;
    SfOutHandleAttr attr3;
    SfOutHandleAttr attr4;
    SfOutHandleAttr attr5;
    SfOutHandleAttr attr6;
    SfOutHandleAttr attr7;
} SfOutHandleAttrs;

typedef struct SfDispatchParams {
    Handle target_session;
    u32 context;

    SfBufferAttrs buffer_attrs;
    SfBuffer buffers[8];

    bool in_send_pid;

    u32 in_num_objects;
    const Service* in_objects[8];

    u32 in_num_handles;
    Handle in_handles[8];

    u32 out_num_objects;
    Service* out_objects;

    SfOutHandleAttrs out_handle_attrs;
    Handle* out_handles;
} SfDispatchParams;

static inline bool serviceIsActive(const Service* s) {
    return s->session != INVALID_HANDLE;
}

// Served by host_fs.c. Commands it does not model abort the test instead of returning an error,
// so a test can never pass because an IPC it relied on silently failed.
Result serviceDispatchImpl(Service* s, u32 request_id,
                           const void* in_data, u32 in_data_size,
                           void* out_data, u32 out_data_size,
                           SfDispatchParams disp);
void serviceClose(Service* s);

// The same by-value checks as libounce, so a helper that passes a pointer as its payload fails
// to build here as it would for the console.
#define serviceMacroDetectIsSameType(a, b) __builtin_types_compatible_p(typeof(a), typeof(b))
#define serviceMacroDetectIsPointerOrArray(p) (__builtin_classify_type(p) == 5)
#define serviceMacroDecay(p) (&*__builtin_choose_expr(serviceMacroDetectIsPointerOrArray(p), p, NULL))
#define serviceMacroDetectIsPointer(p) serviceMacroDetectIsSameType(p, serviceMacroDecay(p))

#define serviceDispatch(_s, _rid, ...) \
    serviceDispatchImpl((_s), (_rid), NULL, 0, NULL, 0, (SfDispatchParams){ __VA_ARGS__ })

#define serviceDispatchIn(_s, _rid, _in, ...) \
    ({ _Static_assert(!(serviceMacroDetectIsPointer(_in)), "payload must be passed by value"); \
    serviceDispatchImpl((_s), (_rid), &(_in), sizeof(_in), NULL, 0, (SfDispatchParams){ __VA_ARGS__ }); })

#define serviceDispatchOut(_s, _rid, _out, ...) \
    ({ _Static_assert(!(serviceMacroDetectIsPointer(_out)), "payload must be passed by value"); \
    serviceDispatchImpl((_s), (_rid), NULL, 0, &(_out), sizeof(_out), (SfDispatchParams){ __VA_ARGS__ }); })

#define serviceDispatchInOut(_s, _rid, _in, _out, ...) \
    ({ _Static_assert(!(serviceMacroDetectIsPointer(_in)), "payload must be passed by value"); \
    _Static_assert(!(serviceMacroDetectIsPointer(_out)), "payload must be passed by value"); \
    serviceDispatchImpl((_s), (_rid), &(_in), sizeof(_in), &(_out), sizeof(_out), (SfDispatchParams){ __VA_ARGS__ }); })

// --- services/fs.h ---

#define FS_MAX_PATH 0x301

typedef struct {
    Service s;
} FsFileSystem;

typedef struct {
    Service s;
} FsFile;

typedef struct {
    Service s;
} FsDir;

typedef struct {
    char name[FS_MAX_PATH];
    u8 pad[3];
    s8 type;
    u8 pad2[3];
    s64 file_size;
} FsDirectoryEntry;

_Static_assert(sizeof(FsDirectoryEntry) == 0x310, "FsDirectoryEntry size");

typedef enum {
    FsDirEntryType_Dir  = 0,
    FsDirEntryType_File = 1,
} FsDirEntryType;

typedef enum {
    FsOpenMode_Read   = BIT(0),
    FsOpenMode_Write  = BIT(1),
    FsOpenMode_Append = BIT(2),
} FsOpenMode;

typedef enum {
    FsDirOpenMode_ReadDirs   = BIT(0),
    FsDirOpenMode_ReadFiles  = BIT(1),
    FsDirOpenMode_NoFileSize = BIT(31),
} FsDirOpenMode;

typedef enum {
    FsReadOption_None = 0,
} FsReadOption;

typedef enum {
    FsWriteOption_None  = 0,
    FsWriteOption_Flush = BIT(0),
} FsWriteOption;

Result fsFsOpenFile(FsFileSystem* fs, const char* path, u32 mode, FsFile* out);
Result fsFileRead(FsFile* f, s64 off, void* buf, u64 read_size, u32 option, u64* bytes_read);
Result fsFileGetSize(FsFile* f, s64* out);
void fsFileClose(FsFile* f);
void fsDirClose(FsDir* d);
void fsFsClose(FsFileSystem* fs);

// --- kernel/svc.h ---

void svcSleepThread(s64 nano);

// --- runtime/devices/console.h ---

// For ui.c's menu; a test that links ui.c defines them.
typedef struct PrintConsole PrintConsole;
void consoleClear(void);
void consoleUpdate(PrintConsole* console);

// --- crypto/sha256.h ---

#define SHA256_HASH_SIZE 0x20

// Served by host_crypto.c (on tests/sha256_host.c), for nup.c's TOC hash check.
void sha256CalculateHash(void* dst, const void* src, size_t size);

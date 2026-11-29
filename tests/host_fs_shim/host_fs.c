// SPDX-License-Identifier: MIT
// Host side of the shim: serves the fsp-srv commands that nup.h's raw IPC helpers send
// (IFileSystem 7/8/9, IFile 0/4, IDirectory 0/1) plus fsFsOpenFile/fsFileClose, from files under
// a host directory that plays the SD root.
// Directory listings come back sorted by name. A real SD returns them in FAT order; sorting keeps
// builds reproducible on any host filesystem, which is what a golden needs.
// Writes are refused: no test may change its fixtures. The one exception is DeleteFile, for a
// test that turns it on (hostFsAllowDeletes) to delete a file it made itself.
#define _POSIX_C_SOURCE 200809L
#include "host_fs_shim.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

// fsp-srv's ResultPathNotFound, and its out-of-range result for a read that starts past the end.
#define HOSTFS_RC_PATH_NOT_FOUND MAKERESULT(2, 1)
#define HOSTFS_RC_OUT_OF_RANGE   MAKERESULT(2, 3005)
#define HOSTFS_RC_IO             MAKERESULT(Module_Libnx, LibnxError_IoError)
#define HOSTFS_RC_BAD_HANDLE     MAKERESULT(Module_Kernel, KernelError_InvalidHandle)

typedef enum {
    HOST_SD = 1,
    HOST_FILE,
    HOST_DIR,
} HostKind;

typedef struct {
    char name[FS_MAX_PATH];
    s8 type;
    s64 size;
} HostDirEnt;

typedef struct {
    HostKind kind;
    char root[4096];      // HOST_SD
    int fd;               // HOST_FILE
    HostDirEnt* ents;     // HOST_DIR
    size_t ent_count;
    size_t ent_pos;
} HostObj;

static u32 g_serial;
static long g_live;
static HostFsStats g_stats;
static u32 g_fail_reads;
static u64 g_read_cap;
static bool g_allow_deletes;
static FILE* g_trace;

static void die(const char* what, u32 cmd) {
    fprintf(stderr, "host_fs_shim: unsupported %s (command %u)\n", what, cmd);
    abort();
}

static Service wrap(HostObj* o) {
    g_live++;
    return (Service){ .session = ++g_serial, .host = o };
}

void serviceClose(Service* s) {
    if (!s)
        return;
    HostObj* o = (HostObj*)s->host;
    if (o) {
        if (o->kind == HOST_FILE)
            close(o->fd);
        free(o->ents);
        free(o);
        g_live--;
    }
    memset(s, 0, sizeof(*s));
}

void fsFileClose(FsFile* f) { serviceClose(&f->s); }
void fsDirClose(FsDir* d) { serviceClose(&d->s); }
void fsFsClose(FsFileSystem* fs) { serviceClose(&fs->s); }

void svcSleepThread(s64 nano) {
    const struct timespec ts = { .tv_sec = nano / 1000000000ll, .tv_nsec = nano % 1000000000ll };
    nanosleep(&ts, NULL);
}

Result hostFsMount(FsFileSystem* out, const char* host_root) {
    struct stat st;
    if (!host_root || stat(host_root, &st) != 0 || !S_ISDIR(st.st_mode) ||
        strlen(host_root) >= sizeof(((HostObj*)0)->root))
        return HOSTFS_RC_PATH_NOT_FOUND;
    HostObj* o = (HostObj*)calloc(1, sizeof(*o));
    if (!o)
        return MAKERESULT(Module_Libnx, LibnxError_OutOfMemory);
    o->kind = HOST_SD;
    snprintf(o->root, sizeof(o->root), "%s", host_root);
    out->s = wrap(o);
    return 0;
}

long hostFsLiveObjects(void) { return g_live; }
HostFsStats hostFsStats(void) { return g_stats; }
void hostFsFailNextReads(u32 count) { g_fail_reads = count; }
void hostFsSetReadCap(u64 max_bytes) { g_read_cap = max_bytes; }
void hostFsAllowDeletes(bool allow) { g_allow_deletes = allow; }
void hostFsTrace(FILE* out) { g_trace = out; }

// Paths arrive NUL-padded in an FS_MAX_PATH pointer buffer, as over real IPC. Only absolute
// paths without "." or ".." parts are served, so nothing outside the fixture root can be read.
static bool map_path(const HostObj* sd, const char* p, size_t cap, char* out, size_t out_sz) {
    const size_t n = strnlen(p, cap);
    if (n == 0 || n == cap || p[0] != '/')
        return false;
    if (n > 1 && p[n - 1] == '/')
        return false;  // fsp-srv rejects a trailing '/' on anything but the root
    for (size_t i = 0; i < n;) {
        size_t j = i + 1;
        while (j < n && p[j] != '/')
            j++;
        const size_t len = j - i - 1;
        if ((len == 1 && p[i + 1] == '.') || (len == 2 && p[i + 1] == '.' && p[i + 2] == '.'))
            return false;
        i = j;
    }
    const int w = snprintf(out, out_sz, "%s%s", sd->root, n == 1 ? "" : p);
    return w > 0 && (size_t)w < out_sz;
}

static const char* path_arg(const SfDispatchParams* d, u32 cmd) {
    if (d->buffer_attrs.attr0 != (SfBufferAttr_HipcPointer | SfBufferAttr_In) ||
        !d->buffers[0].ptr || d->buffers[0].size != FS_MAX_PATH)
        die("path buffer", cmd);
    return (const char*)d->buffers[0].ptr;
}

static int cmp_ent(const void* a, const void* b) {
    return strcmp(((const HostDirEnt*)a)->name, ((const HostDirEnt*)b)->name);
}

static Result open_file(const HostObj* sd, const char* path, size_t cap, u32 mode, Service* out) {
    if (mode & ~(u32)FsOpenMode_Read)
        die("file open mode other than read", 8);
    char host[4096 + FS_MAX_PATH];
    if (!map_path(sd, path, cap, host, sizeof(host)))
        return HOSTFS_RC_PATH_NOT_FOUND;
    const int fd = open(host, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return HOSTFS_RC_PATH_NOT_FOUND;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return HOSTFS_RC_PATH_NOT_FOUND;
    }
    HostObj* o = (HostObj*)calloc(1, sizeof(*o));
    if (!o) {
        close(fd);
        return MAKERESULT(Module_Libnx, LibnxError_OutOfMemory);
    }
    o->kind = HOST_FILE;
    o->fd = fd;
    *out = wrap(o);
    g_stats.file_opens++;
    return 0;
}

static Result open_dir(const HostObj* sd, const char* path, u32 mode, Service* out) {
    char host[4096 + FS_MAX_PATH];
    if (!map_path(sd, path, FS_MAX_PATH, host, sizeof(host)))
        return HOSTFS_RC_PATH_NOT_FOUND;
    DIR* dir = opendir(host);
    if (!dir)
        return HOSTFS_RC_PATH_NOT_FOUND;
    HostObj* o = (HostObj*)calloc(1, sizeof(*o));
    if (!o) {
        closedir(dir);
        return MAKERESULT(Module_Libnx, LibnxError_OutOfMemory);
    }
    o->kind = HOST_DIR;
    size_t cap = 0;
    struct dirent* de;
    while ((de = readdir(dir)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
            continue;
        if (strlen(de->d_name) >= FS_MAX_PATH)
            continue;
        struct stat st;
        if (fstatat(dirfd(dir), de->d_name, &st, 0) != 0)
            continue;
        const bool is_dir = S_ISDIR(st.st_mode);
        if (!is_dir && !S_ISREG(st.st_mode))
            continue;
        if ((is_dir && !(mode & FsDirOpenMode_ReadDirs)) || (!is_dir && !(mode & FsDirOpenMode_ReadFiles)))
            continue;
        if (o->ent_count == cap) {
            cap = cap ? cap * 2 : 64;
            HostDirEnt* ne = (HostDirEnt*)realloc(o->ents, cap * sizeof(HostDirEnt));
            if (!ne) {
                closedir(dir);
                free(o->ents);
                free(o);
                return MAKERESULT(Module_Libnx, LibnxError_OutOfMemory);
            }
            o->ents = ne;
        }
        HostDirEnt* e = &o->ents[o->ent_count++];
        snprintf(e->name, sizeof(e->name), "%s", de->d_name);
        e->type = is_dir ? FsDirEntryType_Dir : FsDirEntryType_File;
        e->size = (is_dir || (mode & FsDirOpenMode_NoFileSize)) ? 0 : (s64)st.st_size;
    }
    closedir(dir);
    if (o->ent_count > 1)
        qsort(o->ents, o->ent_count, sizeof(HostDirEnt), cmp_ent);
    *out = wrap(o);
    g_stats.dir_opens++;
    return 0;
}

static Result read_file(HostObj* o, s64 offset, void* dst, u64 size, u64* out_read) {
    *out_read = 0;
    if (g_fail_reads) {
        g_fail_reads--;
        return HOSTFS_RC_IO;
    }
    struct stat st;
    if (offset < 0 || fstat(o->fd, &st) != 0)
        return HOSTFS_RC_IO;
    if (offset > st.st_size)
        return HOSTFS_RC_OUT_OF_RANGE;
    if (g_read_cap && size > g_read_cap)
        size = g_read_cap;
    u64 done = 0;
    while (done < size) {
        const ssize_t got = pread(o->fd, (u8*)dst + done, (size_t)(size - done), (off_t)((u64)offset + done));
        if (got < 0) {
            if (errno == EINTR)
                continue;
            return HOSTFS_RC_IO;
        }
        if (got == 0)
            break;
        done += (u64)got;
    }
    g_stats.file_reads++;
    g_stats.read_bytes += done;
    *out_read = done;
    return 0;
}

static Result sd_cmd(HostObj* sd, u32 cmd, const void* in, u32 in_sz, void* out, u32 out_sz,
                     const SfDispatchParams* d) {
    switch (cmd) {
    case 1: {  // DeleteFile
        const char* path = path_arg(d, cmd);
        if (!g_allow_deletes)
            die("IFileSystem DeleteFile while deletes are off", cmd);
        if (in_sz != 0 || out_sz != 0)
            die("DeleteFile payload", cmd);
        char host[4096 + FS_MAX_PATH];
        struct stat st;
        if (!map_path(sd, path, FS_MAX_PATH, host, sizeof(host)) || lstat(host, &st) != 0 || !S_ISREG(st.st_mode))
            return HOSTFS_RC_PATH_NOT_FOUND;
        return unlink(host) == 0 ? 0 : HOSTFS_RC_IO;
    }
    case 7: {  // GetEntryType
        const char* path = path_arg(d, cmd);
        if (in_sz != 0 || out_sz != sizeof(u32))
            die("GetEntryType payload", cmd);
        char host[4096 + FS_MAX_PATH];
        struct stat st;
        if (!map_path(sd, path, FS_MAX_PATH, host, sizeof(host)) || stat(host, &st) != 0)
            return HOSTFS_RC_PATH_NOT_FOUND;
        if (S_ISDIR(st.st_mode))
            *(u32*)out = FsDirEntryType_Dir;
        else if (S_ISREG(st.st_mode))
            *(u32*)out = FsDirEntryType_File;
        else
            return HOSTFS_RC_PATH_NOT_FOUND;
        return 0;
    }
    case 8:    // OpenFile
    case 9: {  // OpenDirectory
        const char* path = path_arg(d, cmd);
        if (in_sz != sizeof(u32) || out_sz != 0 || d->out_num_objects != 1 || !d->out_objects)
            die("Open payload", cmd);
        u32 mode;
        memcpy(&mode, in, sizeof(mode));
        return cmd == 8 ? open_file(sd, path, FS_MAX_PATH, mode, d->out_objects)
                        : open_dir(sd, path, mode, d->out_objects);
    }
    default:
        die("IFileSystem command", cmd);
    }
    return 0;
}

static Result file_cmd(HostObj* f, u32 cmd, const void* in, u32 in_sz, void* out, u32 out_sz,
                       const SfDispatchParams* d) {
    switch (cmd) {
    case 0: {  // Read
        struct {
            u32 option;
            u32 pad;
            s64 offset;
            u64 size;
        } req;
        if (in_sz != sizeof(req) || out_sz != sizeof(u64) ||
            d->buffer_attrs.attr0 != (SfBufferAttr_HipcMapAlias | SfBufferAttr_Out |
                                      SfBufferAttr_HipcMapTransferAllowsNonSecure))
            die("IFile Read payload", cmd);
        memcpy(&req, in, sizeof(req));
        if (d->buffers[0].size != req.size || (req.size && !d->buffers[0].ptr))
            die("IFile Read buffer", cmd);
        u64 got = 0;
        const Result rc = read_file(f, req.offset, (void*)d->buffers[0].ptr, req.size, &got);
        memcpy(out, &got, sizeof(got));
        return rc;
    }
    case 4: {  // GetSize
        if (in_sz != 0 || out_sz != sizeof(s64))
            die("IFile GetSize payload", cmd);
        struct stat st;
        if (fstat(f->fd, &st) != 0)
            return HOSTFS_RC_IO;
        const s64 size = (s64)st.st_size;
        memcpy(out, &size, sizeof(size));
        return 0;
    }
    default:
        die("IFile command", cmd);
    }
    return 0;
}

static Result dir_cmd(HostObj* dir, u32 cmd, u32 in_sz, void* out, u32 out_sz, const SfDispatchParams* d) {
    if (in_sz != 0 || out_sz != sizeof(s64))
        die("IDirectory payload", cmd);
    s64 count = 0;
    switch (cmd) {
    case 0: {  // Read
        if (d->buffer_attrs.attr0 != (SfBufferAttr_HipcMapAlias | SfBufferAttr_Out))
            die("IDirectory Read buffer", cmd);
        FsDirectoryEntry* ents = (FsDirectoryEntry*)d->buffers[0].ptr;
        const size_t max = d->buffers[0].size / sizeof(FsDirectoryEntry);
        while ((size_t)count < max && dir->ent_pos < dir->ent_count) {
            const HostDirEnt* e = &dir->ents[dir->ent_pos++];
            FsDirectoryEntry* o = &ents[count++];
            memset(o, 0, sizeof(*o));
            memcpy(o->name, e->name, strlen(e->name) + 1);
            o->type = e->type;
            o->file_size = e->size;
        }
        break;
    }
    case 1:  // GetEntryCount
        count = (s64)dir->ent_count;
        break;
    default:
        die("IDirectory command", cmd);
    }
    memcpy(out, &count, sizeof(count));
    return 0;
}

// The command, plus what tells two runs' calls apart: an IFileSystem path, an IFile read's range.
static void trace_call(const HostObj* o, u32 cmd, const void* in, u32 in_sz, const SfDispatchParams* d) {
    static const char* const kinds[] = { "?", "sd", "file", "dir" };
    fprintf(g_trace, "    ipc %s %u", kinds[o->kind <= HOST_DIR ? o->kind : 0], cmd);
    if (o->kind == HOST_SD && d->buffer_attrs.attr0 == (SfBufferAttr_HipcPointer | SfBufferAttr_In) &&
        d->buffers[0].ptr)
        fprintf(g_trace, " '%.*s'", (int)strnlen((const char*)d->buffers[0].ptr, d->buffers[0].size),
                (const char*)d->buffers[0].ptr);
    if (o->kind == HOST_FILE && cmd == 0 && in_sz >= 24) {
        s64 off;
        u64 size;
        memcpy(&off, (const u8*)in + 8, sizeof(off));
        memcpy(&size, (const u8*)in + 16, sizeof(size));
        fprintf(g_trace, " 0x%llx+0x%llx", (unsigned long long)off, (unsigned long long)size);
    }
    fputc('\n', g_trace);
}

Result serviceDispatchImpl(Service* s, u32 request_id,
                           const void* in_data, u32 in_data_size,
                           void* out_data, u32 out_data_size,
                           SfDispatchParams disp) {
    HostObj* o = s ? (HostObj*)s->host : NULL;
    if (!o)
        return HOSTFS_RC_BAD_HANDLE;
    if (g_trace)
        trace_call(o, request_id, in_data, in_data_size, &disp);
    switch (o->kind) {
    case HOST_SD:
        return sd_cmd(o, request_id, in_data, in_data_size, out_data, out_data_size, &disp);
    case HOST_FILE:
        return file_cmd(o, request_id, in_data, in_data_size, out_data, out_data_size, &disp);
    case HOST_DIR:
        return dir_cmd(o, request_id, in_data_size, out_data, out_data_size, &disp);
    }
    return HOSTFS_RC_BAD_HANDLE;
}

Result fsFsOpenFile(FsFileSystem* fs, const char* path, u32 mode, FsFile* out) {
    HostObj* sd = fs ? (HostObj*)fs->s.host : NULL;
    if (!sd || sd->kind != HOST_SD || !path)
        return HOSTFS_RC_BAD_HANDLE;
    char pbuf[FS_MAX_PATH] = {};
    snprintf(pbuf, sizeof(pbuf), "%s", path);
    if (g_trace)  // libnx's wrapper sends the same OpenFile (8) as nupRawFsOpenFile
        fprintf(g_trace, "    ipc sd 8 '%s'\n", pbuf);
    return open_file(sd, pbuf, sizeof(pbuf), mode, &out->s);
}

Result fsFileRead(FsFile* f, s64 off, void* buf, u64 read_size, u32 option, u64* bytes_read) {
    (void)option;
    HostObj* o = f ? (HostObj*)f->s.host : NULL;
    if (!o || o->kind != HOST_FILE)
        return HOSTFS_RC_BAD_HANDLE;
    if (g_trace)
        fprintf(g_trace, "    ipc file 0 0x%llx+0x%llx\n", (unsigned long long)off, (unsigned long long)read_size);
    u64 got = 0;
    const Result rc = read_file(o, off, buf, read_size, &got);
    if (bytes_read)
        *bytes_read = got;
    return rc;
}

Result fsFileGetSize(FsFile* f, s64* out) {
    HostObj* o = f ? (HostObj*)f->s.host : NULL;
    struct stat st;
    if (!o || o->kind != HOST_FILE)
        return HOSTFS_RC_BAD_HANDLE;
    if (fstat(o->fd, &st) != 0)
        return HOSTFS_RC_IO;
    *out = (s64)st.st_size;
    return 0;
}

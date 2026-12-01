// SPDX-License-Identifier: MIT
#include "log.h"
#include "nup.h"

#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/reent.h>

typedef struct {
    u32 magic;
    Handle handle;
    Thread* thread_ptr;
    struct _reent* reent;
    void* tls_tp;
} NupThreadVars;

#define NUP_THREADVARS_MAGIC 0x21545624u

volatile u64 g_bad_reent_callers[8] = {};
volatile u32 g_bad_reent_count = 0;

static struct _reent* safe_getreent(u64 caller) {
    u8* tls = (u8*)armGetTls();
    if (tls) {
        NupThreadVars* tv = (NupThreadVars*)(tls + 0x1E0);
        if (tv->magic == NUP_THREADVARS_MAGIC && tv->reent)
            return tv->reent;
    }
    u32 idx = __atomic_fetch_add(&g_bad_reent_count, 1, __ATOMIC_RELAXED);
    if (idx < 8)
        g_bad_reent_callers[idx] = caller;
    return _impure_ptr;
}

struct _reent* __wrap___getreent(void) {
    return safe_getreent((u64)(uintptr_t)__builtin_return_address(0));
}

struct _reent* __wrap___syscall_getreent(void) {
    return safe_getreent((u64)(uintptr_t)__builtin_return_address(0));
}

#define LOG_RING_SIZE 65536u

static FsFileSystem* g_log_sd = NULL;
static char g_log_path[FS_MAX_PATH] = {};
static FsFile g_log_file = {};
static bool g_log_open = false;
static bool g_log_handle_open = false;
static bool g_log_persistent = false;
static s64 g_log_pos = 0;
static NupSpinLock g_log_lock;

static char g_ring[LOG_RING_SIZE];
static u32 g_ring_head = 0;
static u32 g_ring_count = 0;

static bool log_write_raw_locked(const char* data, size_t len) {
    if (!g_log_open || !g_log_sd || !data || len == 0)
        return false;
    if (g_log_pos < 0 || len > (size_t)(INT64_MAX - g_log_pos))
        return false;
    if (g_log_handle_open) {
        if (R_SUCCEEDED(nupRawFileWrite(&g_log_file, g_log_pos, data, len, FsWriteOption_Flush))) {
            g_log_pos += (s64)len;
            nupRawFsCommit(g_log_sd);
            return true;
        }
        // The long-lived handle goes stale once the game starts hammering the
        // same SD filesystem (first save mount is the usual point). Dropping it
        // keeps the trace alive through open/write/close instead of going
        // silent, which used to look like a crash with no last line.
        serviceClose(&g_log_file.s);
        g_log_handle_open = false;
    }
    if (!g_log_path[0])
        return false;
    FsFile f = {};
    if (R_FAILED(nupRawFsOpenFile(g_log_sd, g_log_path, FsOpenMode_Write | FsOpenMode_Append, &f)))
        return false;
    const Result rc = nupRawFileWrite(&f, g_log_pos, data, len, FsWriteOption_Flush);
    serviceClose(&f.s);
    if (R_FAILED(rc))
        return false;
    g_log_pos += (s64)len;
    nupRawFsCommit(g_log_sd);
    return true;
}

static void ring_append_locked(const char* data, u32 len) {
    if (!data || len == 0)
        return;
    if (g_ring_head >= LOG_RING_SIZE || g_ring_count > LOG_RING_SIZE) {
        g_ring_head = 0;
        g_ring_count = 0;
    }
    if (len >= LOG_RING_SIZE) {
        data += (len - LOG_RING_SIZE);
        len = LOG_RING_SIZE;
        g_ring_head = 0;
        g_ring_count = 0;
    }
    const u32 avail = LOG_RING_SIZE - g_ring_count;
    if (len > avail) {
        const u32 drop = len - avail;
        g_ring_head = (g_ring_head + drop) % LOG_RING_SIZE;
        g_ring_count -= drop;
    }
    u32 tail = (g_ring_head + g_ring_count) % LOG_RING_SIZE;
    u32 first = LOG_RING_SIZE - tail;
    if (first > len) first = len;
    memcpy(g_ring + tail, data, first);
    if (len > first)
        memcpy(g_ring, data + first, len - first);
    g_ring_count += len;
}

static void ring_flush_locked(void) {
    if (!g_log_open || g_ring_count == 0)
        return;
    if (g_ring_head >= LOG_RING_SIZE || g_ring_count > LOG_RING_SIZE) {
        g_ring_head = 0;
        g_ring_count = 0;
        return;
    }
    while (g_ring_count > 0) {
        u32 chunk = LOG_RING_SIZE - g_ring_head;
        if (chunk > g_ring_count) chunk = g_ring_count;
        if (!log_write_raw_locked(g_ring + g_ring_head, chunk))
            break;
        g_ring_head = (g_ring_head + chunk) % LOG_RING_SIZE;
        g_ring_count -= chunk;
    }
}

void nupLogInit(FsFileSystem* sd, const char* path) {
    nupSpinLock(&g_log_lock);
    if (g_log_handle_open) {
        serviceClose(&g_log_file.s);
        memset(&g_log_file, 0, sizeof(g_log_file));
        g_log_handle_open = false;
    }
    __atomic_store_n(&g_log_open, false, __ATOMIC_RELEASE);
    g_log_sd = NULL;
    g_log_path[0] = '\0';
    g_log_persistent = false;
    g_log_pos = 0;
    g_ring_head = 0;
    g_ring_count = 0;
    if (!sd || !path) {
        nupSpinUnlock(&g_log_lock);
        return;
    }
    const size_t plen = strnlen(path, sizeof(g_log_path));
    if (plen == 0 || plen >= sizeof(g_log_path) || path[0] != '/' || path[plen - 1] == '/') {
        nupSpinUnlock(&g_log_lock);
        return;
    }
    fsFsCreateDirectory(sd, "/kaihen");
    // Ensure any parent subdirectories (e.g. /kaihen/audits, /kaihen/traces) exist
    {
        char dir[FS_MAX_PATH];
        memcpy(dir, path, plen);
        dir[plen] = '\0';
        for (size_t i = 1; i < plen; i++) {
            if (dir[i] == '/') {
                dir[i] = '\0';
                fsFsCreateDirectory(sd, dir);
                dir[i] = '/';
            }
        }
    }
    fsFsDeleteFile(sd, path);
    if (R_FAILED(fsFsCreateFile(sd, path, 0, 0))) {
        nupSpinUnlock(&g_log_lock);
        return;
    }
    g_log_sd = sd;
    memcpy(g_log_path, path, plen + 1);
    fsFsCommit(sd);
    __atomic_store_n(&g_log_open, true, __ATOMIC_RELEASE);
    nupSpinUnlock(&g_log_lock);
}

void nupLogSetPersistentHandle(bool keep_open) {
    nupSpinLock(&g_log_lock);
    if (g_log_open) {
        ring_flush_locked();
        if (keep_open && !g_log_handle_open && g_log_sd && g_log_path[0]) {
            if (R_SUCCEEDED(nupRawFsOpenFile(g_log_sd, g_log_path, FsOpenMode_Write | FsOpenMode_Append, &g_log_file)))
                g_log_handle_open = true;
        } else if (!keep_open && g_log_handle_open) {
            serviceClose(&g_log_file.s);
            memset(&g_log_file, 0, sizeof(g_log_file));
            g_log_handle_open = false;
        }
        g_log_persistent = keep_open;
    }
    nupSpinUnlock(&g_log_lock);
}

void nupLogBufferedf(const char* fmt, ...) {
    if (!fmt || !__atomic_load_n(&g_log_open, __ATOMIC_ACQUIRE))
        return;
    char buf[512];
    nupSpinLock(&g_log_lock);
    if (g_log_open) {
        va_list ap;
        va_start(ap, fmt);
        int n = _vsnprintf_r(_impure_ptr, buf, sizeof(buf), fmt, ap);
        va_end(ap);
        if (n > 0) {
            const u32 len = (u32)n < sizeof(buf) ? (u32)n : (u32)(sizeof(buf) - 1);
            ring_append_locked(buf, len);
        }
    }
    nupSpinUnlock(&g_log_lock);
}

void nupLogFlush(void) {
    if (!__atomic_load_n(&g_log_open, __ATOMIC_ACQUIRE))
        return;
    nupSpinLock(&g_log_lock);
    ring_flush_locked();
    nupSpinUnlock(&g_log_lock);
}

void nupLogf(const char* fmt, ...) {
    if (!fmt || !__atomic_load_n(&g_log_open, __ATOMIC_ACQUIRE))
        return;
    char buf[512];
    nupSpinLock(&g_log_lock);
    if (g_log_open) {
        ring_flush_locked();
        va_list ap;
        va_start(ap, fmt);
        int n = _vsnprintf_r(_impure_ptr, buf, sizeof(buf), fmt, ap);
        va_end(ap);
        if (n > 0) {
            const size_t len = (size_t)n < sizeof(buf) ? (size_t)n : (sizeof(buf) - 1);
            log_write_raw_locked(buf, len);
        }
    }
    nupSpinUnlock(&g_log_lock);
}

void nupLogClose(void) {
    nupSpinLock(&g_log_lock);
    if (g_log_open) {
        ring_flush_locked();
        if (g_log_handle_open) {
            fsFileFlush(&g_log_file);
            fsFileClose(&g_log_file);
            memset(&g_log_file, 0, sizeof(g_log_file));
            g_log_handle_open = false;
        }
        if (g_log_sd)
            fsFsCommit(g_log_sd);
        __atomic_store_n(&g_log_open, false, __ATOMIC_RELEASE);
        g_log_persistent = false;
        g_log_pos = 0;
        g_ring_head = 0;
        g_ring_count = 0;
        g_log_sd = NULL;
        g_log_path[0] = '\0';
    }
    nupSpinUnlock(&g_log_lock);
}

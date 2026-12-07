// SPDX-License-Identifier: MIT
// Thin diagnostic & startup compatibility wrappers.
// All FS, AOC/DLC, SM, ldr:ro, Heap, QueryMemoryInfo, and VAM interception is
// handled natively at the SVC/HIPC boundary in svc_entry.s + svc_hipc.c + vfs_romfs.c
// so 100% of Nintendo's SDK C++ code executes unmodified across all SDK versions.
#include "hooks.h"
#include "compat_alloc.h"
#include "quirks.h"
#include "diag.h"
#include "elf_loader.h"
#include "log.h"
#include "svc_hipc.h"
#include "trace.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

extern ModuleSet g_mods;
volatile u32 g_open_file_count = 0;

static NupRuntimeCapabilities g_caps = {};

// --- Diagnostics & Trace-Mode NVN proxy (zero overhead on Normal Launch) ---

static void (*real_init_libc1)(void) = NULL;
static void (*real_init_sdk_mod)(void) = NULL;
static void (*real_nninitStartup)(void) = NULL;
static void (*real_SetTlsAlloc)(void* (*)(size_t, size_t), void (*)(void*, size_t)) = NULL;
static bool g_tls_alloc_set = false;
static bool (*real_MapAliasStack)(const void*, void**, const void*, size_t) = NULL;
static char** (*real_GetHostArgv)(void) = NULL;
static u32 (*real_OpenPreselectedUser)(void*) = NULL;
static bool (*real_TryOpenPreselectedUser)(void*) = NULL;
static void (*real_NvInitializeGraphics)(void*, size_t) = NULL;
static AccountUid g_startup_uid = {};
static bool g_startup_uid_valid = false;
static void* (*real_NvnBootstrapLoader)(const char*) = NULL;
static void (*real_AbortImpl0)(void) = NULL;
static void (*real_AbortImplRes)(const u32*) = NULL;
static void (*real_AbortRes)(const u32*) = NULL;
static void (*real_VAbortImpl)(const char*, const char*, const char*, int,
                               const u32*, const void*, const char*, void*) = NULL;
static void (*real_StdAbort)(void) = NULL;
static void (*real_StdTerminate)(void) = NULL;
static void (*real_AssertFail)(const char*, const char*, int, const char*) = NULL;
static void (*real_LibcppVerboseAbort)(const char*, ...) = NULL;
static void (*real_ThrowSystemError)(int, const char*) = NULL;

static void* (*real_NvnDeviceGetProcAddress)(void*, const char*) = NULL;
static u8 (*real_nvnDeviceInitialize)(void*, const void*) = NULL;
static u8 (*real_nvnQueueInitialize)(void*, const void*) = NULL;
static u8 (*real_nvnWindowInitialize)(void*, const void*) = NULL;
static u8 (*real_nvnMemoryPoolInitialize)(void*, const void*) = NULL;
static void (*real_nvnQueuePresentTexture)(void*, void*, int) = NULL;
static void (*real_nvnQueueSubmitCommands)(void*, int, const u64*) = NULL;
static int (*real_nvnQueueGetError)(void*, void*) = NULL;
static u8 (*real_nvnProgramSetShaders)(void*, int, const void*) = NULL;
static u8 (*real_nvnProgramSetShadersExt)(void*, int, const void*) = NULL;

static u32 g_nvn_gpa_logs = 0;
static u32 g_nvn_mempool_calls = 0;
static u32 g_nvn_present_frames = 0;
static u32 g_nvn_submit_calls = 0;
static u32 g_nvn_shader_ok = 0;
static u32 g_nvn_shader_fail = 0;
static volatile u32 g_nvn_err_logged = 0;
static volatile u32 g_nvn_shader_ver_warned = 0;

// The PreselectedUser launch parameter is popped once per process, and libnx's
// accountInitialize pops it (hbmenu, this loader, any NRO before the game). The game's
// nn::account::OpenPreselectedUser then finds nothing and aborts. The loader owns the
// startup user instead: resolved here while libnx services are still up, and opened
// for the game by hook_OpenPreselectedUser.
static void resolve_startup_user(bool interactive) {
    memset(&g_startup_uid, 0, sizeof(g_startup_uid));
    g_startup_uid_valid = false;
    const char* src = NULL;
    const AccountUid* env_uid = envGetUserIdStorage();
    if (env_uid && accountUidIsValid(env_uid)) {
        g_startup_uid = *env_uid;
        src = "hbloader";
    } else {
        Result rc = accountInitialize(AccountServiceType_Application);
        if (R_SUCCEEDED(rc)) {
            if (R_SUCCEEDED(accountGetPreselectedUser(&g_startup_uid)) && accountUidIsValid(&g_startup_uid))
                src = "preselected";
            else if (interactive && R_SUCCEEDED(pselShowUserSelector(&g_startup_uid, &(PselUserSelectionSettings){0})) &&
                     accountUidIsValid(&g_startup_uid))
                src = "selector";
            else if (R_SUCCEEDED(accountGetLastOpenedUser(&g_startup_uid)) && accountUidIsValid(&g_startup_uid))
                src = "last-opened";
            accountExit();
        } else {
            nupLogf("[account] accountInitialize failed: 0x%x\n", rc);
        }
    }
    g_startup_uid_valid = src != NULL;
    if (g_startup_uid_valid)
        nupLogf("[account] startup user %016llx%016llx (%s)\n",
                (unsigned long long)g_startup_uid.uid[1], (unsigned long long)g_startup_uid.uid[0], src);
    else
        nupLogf("[account] no startup user found; OpenPreselectedUser left to the SDK\n");
}

// Returns nn::Result in w0: the game checks it right after the call and, on non-zero,
// cancels its network request and retries.
static u32 hook_OpenPreselectedUser(void* out_handle) {
    typedef u32 (*OpenUserFn)(void*, const AccountUid*);
    const OpenUserFn open_user = (OpenUserFn)(uintptr_t)elfFindSymbol(
        &g_mods, "_ZN2nn7account8OpenUserEPNS0_10UserHandleERKNS0_3UidE");
    if (g_startup_uid_valid && open_user) {
        const u32 rc = open_user(out_handle, &g_startup_uid);
        nupLogf("[account] OpenPreselectedUser -> OpenUser(%016llx%016llx) rc=0x%x\n",
                (unsigned long long)g_startup_uid.uid[1], (unsigned long long)g_startup_uid.uid[0], rc);
        if (rc == 0)
            return 0;
    } else if (g_startup_uid_valid) {
        nupLogf("[account] nn::account::OpenUser not found; falling back to the SDK\n");
    }
    return real_OpenPreselectedUser ? real_OpenPreselectedUser(out_handle) : MAKERESULT(Module_Libnx, LibnxError_NotFound);
}

static bool hook_TryOpenPreselectedUser(void* out_handle) {
    typedef u32 (*OpenUserFn)(void*, const AccountUid*);
    const OpenUserFn open_user = (OpenUserFn)(uintptr_t)elfFindSymbol(
        &g_mods, "_ZN2nn7account8OpenUserEPNS0_10UserHandleERKNS0_3UidE");
    if (g_startup_uid_valid && open_user) {
        const u32 rc = open_user(out_handle, &g_startup_uid);
        nupLogf("[account] TryOpenPreselectedUser -> OpenUser(%016llx%016llx) rc=0x%x\n",
                (unsigned long long)g_startup_uid.uid[1], (unsigned long long)g_startup_uid.uid[0], rc);
        if (rc == 0)
            return true;
    }
    return real_TryOpenPreselectedUser ? real_TryOpenPreselectedUser(out_handle) : false;
}

static void hook_NvInitializeGraphics(void* addr, size_t size) {
    if (g_quirks.nv_init_heap && addr && size > 0) {
        MemoryInfo mi = {};
        u32 pi = 0;
        if (R_SUCCEEDED(svcQueryMemory(&mi, &pi, (u64)(uintptr_t)addr)) &&
            mi.type != MemType_Heap && mi.type != MemType_CodeMutable) {
            void* shadow = nupSvcHipcAllocTransferHeap((u64)size);
            if (shadow) {
                nupLogf("[nv] InitializeGraphics(%p, 0x%llx) non-transferable type=0x%x -> heap %p\n",
                        addr, (unsigned long long)size, mi.type, shadow);
                addr = shadow;
            }
        }
    }
    if (real_NvInitializeGraphics)
        real_NvInitializeGraphics(addr, size);
}

void hooksInit(NupArchive* nup, FsFileSystem* sd,
               const NupRuntimeCapabilities* caps, Handle hen_sm_proxy, bool interactive) {
    if (caps) g_caps = *caps;
    else memset(&g_caps, 0, sizeof(g_caps));
    g_open_file_count = 0;
    g_nvn_gpa_logs = 0;
    g_nvn_mempool_calls = 0;
    g_nvn_present_frames = 0;
    g_nvn_submit_calls = 0;
    g_nvn_shader_ok = 0;
    g_nvn_shader_fail = 0;
    g_nvn_err_logged = 0;
    g_nvn_shader_ver_warned = 0;
    g_tls_alloc_set = false;
    resolve_startup_user(interactive);
    nupSvcHipcInit(nup, sd, caps, hen_sm_proxy);
}

void hooksSetNvHandle(Handle nv_session) {
    nupSvcHipcSetNvHandle(nv_session);
}

void hooksMarkCompatHeapEnd(void) {
    nupSvcHipcMarkCompatHeapEnd();
}

static void log_used_mem(const char* tag) {
    u64 used = 0, sys_used = 0, sys_tot = 0;
    svcGetInfo(&used, InfoType_UsedMemorySize, CUR_PROCESS_HANDLE, 0);
    svcGetInfo(&sys_used, InfoType_SystemResourceSizeUsed, CUR_PROCESS_HANDLE, 0);
    svcGetInfo(&sys_tot, InfoType_SystemResourceSizeTotal, CUR_PROCESS_HANDLE, 0);
    nupLogf("[mem] %s: used=0x%llx sysres=0x%llx/0x%llx\n",
            tag, (unsigned long long)used,
            (unsigned long long)sys_used, (unsigned long long)sys_tot);
}

static void hook_init_libc1(void) {
    nupLogf("[6/6] entering _init_libc1 @ %p\n", (void*)real_init_libc1);
    if (real_init_libc1) real_init_libc1();
    nupLogf("[6/6] _init_libc1 returned\n");
}

static void hook_init_sdk_mod(void) {
    nupOnBeforeInitSdkModule();
    elfInitSwitch1CompatParams(&g_mods);
    elfRunCompatInitArrays(&g_mods);
    hooksMarkCompatHeapEnd();
    nupLogf("[6/6] entering nninitInitializeSdkModule @ %p\n", (void*)real_init_sdk_mod);
    if (real_init_sdk_mod) real_init_sdk_mod();
    nupLogf("[6/6] nninitInitializeSdkModule returned\n");
    log_used_mem("after nninitInitializeSdkModule");
}

static bool hook_MapAliasStack(const void* self, void** out_stack, const void* stack, size_t stack_sz) {
    const bool ok = real_MapAliasStack ? real_MapAliasStack(self, out_stack, stack, stack_sz) : false;
    if (!ok) {
        const u64 sz = (u64)stack_sz;
        if (!out_stack || !stack || sz == 0 || sz > UINT64_MAX - 0x20000ULL)
            return false;
        u64 sr_addr = 0, sr_sz = 0;
        if (R_FAILED(svcGetInfo(&sr_addr, InfoType_StackRegionAddress, CUR_PROCESS_HANDLE, 0)) ||
            R_FAILED(svcGetInfo(&sr_sz, InfoType_StackRegionSize, CUR_PROCESS_HANDLE, 0)) ||
            !sr_addr || !sr_sz || sr_sz > UINT64_MAX - sr_addr)
            return false;
        u64 cur = sr_addr;
        const u64 end = sr_addr + sr_sz;
        const u64 min_span = sz + 0x20000ULL;
        for (int i = 0; i < 64 && cur < end; i++) {
            MemoryInfo mi = {};
            u32 pi = 0;
            if (R_FAILED(svcQueryMemory(&mi, &pi, cur)) || !mi.size || cur < mi.addr)
                break;
            if (cur - mi.addr >= mi.size)
                break;
            const bool wraps = mi.size > UINT64_MAX - mi.addr;
            const u64 mi_end = wraps ? end : (mi.addr + mi.size);
            const u64 lo = mi.addr < sr_addr ? sr_addr : mi.addr;
            const u64 hi = mi_end > end ? end : mi_end;
            if (mi.type == MemType_Unmapped && hi > lo && (hi - lo) >= min_span &&
                lo <= UINT64_MAX - 0x1ffffULL) {
                const u64 probe_dst = (lo + 0x10000ULL + 0xffffULL) & ~0xffffULL;
                if (probe_dst >= lo && probe_dst <= hi && sz <= hi - probe_dst &&
                    R_SUCCEEDED(svcMapMemory((void*)(uintptr_t)probe_dst, (void*)(uintptr_t)stack, stack_sz))) {
                    *out_stack = (void*)(uintptr_t)probe_dst;
                    nupLogf("[os] recovered MapAliasStack dst=0x%llx sz=0x%zx\n",
                            (unsigned long long)probe_dst, stack_sz);
                    return true;
                }
            }
            if (wraps || mi_end >= end)
                break;
            cur = mi_end;
        }
    }
    return ok;
}

static char g_safe_argv0[] = "";
static char* g_safe_argv[] = { g_safe_argv0, NULL };

static size_t host_argv_readable_span(u64 addr, size_t max) {
    if (addr < 0x10000ull)
        return 0;
    size_t span = 0;
    while (span < max) {
        const u64 cur = addr + span;
        if (cur < addr)
            break;
        MemoryInfo mi = {};
        u32 pi = 0;
        if (R_FAILED(svcQueryMemory(&mi, &pi, cur)) || !(mi.perm & Perm_R) || cur < mi.addr)
            break;
        const u64 off = cur - mi.addr;
        if (off >= mi.size)
            break;
        const u64 rem = mi.size - off;
        const size_t need = max - span;
        span += rem < (u64)need ? (size_t)rem : need;
    }
    return span;
}

static char** hook_GetHostArgv(void) {
    char** argv = real_GetHostArgv ? real_GetHostArgv() : NULL;
    const u64 argv_addr = (u64)(uintptr_t)argv;
    if (argv && (argv_addr & (_Alignof(char*) - 1u)) == 0 &&
        host_argv_readable_span(argv_addr, sizeof(char*)) == sizeof(char*)) {
        char* p0 = NULL;
        memcpy(&p0, argv, sizeof(p0));
        if (p0) {
            const size_t p0_span = host_argv_readable_span((u64)(uintptr_t)p0, 4096);
            if (p0_span > 0 && memchr(p0, '\0', p0_span) != NULL)
                return argv;
        }
    }
    return g_safe_argv;
}

static void hook_GetProcessNamePointer(const char** out_name, u64* out_len) {
    static const char fallback[] = "Application";
    const char* name = (g_caps.target_npdm_valid && g_caps.target_proc_name[0])
                           ? g_caps.target_proc_name : fallback;
    if (out_name) *out_name = name;
    if (out_len) *out_len = strlen(name);
}

static void hook_SetTlsAlloc(void* (*alloc_fn)(size_t, size_t), void (*free_fn)(void*, size_t)) {
    if (g_tls_alloc_set) {
        nupLogf("[hooks] skipped duplicate SetMemoryAllocatorForThreadLocal(%p, %p)\n",
                (void*)alloc_fn, (void*)free_fn);
        return;
    }
    g_tls_alloc_set = true;
    if (real_SetTlsAlloc)
        real_SetTlsAlloc(alloc_fn, free_fn);
}

static void hook_nninitStartup(void) {
    nupOnBeforeNninitStartup();
    nupLogf("[6/6] entering nninitStartup @ %p\n", (void*)real_nninitStartup);
    nupSvcHipcSetInStartup(true);
    if (real_nninitStartup) real_nninitStartup();
    nupCompatAllocSetMallocReady();
    nupSvcHipcSetInStartup(false);
    nupLogf("[6/6] nninitStartup returned!\n");
    log_used_mem("after nninitStartup");
}

static void log_gpu_remote_inline(u64* out_used, u64* out_tot) {
    u64 u = 0, t = 0;
    if (R_SUCCEEDED(svcGetInfo(&t, 31, CUR_PROCESS_HANDLE, 0)))
        svcGetInfo(&u, 32, CUR_PROCESS_HANDLE, 0);
    if (out_used) *out_used = u;
    if (out_tot) *out_tot = t;
}

static bool hooks_is_readable(u64 addr, u64 sz) {
    if (!addr || addr < 0x10000ull) return false;
    MemoryInfo mi = {};
    u32 pi = 0;
    if (R_FAILED(svcQueryMemory(&mi, &pi, addr))) return false;
    if (!(mi.perm & Perm_R) || addr < mi.addr) return false;
    const u64 off = addr - mi.addr;
    return off < mi.size && sz <= mi.size - off;
}

static void check_compat2_shader_version(int count, const void* stageData) {
    if (!g_caps.has_compat2 || !stageData || count <= 0)
        return;
    if (__atomic_load_n(&g_nvn_shader_ver_warned, __ATOMIC_RELAXED))
        return;
    if (!hooks_is_readable((u64)(uintptr_t)stageData, 16))
        return;
    const u64 ctrl = *(const u64*)((const u8*)stageData + 8);
    if (!ctrl || !hooks_is_readable(ctrl, 12))
        return;
    const u32 magic = *(const u32*)(uintptr_t)(ctrl + 0);
    const u32 ver   = *(const u32*)(uintptr_t)(ctrl + 4);
    const u32 sub   = *(const u32*)(uintptr_t)(ctrl + 8);
    if (magic == 0x98761234u && ver != 1u) {
        if (__atomic_exchange_n(&g_nvn_shader_ver_warned, 1u, __ATOMIC_RELAXED) == 0u) {
            nupLogf("!!! [nvn] COMPAT2 SHADER VERSION MISMATCH: magic=0x%08x ver=%u subver=%u "
                    "(compat2 requires ver=1 Maxwell; ver=201 is Switch 2 Ampere - check RomFS / launch program1)\n",
                    magic, ver, sub);
            nupLogFlush();
        }
    }
}

static u8 wrap_nvnDeviceInitialize(void* dev, const void* builder) {
    u64 gu = 0, gt = 0;
    log_gpu_remote_inline(&gu, &gt);
    const u8 ok = real_nvnDeviceInitialize ? real_nvnDeviceInitialize(dev, builder) : 0;
    log_gpu_remote_inline(&gu, &gt);
    nupLogf("[nvn] nvnDeviceInitialize(dev=%p) -> %u (gpu=%llu/%llu MiB)\n",
            dev, (unsigned)ok, (unsigned long long)(gu >> 20), (unsigned long long)(gt >> 20));
    return ok;
}

static u8 wrap_nvnQueueInitialize(void* q, const void* builder) {
    const u8 ok = real_nvnQueueInitialize ? real_nvnQueueInitialize(q, builder) : 0;
    u64 gu = 0, gt = 0;
    log_gpu_remote_inline(&gu, &gt);
    nupLogf("[nvn] nvnQueueInitialize(q=%p) -> %u (gpu=%llu/%llu MiB)\n",
            q, (unsigned)ok, (unsigned long long)(gu >> 20), (unsigned long long)(gt >> 20));
    return ok;
}

static u8 wrap_nvnWindowInitialize(void* w, const void* builder) {
    const u8 ok = real_nvnWindowInitialize ? real_nvnWindowInitialize(w, builder) : 0;
    nupLogf("[nvn] nvnWindowInitialize(w=%p) -> %u\n", w, (unsigned)ok);
    return ok;
}

static u8 wrap_nvnMemoryPoolInitialize(void* pool, const void* builder) {
    const u8 ok = real_nvnMemoryPoolInitialize ? real_nvnMemoryPoolInitialize(pool, builder) : 0;
    const u32 n = __atomic_add_fetch(&g_nvn_mempool_calls, 1u, __ATOMIC_RELAXED);
    if (!ok || n == 1 || n == 16 || (n >= 64 && (n & (n - 1u)) == 0u)) {
        u64 gu = 0, gt = 0;
        log_gpu_remote_inline(&gu, &gt);
        nupLogf("[nvn] nvnMemoryPoolInitialize #%u -> %u%s (gpu=%llu/%llu MiB)\n",
                n, (unsigned)ok, ok ? "" : " [FAILED]",
                (unsigned long long)(gu >> 20), (unsigned long long)(gt >> 20));
    }
    return ok;
}

static u8 wrap_nvnProgramSetShaders(void* prog, int count, const void* stageData) {
    check_compat2_shader_version(count, stageData);
    const u8 ok = real_nvnProgramSetShaders ? real_nvnProgramSetShaders(prog, count, stageData) : 0;
    if (ok) __atomic_add_fetch(&g_nvn_shader_ok, 1u, __ATOMIC_RELAXED);
    else __atomic_add_fetch(&g_nvn_shader_fail, 1u, __ATOMIC_RELAXED);
    return ok;
}

static u8 wrap_nvnProgramSetShadersExt(void* prog, int count, const void* stageData) {
    check_compat2_shader_version(count, stageData);
    const u8 ok = real_nvnProgramSetShadersExt ? real_nvnProgramSetShadersExt(prog, count, stageData) : 0;
    if (ok) __atomic_add_fetch(&g_nvn_shader_ok, 1u, __ATOMIC_RELAXED);
    else __atomic_add_fetch(&g_nvn_shader_fail, 1u, __ATOMIC_RELAXED);
    return ok;
}

static void wrap_nvnQueueSubmitCommands(void* q, int numCommands, const u64* handles) {
    const u32 s = __atomic_add_fetch(&g_nvn_submit_calls, 1u, __ATOMIC_RELAXED);
    if (real_nvnQueueSubmitCommands) real_nvnQueueSubmitCommands(q, numCommands, handles);
    if (s == 1 && !g_nvn_err_logged && real_nvnQueueGetError) {
        u64 info[8] = {};
        const int err = real_nvnQueueGetError(q, info);
        if (err != 0) {
            g_nvn_err_logged = 1;
            nupLogf("!!! [nvn] nvnQueueGetError after submit #1 -> err=%d (shaders=%u/%u pools=%u)\n",
                    err, g_nvn_shader_ok, g_nvn_shader_fail, g_nvn_mempool_calls);
            nupLogFlush();
        }
    }
}

static void wrap_nvnQueuePresentTexture(void* q, void* w, int idx) {
    const u32 f = __atomic_add_fetch(&g_nvn_present_frames, 1u, __ATOMIC_RELAXED);
    if (f <= 3 || f == 10 || f == 60 || (f % 300u) == 0u) {
        u64 gu = 0, gt = 0;
        log_gpu_remote_inline(&gu, &gt);
        nupLogf("[nvn] Present frame #%u (submits=%u shaders=%u/%u gpu=%llu/%llu MiB)\n",
                f, g_nvn_submit_calls, g_nvn_shader_ok, g_nvn_shader_fail,
                (unsigned long long)(gu >> 20), (unsigned long long)(gt >> 20));
    }
    if (real_nvnQueuePresentTexture) real_nvnQueuePresentTexture(q, w, idx);
}

// A null NVN entry point the game calls anyway is an Instruction Abort (2168-0001) with
// no log line: name every null lookup (first 64; extension probes may be null legally).
static volatile u32 g_nvn_null_logs = 0;
static void log_null_nvn_proc(const char* via, const char* name, void* caller) {
    if (__atomic_fetch_add(&g_nvn_null_logs, 1, __ATOMIC_RELAXED) >= 64)
        return;
    char cs[48];
    nupFmtAddrMod((u64)(uintptr_t)caller, cs, sizeof(cs));
    nupLogf("[nvn] %s('%s') -> NULL (from %s)\n", via, name ? name : "(null)", cs);
}

static void* hook_NvnDeviceGetProcAddress(void* dev, const char* name) {
    void* fn = real_NvnDeviceGetProcAddress ? real_NvnDeviceGetProcAddress(dev, name) : NULL;
    if (!fn)
        log_null_nvn_proc("nvnDeviceGetProcAddress", name, __builtin_return_address(0));
    if (nupTraceIsEnabled() && name && name[0] && fn) {
        g_nvn_gpa_logs++;
        if (strcmp(name, "nvnDeviceInitialize") == 0) { real_nvnDeviceInitialize = (u8 (*)(void*, const void*))fn; return (void*)wrap_nvnDeviceInitialize; }
        if (strcmp(name, "nvnQueueInitialize") == 0) { real_nvnQueueInitialize = (u8 (*)(void*, const void*))fn; return (void*)wrap_nvnQueueInitialize; }
        if (strcmp(name, "nvnWindowInitialize") == 0) { real_nvnWindowInitialize = (u8 (*)(void*, const void*))fn; return (void*)wrap_nvnWindowInitialize; }
        if (strcmp(name, "nvnMemoryPoolInitialize") == 0) { real_nvnMemoryPoolInitialize = (u8 (*)(void*, const void*))fn; return (void*)wrap_nvnMemoryPoolInitialize; }
        if (strcmp(name, "nvnQueuePresentTexture") == 0) { real_nvnQueuePresentTexture = (void (*)(void*, void*, int))fn; return (void*)wrap_nvnQueuePresentTexture; }
        if (strcmp(name, "nvnQueueSubmitCommands") == 0) { real_nvnQueueSubmitCommands = (void (*)(void*, int, const u64*))fn; return (void*)wrap_nvnQueueSubmitCommands; }
        if (strcmp(name, "nvnQueueGetError") == 0) { real_nvnQueueGetError = (int (*)(void*, void*))fn; }
        if (strcmp(name, "nvnProgramSetShaders") == 0) { real_nvnProgramSetShaders = (u8 (*)(void*, int, const void*))fn; return (void*)wrap_nvnProgramSetShaders; }
        if (strcmp(name, "nvnProgramSetShadersExt") == 0) { real_nvnProgramSetShadersExt = (u8 (*)(void*, int, const void*))fn; return (void*)wrap_nvnProgramSetShadersExt; }
        const u64 tramp = nupTraceWrapDynamicProc("nvn_gpa", name, (u64)(uintptr_t)fn);
        if (tramp) return (void*)(uintptr_t)tramp;
    }
    return fn;
}

static void* hook_NvnBootstrapLoader(const char* name) {
    void* p = real_NvnBootstrapLoader ? real_NvnBootstrapLoader(name) : NULL;
    if (!p)
        log_null_nvn_proc("nvnBootstrapLoader", name, __builtin_return_address(0));
    if (nupTraceIsEnabled() && name && strcmp(name, "nvnDeviceGetProcAddress") == 0 && p) {
        real_NvnDeviceGetProcAddress = (void* (*)(void*, const char*))p;
        return (void*)hook_NvnDeviceGetProcAddress;
    }
    return p;
}

// --- Abort / crash diagnostics ---

typedef struct {
    const char* ptr;
    int len;
} SafeStr;

static size_t hooks_readable_span(u64 addr, size_t max) {
    if (addr < 0x10000ull)
        return 0;
    size_t span = 0;
    while (span < max) {
        const u64 cur = addr + span;
        if (cur < addr)
            break;
        MemoryInfo mi = {};
        u32 pi = 0;
        if (R_FAILED(svcQueryMemory(&mi, &pi, cur)) || !(mi.perm & Perm_R) || cur < mi.addr)
            break;
        const u64 off = cur - mi.addr;
        if (off >= mi.size)
            break;
        const u64 rem = mi.size - off;
        span += rem < (u64)(max - span) ? (size_t)rem : max - span;
    }
    return span;
}

static SafeStr safe_cstr(const char* p) {
    if (!p || (u64)(uintptr_t)p < 0x10000ull)
        return (SafeStr){ "<null>", (int)(sizeof("<null>") - 1) };
    const size_t span = hooks_readable_span((u64)(uintptr_t)p, 80);
    if (span == 0)
        return (SafeStr){ "<unreadable>", (int)(sizeof("<unreadable>") - 1) };
    if (!p[0])
        return (SafeStr){ "\"\"", (int)(sizeof("\"\"") - 1) };
    return (SafeStr){ p, (int)span };
}

static void hook_AbortImpl0(void) {
    const u64 caller = (u64)(uintptr_t)__builtin_return_address(0);
    nupLogBacktrace("nn::diag::detail::AbortImpl()", caller, 0, 0);
    if (real_AbortImpl0) real_AbortImpl0();
}

static void hook_AbortImplRes(const u32* res) {
    const u64 caller = (u64)(uintptr_t)__builtin_return_address(0);
    u32 val = (res && hooks_is_readable((u64)(uintptr_t)res, 4)) ? *res : 0;
    nupLogf("!!! AbortImpl(Result): val=0x%x (mod=%u desc=%u)\n", val, R_MODULE(val), R_DESCRIPTION(val));
    nupLogBacktrace("nn::diag::detail::AbortImpl(Result)", caller, val, (u64)(uintptr_t)res);
    if (real_AbortImplRes) real_AbortImplRes(res);
}

static void hook_AbortRes(const u32* res) {
    const u64 caller = (u64)(uintptr_t)__builtin_return_address(0);
    u32 val = (res && hooks_is_readable((u64)(uintptr_t)res, 4)) ? *res : 0;
    nupLogf("!!! Abort(Result): val=0x%x (mod=%u desc=%u)\n", val, R_MODULE(val), R_DESCRIPTION(val));
    nupLogBacktrace("nn::diag::detail::Abort(Result)", caller, val, (u64)(uintptr_t)res);
    if (real_AbortRes) real_AbortRes(res);
}

static void hook_VAbortImpl(const char* expr, const char* func, const char* file, int line,
                            const u32* res, const void* exc, const char* fmt, void* ap_ptr) {
    const u64 caller = (u64)(uintptr_t)__builtin_return_address(0);
    u64 tid = 0;
    svcGetThreadId(&tid, CUR_THREAD_HANDLE);
    u32 rval = 0;
    bool has_res = false;
    if (res && hooks_is_readable((u64)(uintptr_t)res, 4)) {
        rval = *res;
        has_res = true;
    }
    const SafeStr s_expr = safe_cstr(expr);
    const SafeStr s_func = safe_cstr(func);
    const SafeStr s_file = safe_cstr(file);
    const SafeStr s_fmt  = safe_cstr(fmt);
    nupLogf("!!! VAbortImpl tid=%llu expr='%.*s' func='%.*s' file='%.*s':%d res=%s(0x%x mod=%u desc=%u) exc=%p fmt='%.*s'\n",
            (unsigned long long)tid,
            s_expr.len, s_expr.ptr,
            s_func.len, s_func.ptr,
            s_file.len, s_file.ptr,
            line,
            has_res ? "YES" : "NO", rval, R_MODULE(rval), R_DESCRIPTION(rval), exc,
            s_fmt.len, s_fmt.ptr);
    if (fmt && ap_ptr && hooks_is_readable((u64)(uintptr_t)ap_ptr, sizeof(va_list))) {
        const size_t fmt_span = hooks_readable_span((u64)(uintptr_t)fmt, 512);
        if (fmt_span > 1 && fmt[0] && memchr(fmt, '\0', fmt_span) != NULL) {
            char msg[256];
            msg[0] = '\0';
            va_list ap_copy;
            va_copy(ap_copy, *(va_list*)ap_ptr);
            const int n = _vsnprintf_r(_impure_ptr, msg, sizeof(msg), fmt, ap_copy);
            va_end(ap_copy);
            if (n >= 0) {
                msg[sizeof(msg) - 1] = '\0';
                nupLogf("!!! VAbortImpl msg: '%.240s'\n", msg);
            }
        }
    }
    nupLogBacktrace("nn::diag::detail::VAbortImpl", caller, rval, (u64)line);
    if (real_VAbortImpl) real_VAbortImpl(expr, func, file, line, res, exc, fmt, ap_ptr);
}

static void hook_StdAbort(void) {
    const u64 caller = (u64)(uintptr_t)__builtin_return_address(0);
    nupDiagDumpAbortContext(caller);
    nupLogBacktrace("abort()", caller, 0, 0);
    if (real_StdAbort) real_StdAbort();
}

static void hook_StdTerminate(void) {
    const u64 caller = (u64)(uintptr_t)__builtin_return_address(0);
    nupLogBacktrace("std::terminate()", caller, 0, 0);
    if (real_StdTerminate) real_StdTerminate();
}

static void hook_AssertFail(const char* expr, const char* file, int line, const char* func) {
    const u64 caller = (u64)(uintptr_t)__builtin_return_address(0);
    nupLogf("!!! __assert_fail: expr='%s' file='%s':%d func='%s'\n",
            expr ? expr : "?", file ? file : "?", line, func ? func : "?");
    nupLogBacktrace("__assert_fail", caller, (u64)line, 0);
    if (real_AssertFail) real_AssertFail(expr, file, line, func);
}

static void hook_LibcppVerboseAbort(const char* fmt, ...) {
    const u64 caller = (u64)(uintptr_t)__builtin_return_address(0);
    char msg[256] = "?";
    if (fmt) {
        va_list ap;
        va_start(ap, fmt);
        vsnprintf(msg, sizeof(msg), fmt, ap);
        va_end(ap);
    }
    nupLogf("!!! __libcpp_verbose_abort: %s\n", msg);
    nupLogBacktrace("__libcpp_verbose_abort", caller, 0, 0);
    // The original varargs can't be forwarded, so hand over the formatted text.
    if (real_LibcppVerboseAbort) real_LibcppVerboseAbort("%s", msg);
}

static void hook_ThrowSystemError(int ev, const char* what) {
    const u64 caller = (u64)(uintptr_t)__builtin_return_address(0);
    nupLogf("!!! __throw_system_error: ev=%d what='%s'\n", ev, what ? what : "?");
    nupLogBacktrace("__throw_system_error", caller, (u64)ev, 0);
    if (real_ThrowSystemError) real_ThrowSystemError(ev, what);
}

// --- Minimal Diagnostic Registry (zero HLE for FS / AOC / SM / OS / RO) ---

typedef struct {
    const char* sym_name;
    void* hook_fn;
    void** real_slot;
    HookProviderKind provider;
    bool terminal_for_compat;
} HookProviderEntry;

#define PROV_WRAP(sym, fn, real, prov, term) { (sym), (void*)(fn), (void**)&(real), (prov), (term) }

static const HookProviderEntry g_hook_registry[] = {
    PROV_WRAP("_init_libc1", hook_init_libc1, real_init_libc1, HOOK_PROV_SVC, false),
    PROV_WRAP("nninitInitializeSdkModule", hook_init_sdk_mod, real_init_sdk_mod, HOOK_PROV_SVC, false),
    PROV_WRAP("nninitStartup", hook_nninitStartup, real_nninitStartup, HOOK_PROV_SVC, false),
    PROV_WRAP("_ZN2nn2os32SetMemoryAllocatorForThreadLocalEPFPvmmEPFvS1_mE", hook_SetTlsAlloc, real_SetTlsAlloc, HOOK_PROV_SVC, false),
    PROV_WRAP("_ZNK2nn2os6detail26ThreadManagerImplByHorizon13MapAliasStackEPPvPKvm", hook_MapAliasStack, real_MapAliasStack, HOOK_PROV_SVC, false),
    PROV_WRAP("_ZN2nn2os11GetHostArgvEv", hook_GetHostArgv, real_GetHostArgv, HOOK_PROV_SVC, false),
    PROV_WRAP("_ZN2nn7account19OpenPreselectedUserEPNS0_10UserHandleE", hook_OpenPreselectedUser, real_OpenPreselectedUser, HOOK_PROV_SVC, false),
    PROV_WRAP("_ZN2nn7account22TryOpenPreselectedUserEPNS0_10UserHandleE", hook_TryOpenPreselectedUser, real_TryOpenPreselectedUser, HOOK_PROV_SVC, false),
    PROV_WRAP("_ZN2nv18InitializeGraphicsEPvm", hook_NvInitializeGraphics, real_NvInitializeGraphics, HOOK_PROV_SVC, false),
    { "_ZN2nn4diag6detail21GetProcessNamePointerEPPKcPm", (void*)hook_GetProcessNamePointer, NULL, HOOK_PROV_SVC, true },
    // NOTE: Never hook nnMain — sdk's __nnmusl_init_dso checks GOT[nnMain] against
    // [text_start, text_end) to recognize the main DSO and initialize ELF PT_TLS.
    PROV_WRAP("nvnBootstrapLoader", hook_NvnBootstrapLoader, real_NvnBootstrapLoader, HOOK_PROV_SVC, false),
    PROV_WRAP("_ZN2nn4diag6detail9AbortImplEv", hook_AbortImpl0, real_AbortImpl0, HOOK_PROV_SVC, false),
    PROV_WRAP("_ZN2nn4diag6detail9AbortImplEPKNS_6ResultE", hook_AbortImplRes, real_AbortImplRes, HOOK_PROV_SVC, false),
    PROV_WRAP("_ZN2nn4diag6detail5AbortEPKNS_6ResultE", hook_AbortRes, real_AbortRes, HOOK_PROV_SVC, false),
    PROV_WRAP("_ZN2nn4diag6detail10VAbortImplEPKcS3_S3_iPKNS_6ResultEPKNS_2os17UserExceptionInfoES3_RSt9__va_list", hook_VAbortImpl, real_VAbortImpl, HOOK_PROV_SVC, false),
    PROV_WRAP("abort", hook_StdAbort, real_StdAbort, HOOK_PROV_SVC, false),
    PROV_WRAP("_ZSt9terminatev", hook_StdTerminate, real_StdTerminate, HOOK_PROV_SVC, false),
    PROV_WRAP("__assert_fail", hook_AssertFail, real_AssertFail, HOOK_PROV_SVC, false),
    PROV_WRAP("_ZNSt3__122__libcpp_verbose_abortEPKcz", hook_LibcppVerboseAbort, real_LibcppVerboseAbort, HOOK_PROV_SVC, false),
    PROV_WRAP("_ZNSt3__120__throw_system_errorEiPKc", hook_ThrowSystemError, real_ThrowSystemError, HOOK_PROV_SVC, false),
};

static const HookProviderEntry* find_registry_entry(const char* sym_name) {
    if (!sym_name || !sym_name[0])
        return NULL;
    const size_t n = sizeof(g_hook_registry) / sizeof(g_hook_registry[0]);
    for (size_t i = 0; i < n; i++) {
        if (strcmp(sym_name, g_hook_registry[i].sym_name) == 0)
            return &g_hook_registry[i];
    }
    return NULL;
}

const char* hooksProviderName(HookProviderKind kind) {
    switch (kind) {
    case HOOK_PROV_FS:    return "FS";
    case HOOK_PROV_AOC:   return "AOC";
    case HOOK_PROV_MEM:   return "MEM";
    case HOOK_PROV_ALLOC: return "ALLOC";
    case HOOK_PROV_RTLD:  return "RTLD";
    case HOOK_PROV_SVC:   return "SVC";
    default:              return "NONE";
    }
}

HookProviderKind hooksQueryProvider(const char* sym_name, bool* out_terminal_for_compat) {
    const HookProviderEntry* e = find_registry_entry(sym_name);
    if (!e) {
        if (out_terminal_for_compat) *out_terminal_for_compat = false;
        return HOOK_PROV_NONE;
    }
    if (out_terminal_for_compat) *out_terminal_for_compat = e->terminal_for_compat;
    return e->provider;
}

u64 hooksResolve(const char* sym_name, u64 real_addr) {
    const HookProviderEntry* e = find_registry_entry(sym_name);
    if (!e)
        return 0;
    if (real_addr && e->real_slot)
        *e->real_slot = (void*)(uintptr_t)real_addr;
    return (u64)(uintptr_t)e->hook_fn;
}

u32 hooksLookupNextForCompat(uintptr_t* out_addr, const char* sym_name) {
    if (!out_addr || !sym_name || !sym_name[0])
        return MAKERESULT(22, 5); // 0xa16 (nn::ro SymbolNotFound)

    const u64 caller = (u64)(uintptr_t)__builtin_return_address(0);
    const char* caller_mod = "?";
    const char* found_mod = "?";
    u64 addr = elfFindSymbolAfterAddr(&g_mods, caller, sym_name, &caller_mod, &found_mod);
    if (!addr) {
        char caller_s[64];
        nupFmtAddrMod(caller, caller_s, sizeof(caller_s));
        nupLogf("[compat] LookupNextSymbolForCompat('%s' from %s @ %s) -> NOT FOUND\n",
                sym_name, caller_mod, caller_s);
        *out_addr = 0;
        return MAKERESULT(22, 5);
    }
    if (nupTraceIsEnabled()) {
        nupLogBufferedf("[compat_next] '%s' (%s -> %s) -> 0x%llx\n",
                        sym_name, caller_mod, found_mod, (unsigned long long)addr);
        const u64 tramp = nupTraceWrapPlt("compat_next", sym_name, addr);
        if (tramp)
            addr = tramp;
    }
    *out_addr = (uintptr_t)addr;
    return 0;
}

// SPDX-License-Identifier: MIT
#include "trace.h"
#include "log.h"
#include "nup.h"

#include <stdio.h>
#include <string.h>

extern const u8 nup_trace_tramp_table[];

typedef struct {
    u64 target;
    const char* name;
    const char* mod_name;
    volatile u32 hits;
    u32 logged;
    u32 rate_prev; // hits at the last [trace-rate] report
    u64 first_x0;
    u64 first_x1;
    u64 first_lr;
} TraceSlot;

typedef struct {
    volatile u64 seq;       // 0 while writer active; nonzero = committed sequence
    u32 slot_idx;
    u32 reserved;
    u64 caller_lr;
    u64 x0;
    u64 x1;
    u64 x2;
    u64 x3;
    u64 timestamp;          // CNTPCT_EL0
} TraceRingEntry;

static bool g_trace_enabled = false;
static const ModuleSet* g_trace_mods = NULL;
static TraceSlot g_slots[NUP_TRACE_MAX_SLOTS];
static u32 g_rate_last_ms = 0;
static u32 g_slot_count = 0;
// alloc_slot() can run on game threads (nvnDeviceGetProcAddress hook) at the
// same time as the loader thread, so slot allocation is serialized.
static NupSpinLock g_slot_lock;
static u32 g_overflow_count = 0;

// Persistent string copies for dynamic procs (e.g. nvnDeviceGetProcAddress) whose
// caller-supplied name strings may live in temporary stack buffers.
#define MAX_DYN_NAME_STORAGE 8192u
static char g_dyn_names[MAX_DYN_NAME_STORAGE];
static u32 g_dyn_name_pos = 0;

static TraceRingEntry g_ring[NUP_TRACE_RING_SIZE];
static volatile u64 g_ring_seq = 0;
static u64 g_last_drained_seq = 0;
static u64 g_dropped_total = 0;

static u64 g_hb_last_seq = 0;
static u32 g_hb_inactive_ms = 0;
static bool g_hb_snapshot_dumped = false;

static inline u64 read_cntpct(void) {
    u64 v = 0;
    __asm__ volatile("mrs %0, cntpct_el0" : "=r"(v));
    return v;
}

void nupTraceReset(bool enabled) {
    g_trace_enabled = enabled;
    g_trace_mods = NULL;
    g_slot_count = 0;
    g_overflow_count = 0;
    g_dyn_name_pos = 0;
    g_ring_seq = 0;
    g_last_drained_seq = 0;
    g_dropped_total = 0;
    g_hb_last_seq = 0;
    g_rate_last_ms = 0;
    g_hb_inactive_ms = 0;
    g_hb_snapshot_dumped = false;
    memset(g_slots, 0, sizeof(g_slots));
    memset(g_ring, 0, sizeof(g_ring));
}

bool nupTraceIsEnabled(void) {
    return g_trace_enabled;
}

void nupTraceSetModules(const ModuleSet* set) {
    g_trace_mods = set;
}

u32 nupTraceSlotCount(void) {
    return g_slot_count;
}

u32 nupTraceOverflowCount(void) {
    return g_overflow_count;
}

u64 nupTraceTotalSeq(void) {
    return __atomic_load_n(&g_ring_seq, __ATOMIC_ACQUIRE);
}

u64 nupTraceDroppedCount(void) {
    return g_dropped_total;
}

static bool is_noisy_symbol(const char* name) {
    static const char* const skip_substrs[] = {
        "LockMutex", "UnlockMutex", "TryLockMutex", "IsMutexLocked",
        "LockBusyMutex", "UnlockBusyMutex", "TryLockBusyMutex",
        "LockLightLock", "UnlockLightLock", "TryLockLightLock",
        "LockRecursiveMutex", "UnlockRecursiveMutex",
        "SignalEvent", "ClearEvent", "TryWaitEvent",
        "VibrationPlayer", "VibrationNode", "VibrationValue",
        "GetCurrentThread", "GetSystemTick", "ConvertToTimeSpan",
        "GetTlsValue", "SetTlsValue",
        "GetCurrentProcessorNumber",
        "YieldThread", "SleepThread",
        "GetStandardAllocator", "Allocate", "Free",
        NULL
    };
    const bool keep_alloc = (strstr(name, "AddressRegion") != NULL ||
                             strstr(name, "MemoryPages") != NULL ||
                             strstr(name, "MemoryBlock") != NULL ||
                             strstr(name, "UnitHeap") != NULL ||
                             strstr(name, "TlsSlot") != NULL);
    for (int i = 0; skip_substrs[i]; i++) {
        if (keep_alloc && (strcmp(skip_substrs[i], "Allocate") == 0 || strcmp(skip_substrs[i], "Free") == 0))
            continue;
        if (strstr(name, skip_substrs[i]) != NULL)
            return true;
    }
    return false;
}

bool nupTraceShouldWrap(const char* mod_name, const char* name) {
    if (!name || !name[0])
        return false;
    if (mod_name && strcmp(mod_name, "sdk") == 0)
        return false;
    if (is_noisy_symbol(name))
        return false;

    const bool is_compat = (mod_name && (strcmp(mod_name, "compat1") == 0 || strcmp(mod_name, "compat2") == 0));
    if (is_compat) {
        return (strncmp(name, "_ZN2nn", 6) == 0 ||
                strncmp(name, "_ZNK2nn", 7) == 0 ||
                strncmp(name, "nnos", 4) == 0 ||
                strncmp(name, "nninit", 6) == 0 ||
                strncmp(name, "nvn", 3) == 0 ||
                strncmp(name, "pfnc_nvn", 8) == 0 ||
                strncmp(name, "_ZN7android", 11) == 0);
    }

    static const char* const prefixes[] = {
        "_ZN2nn2fs", "_ZNK2nn2fs",
        "_ZN2nn3aoc", "_ZNK2nn3aoc",
        "_ZN2nn2oe", "_ZNK2nn2oe",
        "_ZN2nn2am", "_ZNK2nn2am",
        "_ZN2nn2sm", "_ZNK2nn2sm",
        "_ZN2nn2os", "_ZNK2nn2os",
        "_ZN2nn3mem", "_ZNK2nn3mem",
        "_ZN2nn4lmem", "_ZNK2nn4lmem",
        "_ZN2nn2vi", "_ZNK2nn2vi",
        "_ZN2nn2nv", "_ZNK2nn2nv",
        "_ZN2nn7account", "_ZNK2nn7account",
        "_ZN2nn4init", "_ZN2nn4diag",
        "_ZN2nn6compat", "_ZN2nn2ro",
        "_ZN2nn5audio", "_ZN2nn3hid",
        "_ZN2nn4nifm", "_ZN2nn6socket",
        "_ZN2nn4time", "_ZN2nn8settings",
        "nninit", "nvn", "egl", "_ZN2nv",
        NULL
    };
    for (int i = 0; prefixes[i]; i++) {
        if (strncmp(name, prefixes[i], strlen(prefixes[i])) == 0)
            return true;
    }
    return false;
}

static u64 alloc_slot_locked(const char* mod_name, const char* sym_name, u64 target_addr, bool copy_name) {
    for (u32 i = 0; i < g_slot_count; i++) {
        if (g_slots[i].target == target_addr && strcmp(g_slots[i].name, sym_name) == 0) {
            return (u64)(uintptr_t)(nup_trace_tramp_table + (size_t)i * 8u);
        }
    }
    if (g_slot_count >= NUP_TRACE_MAX_SLOTS) {
        g_overflow_count++;
        if (g_overflow_count <= 8) {
            nupLogf("[trace] WARNING: trampoline pool FULL (%u/%u), omitted [%s] %s\n",
                    g_slot_count, NUP_TRACE_MAX_SLOTS, mod_name ? mod_name : "?", sym_name);
        }
        return 0;
    }

    const char* stored_name = sym_name;
    if (copy_name) {
        const size_t nlen = strlen(sym_name) + 1u;
        if (g_dyn_name_pos + nlen <= MAX_DYN_NAME_STORAGE) {
            memcpy(g_dyn_names + g_dyn_name_pos, sym_name, nlen);
            stored_name = g_dyn_names + g_dyn_name_pos;
            g_dyn_name_pos += (u32)nlen;
        } else {
            return 0;
        }
    }

    const u32 idx = g_slot_count;
    g_slots[idx].target = target_addr;
    g_slots[idx].name = stored_name;
    g_slots[idx].mod_name = mod_name ? mod_name : "?";
    g_slots[idx].hits = 0;
    g_slots[idx].logged = 0;
    g_slots[idx].rate_prev = 0;
    // Publish the slot only once it is filled in (nupTraceRecord reads it lock-free).
    __atomic_store_n(&g_slot_count, idx + 1u, __ATOMIC_RELEASE);
    return (u64)(uintptr_t)(nup_trace_tramp_table + (size_t)idx * 8u);
}

static u64 alloc_slot(const char* mod_name, const char* sym_name, u64 target_addr, bool copy_name) {
    nupSpinLock(&g_slot_lock);
    const u64 tramp = alloc_slot_locked(mod_name, sym_name, target_addr, copy_name);
    nupSpinUnlock(&g_slot_lock);
    return tramp;
}

u64 nupTraceWrapPlt(const char* mod_name, const char* sym_name, u64 target_addr) {
    if (!g_trace_enabled || !target_addr || !nupTraceShouldWrap(mod_name, sym_name))
        return 0;
    return alloc_slot(mod_name, sym_name, target_addr, false);
}

static bool is_interesting_nvn_proc(const char* name) {
    // Wrap lifecycle / pool / queue / window / shader / device NVN procs (skip per-draw hot calls)
    static const char* const nvn_keys[] = {
        "nvnDeviceInitialize", "nvnDeviceFinalize",
        "nvnDeviceGetInteger", "nvnDeviceSetWindowOriginMode",
        "nvnMemoryPoolInitialize", "nvnMemoryPoolFinalize",
        "nvnQueueInitialize", "nvnQueueFinalize", "nvnQueuePresentTexture",
        "nvnWindowInitialize", "nvnWindowFinalize", "nvnWindowAcquireTexture",
        "nvnCommandBufferInitialize", "nvnProgramInitialize",
        "nvnSyncInitialize", "nvnTexturePoolInitialize", "nvnSamplerPoolInitialize",
        NULL
    };
    for (int i = 0; nvn_keys[i]; i++) {
        if (strcmp(name, nvn_keys[i]) == 0)
            return true;
    }
    return false;
}

u64 nupTraceWrapDynamicProc(const char* source, const char* proc_name, u64 target_addr) {
    if (!g_trace_enabled || !target_addr || !proc_name || !proc_name[0])
        return 0;
    if (!is_interesting_nvn_proc(proc_name))
        return 0;
    return alloc_slot(source ? source : "nvn_gpa", proc_name, target_addr, true);
}

// HOT PATH: called from nup_trace_common in trace_tramp.s.
// Preserves target pointer untouched (including any PAC bits on target).
// Must remain 100% lock-free, syscall-free, heap-free, and TLS/newlib-free!
u64 nupTraceRecord(u32 slot_idx, u64 lr, u64 x0, u64 x1, u64 x2, u64 x3) {
    if (slot_idx >= __atomic_load_n(&g_slot_count, __ATOMIC_ACQUIRE))
        return 0;
    TraceSlot* s = &g_slots[slot_idx];
    const u64 target = s->target;
    const u64 clean_lr = lr & 0x0000007fffffffffULL;

    const u32 prev_hits = __atomic_fetch_add(&s->hits, 1u, __ATOMIC_RELAXED);
    if (prev_hits == 0) {
        s->first_x0 = x0;
        s->first_x1 = x1;
        s->first_lr = clean_lr;
    }

    const u64 seq = __atomic_fetch_add(&g_ring_seq, 1ULL, __ATOMIC_RELAXED) + 1ULL;
    TraceRingEntry* e = &g_ring[seq & (NUP_TRACE_RING_SIZE - 1u)];
    __atomic_store_n(&e->seq, 0ULL, __ATOMIC_RELAXED);
    e->slot_idx = slot_idx;
    e->caller_lr = clean_lr;
    e->x0 = x0;
    e->x1 = x1;
    e->x2 = x2;
    e->x3 = x3;
    e->timestamp = read_cntpct();
    __atomic_store_n(&e->seq, seq, __ATOMIC_RELEASE);

    return target;
}

static void fmt_trace_addr(u64 addr, char* out, size_t out_sz) {
    if (!out || out_sz == 0)
        return;
    if (g_trace_mods) {
        u32 mod_count = g_trace_mods->count;
        if (mod_count > MAX_LOADED_MODULES)
            mod_count = MAX_LOADED_MODULES;
        for (u32 m = 0; m < mod_count; m++) {
            const LoadedModule* mod = &g_trace_mods->mods[m];
            if (addr >= mod->nso_base && (addr - mod->nso_base) < mod->total_size) {
                snprintf(out, out_sz, "%.31s+0x%llx", mod->name,
                         (unsigned long long)(addr - mod->nso_base));
                return;
            }
        }
    }
    snprintf(out, out_sz, "0x%llx", (unsigned long long)addr);
}

void nupTraceDumpRecent(const char* reason, u32 max_entries) {
    if (!g_trace_enabled)
        return;
    const u64 cur_seq = __atomic_load_n(&g_ring_seq, __ATOMIC_ACQUIRE);
    if (max_entries > NUP_TRACE_RING_SIZE)
        max_entries = NUP_TRACE_RING_SIZE;
    const u64 count = cur_seq < max_entries ? cur_seq : (u64)max_entries;
    const u64 start_seq = cur_seq - count + 1ULL;
    u32 slot_count = __atomic_load_n(&g_slot_count, __ATOMIC_ACQUIRE);
    if (slot_count > NUP_TRACE_MAX_SLOTS)
        slot_count = NUP_TRACE_MAX_SLOTS;

    nupLogf("=== [TRACE FLIGHT RECORDER: %s] total_calls=%llu dropped=%llu showing_last=%llu (slots=%u/%u ovf=%u) ===\n",
            reason ? reason : "dump",
            (unsigned long long)cur_seq, (unsigned long long)g_dropped_total,
            (unsigned long long)count, slot_count, NUP_TRACE_MAX_SLOTS, g_overflow_count);
    for (u64 n = 0; n < count; n++) {
        const u64 s = start_seq + n;
        const TraceRingEntry* e = &g_ring[s & (NUP_TRACE_RING_SIZE - 1u)];
        const u64 eseq = __atomic_load_n(&e->seq, __ATOMIC_ACQUIRE);
        if (eseq != s)
            continue;
        const u32 idx = e->slot_idx;
        if (idx >= slot_count)
            continue;
        const char* mod_name = g_slots[idx].mod_name;
        const char* sym_name = g_slots[idx].name;
        if (!mod_name || !sym_name)
            continue;
        char lr_s[64];
        fmt_trace_addr(e->caller_lr, lr_s, sizeof(lr_s));
        nupLogf("  #%llu [%s] %s (x0=0x%llx x1=0x%llx x2=0x%llx x3=0x%llx) <- %s\n",
                (unsigned long long)s, mod_name, sym_name,
                (unsigned long long)e->x0, (unsigned long long)e->x1,
                (unsigned long long)e->x2, (unsigned long long)e->x3, lr_s);
    }
    nupLogFlush();
}

void nupTracePollHeartbeat(u32 elapsed_ms, bool boot_phase) {
    if (!g_trace_enabled)
        return;

    const u64 cur_seq = __atomic_load_n(&g_ring_seq, __ATOMIC_ACQUIRE);

    // 1. Track ring overflow counts (raw ring stays in RAM for crash/inactivity dumps;
    // avoid dumping thousands of repetitive [tr #] lines to SD during boot).
    if (cur_seq > g_last_drained_seq) {
        if (cur_seq - g_last_drained_seq > NUP_TRACE_RING_SIZE)
            g_dropped_total += (cur_seq - g_last_drained_seq) - NUP_TRACE_RING_SIZE;
        g_last_drained_seq = cur_seq;
    }

    // 2. First-seen API discovery (steady-state summary without flooding)
    u32 logged_now = 0;
    u32 slot_count = __atomic_load_n(&g_slot_count, __ATOMIC_ACQUIRE);
    if (slot_count > NUP_TRACE_MAX_SLOTS)
        slot_count = NUP_TRACE_MAX_SLOTS;
    // Steady state caps a poll at 48 lines. Boot phase drains every pending entry, flushing to
    // SD per 48 lines so the 64 KiB log ring cannot overflow: an early fault kills the process
    // before the next poll, and anything left pending would be lost.
    for (u32 i = 0; i < slot_count && (boot_phase || logged_now < 48); i++) {
        const u32 h = __atomic_load_n(&g_slots[i].hits, __ATOMIC_ACQUIRE);
        if (h > 0 && g_slots[i].logged == 0) {
            const char* mod_name = g_slots[i].mod_name;
            const char* sym_name = g_slots[i].name;
            if (!mod_name || !sym_name)
                continue;
            g_slots[i].logged = h;
            char lr_s[64];
            fmt_trace_addr(g_slots[i].first_lr, lr_s, sizeof(lr_s));
            // Best-effort thread-name decode: runs on loader thread, never on hot path.
            char tname[32] = {};
            if (strstr(sym_name, "SetThreadName") != NULL && g_slots[i].first_x1) {
                MemoryInfo mi = {};
                u32 pi = 0;
                u64 a = g_slots[i].first_x1;
                if (R_SUCCEEDED(svcQueryMemory(&mi, &pi, a)) && (mi.perm & Perm_R) && a >= mi.addr) {
                    const u64 off = a - mi.addr;
                    if (off < mi.size) {
                        char tmp[sizeof(tname)];
                        const u64 avail = mi.size - off;
                        const u64 max_copy = sizeof(tmp) - 1u;
                        u64 n = avail < max_copy ? avail : max_copy;
                        if (n > UINT64_MAX - a)
                            n = UINT64_MAX - a;
                        if (n > 0) {
                            memcpy(tmp, (const void*)(uintptr_t)a, (size_t)n);
                            tmp[n] = '\0';
                            size_t k = 0;
                            while (k < n && tmp[k] >= 0x20 && tmp[k] < 0x7f) k++;
                            if (k > 0 && (k == n || tmp[k] == '\0')) {
                                memcpy(tname, tmp, k);
                                tname[k] = '\0';
                            }
                        }
                    }
                }
            }
            if (tname[0])
                nupLogBufferedf("[trace-api %ums] [%s] %s (hits=%u x0=0x%llx x1=0x%llx '%s' <- %s)\n",
                                elapsed_ms, mod_name, sym_name, h,
                                (unsigned long long)g_slots[i].first_x0,
                                (unsigned long long)g_slots[i].first_x1, tname, lr_s);
            else
                nupLogBufferedf("[trace-api %ums] [%s] %s (hits=%u x0=0x%llx x1=0x%llx <- %s)\n",
                                elapsed_ms, mod_name, sym_name, h,
                                (unsigned long long)g_slots[i].first_x0,
                                (unsigned long long)g_slots[i].first_x1, lr_s);
            logged_now++;
            if (boot_phase && (logged_now % 48u) == 0)
                nupLogFlush();
        }
    }

    // 3. Call rates: [trace-api] only reports an API's first call, so every 5 s list the most
    // called APIs since the last report. Shows whether a game is still presenting frames
    // (eglSwapBuffers / PresentBuffer) and what a busy thread keeps calling.
    if (!boot_phase && elapsed_ms - g_rate_last_ms >= 5000u) {
        enum { TOP = 8 };
        u32 top_idx[TOP], top_n[TOP], n_top = 0;
        for (u32 i = 0; i < slot_count; i++) {
            const u32 h = __atomic_load_n(&g_slots[i].hits, __ATOMIC_ACQUIRE);
            const u32 d = h - g_slots[i].rate_prev;
            g_slots[i].rate_prev = h;
            if (!d || !g_slots[i].mod_name || !g_slots[i].name)
                continue;
            u32 k = n_top < TOP ? n_top++ : TOP;
            if (k == TOP) {
                if (d <= top_n[TOP - 1])
                    continue;
                k = TOP - 1;
            }
            while (k > 0 && top_n[k - 1] < d) {
                top_idx[k] = top_idx[k - 1];
                top_n[k] = top_n[k - 1];
                k--;
            }
            top_idx[k] = i;
            top_n[k] = d;
        }
        nupLogBufferedf("[trace-rate %ums] top calls in last %ums:%s\n", elapsed_ms,
                        elapsed_ms - g_rate_last_ms, n_top ? "" : " none");
        for (u32 k = 0; k < n_top; k++)
            nupLogBufferedf("  %u x [%s] %s\n", top_n[k], g_slots[top_idx[k]].mod_name,
                            g_slots[top_idx[k]].name);
        g_rate_last_ms = elapsed_ms;
    }

    // 4. Inactivity snapshot: if no new traced calls arrived for >= 2000ms, log a
    // snapshot (note: inactivity alone does not prove a deadlock).
    if (cur_seq == g_hb_last_seq && cur_seq > 0) {
        g_hb_inactive_ms += (boot_phase ? 100u : 1000u);
        if (g_hb_inactive_ms >= 2000u && !g_hb_snapshot_dumped) {
            g_hb_snapshot_dumped = true;
            nupTraceDumpRecent("INACTIVITY SNAPSHOT >=2s (no new traced calls; not necessarily a hang)", 32);
        }
    } else {
        g_hb_last_seq = cur_seq;
        g_hb_inactive_ms = 0;
        g_hb_snapshot_dumped = false;
    }
}

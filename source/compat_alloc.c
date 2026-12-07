// SPDX-License-Identifier: MIT
#include "compat_alloc.h"
#include "log.h"
#include "nup.h"

#include <stdalign.h>
#include <stdlib.h>
#include <string.h>

typedef void* (*MallocFn)(size_t);
typedef void (*FreeFn)(void*);
typedef void* (*CallocFn)(size_t, size_t);
typedef void* (*ReallocFn)(void*, size_t);
typedef void* (*AlignedAllocFn)(size_t, size_t);

static struct {
    MallocFn malloc;
    FreeFn free;
    CallocFn calloc;
    ReallocFn realloc;
    AlignedAllocFn aligned_alloc;
    MallocFn op_new;        // _Znwm
    MallocFn op_new_arr;    // _Znam
    FreeFn op_delete;       // _ZdlPv
    FreeFn op_delete_arr;   // _ZdaPv
} g_game;

// malloc family: the game's allocator is set up by its nninitStartup.
static volatile bool g_malloc_ready = false;
// operator new/delete: a game override may also need tpidr_el0, set by the sdk's DT_INIT.
static volatile bool g_new_ready = false;

// Early allocations come from this arena, not libnx's malloc: these calls run on game
// threads whose libnx thread data the loader cleared, after the loader shrank its heap.
// A bump allocator; each block is preceded by its size so realloc can copy it. Frees of
// arena blocks are no-ops (early compat/sdk state: locale and stream objects).
#define EARLY_ARENA_SIZE (8u << 20)
static alignas(0x1000) u8 g_arena[EARLY_ARENA_SIZE];
static u64 g_arena_used = 0;
static NupSpinLock g_arena_lock;
static u32 g_loader_allocs = 0;

static bool in_loader_heap(const void* p) {
    return (const u8*)p >= g_arena && (const u8*)p < g_arena + EARLY_ARENA_SIZE;
}

static void* loader_alloc(size_t align, size_t n) {
    if (align < 16)
        align = 16;
    nupSpinLock(&g_arena_lock);
    // Room for the size word just below the aligned block.
    u64 p = ((u64)(uintptr_t)g_arena + g_arena_used + 16 + align - 1) & ~(u64)(align - 1);
    const u64 end = p + (n ? n : 1);
    void* out = NULL;
    if (end <= (u64)(uintptr_t)g_arena + EARLY_ARENA_SIZE) {
        ((u64*)(uintptr_t)p)[-1] = n;
        g_arena_used = end - (u64)(uintptr_t)g_arena;
        out = (void*)(uintptr_t)p;
    }
    const u32 idx = out ? ++g_loader_allocs : g_loader_allocs;
    nupSpinUnlock(&g_arena_lock);
    if (!out)
        nupLogf("[compat-alloc] early arena full: %zu byte(s) (used %llu of %u)\n", n,
                (unsigned long long)g_arena_used, EARLY_ARENA_SIZE);
    else if (idx <= 8)
        nupLogf("[compat-alloc] early alloc #%u: %zu byte(s) -> %p (from %p)\n", idx, n, out,
                __builtin_return_address(0));
    return out;
}

static size_t loader_block_size(const void* p) {
    return (size_t)((const u64*)p)[-1];
}

static void loader_free(void* p) {
    (void)p;  // bump arena: early blocks are not reused
}

static bool malloc_ready(void) {
    return __atomic_load_n(&g_malloc_ready, __ATOMIC_ACQUIRE);
}

static bool new_ready(void) {
    return __atomic_load_n(&g_new_ready, __ATOMIC_ACQUIRE);
}

static void* shim_malloc(size_t n) {
    if (malloc_ready() && g_game.malloc)
        return g_game.malloc(n);
    return loader_alloc(0, n);
}

static void shim_free(void* p) {
    if (!p)
        return;
    if (in_loader_heap(p))
        loader_free(p);
    else if (g_game.free)
        g_game.free(p);
}

static void* shim_calloc(size_t c, size_t n) {
    if (malloc_ready() && g_game.calloc)
        return g_game.calloc(c, n);
    if (n && c > (size_t)-1 / n)
        return NULL;
    void* p = loader_alloc(0, c * n);
    if (p)
        memset(p, 0, c * n);
    return p;
}

static void* shim_realloc(void* p, size_t n) {
    if (p && in_loader_heap(p)) {
        // Moves to wherever a new block comes from now; the arena block is abandoned.
        void* q = shim_malloc(n);
        if (q) {
            const size_t old = loader_block_size(p);
            memcpy(q, p, old < n ? old : n);
        }
        return q;
    }
    if (!p)
        return shim_malloc(n);
    return g_game.realloc ? g_game.realloc(p, n) : NULL;
}

static void* shim_aligned_alloc(size_t align, size_t n) {
    if (malloc_ready() && g_game.aligned_alloc)
        return g_game.aligned_alloc(align, n);
    return loader_alloc(align, n);
}

static void* shim_new(size_t n) {
    void* p = (new_ready() && g_game.op_new) ? g_game.op_new(n) : loader_alloc(0, n);
    if (!p) {
        nupLogf("[compat-alloc] operator new(%zu) failed\n", n);
        abort();
    }
    return p;
}

static void* shim_new_arr(size_t n) {
    void* p = (new_ready() && g_game.op_new_arr) ? g_game.op_new_arr(n) : loader_alloc(0, n);
    if (!p) {
        nupLogf("[compat-alloc] operator new[](%zu) failed\n", n);
        abort();
    }
    return p;
}

static void* shim_new_nothrow(size_t n, const void* tag) {
    (void)tag;
    return (new_ready() && g_game.op_new) ? g_game.op_new(n) : loader_alloc(0, n);
}

static void* shim_new_arr_nothrow(size_t n, const void* tag) {
    (void)tag;
    return (new_ready() && g_game.op_new_arr) ? g_game.op_new_arr(n) : loader_alloc(0, n);
}

static void shim_delete(void* p) {
    if (!p)
        return;
    if (in_loader_heap(p))
        loader_free(p);
    else if (g_game.op_delete)
        g_game.op_delete(p);
}

static void shim_delete_arr(void* p) {
    if (!p)
        return;
    if (in_loader_heap(p))
        loader_free(p);
    else if (g_game.op_delete_arr)
        g_game.op_delete_arr(p);
}

// Sized and nothrow deletes take an extra argument the shims ignore.
static void shim_delete_x(void* p, size_t extra) { (void)extra; shim_delete(p); }
static void shim_delete_arr_x(void* p, size_t extra) { (void)extra; shim_delete_arr(p); }

u64 nupCompatAllocBind(const char* name, u64 game_addr) {
    if (!name)
        return 0;
#define BIND(sym, field, shim)                                   \
    if (strcmp(name, sym) == 0) {                                \
        if (!g_game.field && game_addr)                          \
            g_game.field = (__typeof__(g_game.field))(uintptr_t)game_addr; \
        return (u64)(uintptr_t)(shim);                           \
    }
    BIND("malloc", malloc, shim_malloc)
    BIND("free", free, shim_free)
    BIND("calloc", calloc, shim_calloc)
    BIND("realloc", realloc, shim_realloc)
    BIND("aligned_alloc", aligned_alloc, shim_aligned_alloc)
    BIND("_Znwm", op_new, shim_new)
    BIND("_Znam", op_new_arr, shim_new_arr)
    BIND("_ZdlPv", op_delete, shim_delete)
    BIND("_ZdaPv", op_delete_arr, shim_delete_arr)
#undef BIND
    // Forms whose game target is reached through the base form above.
    if (strcmp(name, "_ZnwmRKSt9nothrow_t") == 0) return (u64)(uintptr_t)shim_new_nothrow;
    if (strcmp(name, "_ZnamRKSt9nothrow_t") == 0) return (u64)(uintptr_t)shim_new_arr_nothrow;
    if (strcmp(name, "_ZdlPvm") == 0 || strcmp(name, "_ZdlPvRKSt9nothrow_t") == 0)
        return (u64)(uintptr_t)shim_delete_x;
    if (strcmp(name, "_ZdaPvm") == 0 || strcmp(name, "_ZdaPvRKSt9nothrow_t") == 0)
        return (u64)(uintptr_t)shim_delete_arr_x;
    return 0;
}

void nupCompatAllocSetMallocReady(void) {
    if (malloc_ready())
        return;
    __atomic_store_n(&g_malloc_ready, true, __ATOMIC_RELEASE);
    nupLogf("[compat-alloc] game malloc ready; %u early allocation(s) stay in the early arena\n",
            g_loader_allocs);
}

void nupCompatAllocSetNewReady(void) {
    if (new_ready())
        return;
    __atomic_store_n(&g_new_ready, true, __ATOMIC_RELEASE);
    nupLogf("[compat-alloc] game operator new ready; %u early allocation(s) in the early arena\n",
            g_loader_allocs);
}

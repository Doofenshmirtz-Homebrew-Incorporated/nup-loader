// SPDX-License-Identifier: MIT
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <switch.h>

#include "nup.h"

#define VFS_ROMFS_LRU_SLOTS 16

// Where a span's bytes come from. An SD span names a file in path_pool. An EXT span belongs to
// whoever built the base layer (a .nup archive); its path_off is that caller's own token, handed
// back through ext_read.
#define VFS_SPAN_SRC_SD  0u
#define VFS_SPAN_SRC_EXT 1u

typedef struct {
    u64 data_off;      // Offset within RomFS fileDataOff region (relative to header.fileDataOff)
    u64 size;
    u32 path_off;      // Offset into path_pool (SD), or the caller's token (EXT)
    u32 pad;           // Source tag, VFS_SPAN_SRC_* (keeps its name so the 24-byte layout stays as is)
} VfsRomfsSpan;

// Reads size bytes at file_off of the EXT file tagged token. It runs on the game's IPC threads
// (vfsRomfsRead), so it must not allocate or block, and it must fill all of dst or fail:
// vfsRomfsRead counts the whole span as read on success.
typedef Result (*VfsRomfsExtReadFn)(void* ctx, u32 token, u64 file_off, void* dst, u64 size);

typedef struct {
    bool in_use;
    u32 span_idx;
    u64 last_use;
    FsFile file;
} VfsRomfsLruEntry;

typedef struct {
    bool ready;
    u32 remote_slot;      // Non-zero when served by resident /kaihen/plugins/nupvfs.nso
    FsFileSystem* sd;
    u8* meta_buf;         // [0 .. file_data_off): header + 4 RomFS hash/meta tables
    u64 file_data_off;    // Aligned start of file data (== meta buffer size)
    u64 total_size;       // file_data_off + total aligned file data
    VfsRomfsSpan* spans;  // Sorted by data_off ascending
    u32 span_count;
    u32 span_cap;
    char* path_pool;      // NUL-terminated full SD paths
    u32 path_used;
    u32 path_cap;
    NupSpinLock lru_lock;
    u64 lru_clock;
    VfsRomfsLruEntry lru[VFS_ROMFS_LRU_SLOTS];
#ifndef NUPVFS_PLUGIN
    // Loader only: the plugin builds SD spans alone, and its VfsRomfs (g_slots[]) keeps its size.
    VfsRomfsExtReadFn ext_read;  // Serves EXT spans; NULL for an SD-only build
    void* ext_ctx;               // Stays the caller's: vfsRomfsDestroy does not free it
#endif
} VfsRomfs;

typedef void (*VfsRomfsProgressFn)(u32 dirs, u32 files);

void vfsRomfsSetProgressCallback(VfsRomfsProgressFn fn);

// Build an in-memory RomFS header + tables from an unpacked SD directory
// with ordered overlay directories (each later overlay shadows earlier ones).
// File contents stay on SD and are read lazily on demand via vfsRomfsRead().
bool vfsRomfsBuildLayered(VfsRomfs* r, FsFileSystem* sd,
                          const char* sd_root,
                          const char* const* overlays, int overlay_count);

bool vfsRomfsBuild(VfsRomfs* r, FsFileSystem* sd,
                   const char* sd_root, const char* sd_overlay);

#ifndef NUPVFS_PLUGIN
// A base layer that is not an SD directory, such as a .nup archive. The caller's walker adds the
// base tree with the builder calls below, then the SD overlays (mods, .stub deletes) go on top
// exactly as in vfsRomfsBuildLayered. Loader only: the plugin serves SD trees alone.
typedef struct VfsRomfsBuilder VfsRomfsBuilder;

#define VFS_ROMFS_ROOT_DIR 0u
#define VFS_ROMFS_NO_DIR   0xFFFFFFFFu

typedef enum {
    VfsRomfsAdd_Failed = 0,  // The build has failed (see vfsRomfsBuilderFailed)
    VfsRomfsAdd_New,
    VfsRomfsAdd_Replaced,    // A same-named file in that directory now has the new token and size
} VfsRomfsAddResult;

// Returns false to fail the whole build.
typedef bool (*VfsRomfsBaseWalkFn)(VfsRomfsBuilder* b, void* ctx);

// Adds directory name (name_len bytes, no NUL needed) under parent_idx. With dedup, an existing
// directory of that name is returned instead (the newest, if parent_idx holds several), which is
// how later layers merge into earlier ones. Returns the index to pass as parent_idx for its
// children, or VFS_ROMFS_NO_DIR once the build has failed: out of memory, a parent_idx or name
// that does not make sense, or names that collide in the merge index as only crafted ones do.
u32 vfsRomfsBuilderAddDir(VfsRomfsBuilder* b, u32 parent_idx, const char* name, u32 name_len, bool dedup);

// Adds a file whose bytes ext_read serves as token. With replace, a same-named file already in
// parent_idx (the newest, if it holds several) takes the new token and size instead of a second
// entry being added. Merges cost about the same per entry however many share a dir: dedup and
// replace look names up in a hash index, not in the dir's list as the SD overlays do.
VfsRomfsAddResult vfsRomfsBuilderAddExtFile(VfsRomfsBuilder* b, u32 parent_idx,
                                            const char* name, u32 name_len,
                                            u32 token, u64 size, bool replace);

bool vfsRomfsBuilderFailed(const VfsRomfsBuilder* b);

// vfsRomfsBuildLayered with base_walk supplying the base layer. label names the image in the
// log. Without sd the overlays are skipped. ext_read/ext_ctx end up in r and must outlive it.
bool vfsRomfsBuildLayeredEx(VfsRomfs* r, FsFileSystem* sd, const char* label,
                            VfsRomfsBaseWalkFn base_walk, void* base_ctx,
                            VfsRomfsExtReadFn ext_read, void* ext_ctx,
                            const char* const* overlays, int overlay_count);
#endif

void vfsRomfsDestroy(VfsRomfs* r);

Result vfsRomfsRead(VfsRomfs* r, u64 offset, void* dst, u64 size, u64* out_got);

static inline u64 vfsRomfsSize(const VfsRomfs* r) {
    return (r && r->ready) ? r->total_size : 0;
}

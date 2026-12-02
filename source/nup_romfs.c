// SPDX-License-Identifier: MIT
#include "nup_romfs.h"
#include "log.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// walk_sd_tree's limit, so that a .nup and a RAW dump of the same game give the same image: a
// directory more than this many levels below its layer's root is added but not read.
#define NUP_ROMFS_MAX_DEPTH 32u
// The largest single IFile read, as read_span_from_sd uses.
#define NUP_ROMFS_READ_CHUNK 0x400000ull

typedef struct {
    u32 toc_dir;
    u32 vfs_dir;
    u32 depth;
} NupWalkItem;

typedef struct {
    const NupArchive* nup;
    u32 compressed;        // RomFS files with codec != 0, which fail the build
    u32 first_compressed;  // the TOC file index of the first one
} NupWalk;

// Set by the first failed read of a build, so that only that one is logged.
static int g_read_failed;

static bool is_dot_name(const char* name, u32 len) {
    return (len == 1 && name[0] == '.') || (len == 2 && name[0] == '.' && name[1] == '.');
}

// One RomFS layer into the builder, walked as walk_sd_tree walks an SD tree (a LIFO stack, the
// TOC's child order for the listing order). The oldest layer adds; a newer one merges same-named
// dirs and replaces same-named files. The checks repeat nup_toc_validate's where an index is
// used, so a walk over an unchecked TOC fails instead of reading outside it.
// Without a builder (b == NULL, nupRomfsScan) the walk visits the same dirs and files and only
// counts the compressed ones: nothing is added and nothing is logged.
static bool walk_layer(VfsRomfsBuilder* b, NupWalk* w, NupWalkItem* stack, u64 cap,
                       u32 walk_no, u32 root, bool merge) {
    const NupArchive* nup = w->nup;
    if (root >= nup->dir_count)
        return false;
    u32 added = 0, replaced = 0, deep = 0;
    u64 sp = 0;
    stack[sp++] = (NupWalkItem){ root, VFS_ROMFS_ROOT_DIR, 0 };
    while (sp) {
        const NupWalkItem it = stack[--sp];
        if (it.depth > NUP_ROMFS_MAX_DEPTH) {
            deep++;
            continue;
        }
        const NupDirEntry* d = &nup->dirs[it.toc_dir];
        if ((u64)d->first_child + d->child_count > nup->child_count)
            return false;
        for (u32 k = 0; k < d->child_count; k++) {
            const u32 node = nup->children[(u64)d->first_child + k];
            if (node < nup->dir_count) {
                const NupDirEntry* cd = &nup->dirs[node];
                if ((u64)cd->name_off + cd->name_len > nup->str_size)
                    return false;
                const char* name = nup->strings + cd->name_off;
                if (is_dot_name(name, cd->name_len))
                    continue;
                const u32 idx = b ? vfsRomfsBuilderAddDir(b, it.vfs_dir, name, cd->name_len, merge)
                                  : VFS_ROMFS_ROOT_DIR;
                if (idx == VFS_ROMFS_NO_DIR || sp >= cap)
                    return false;
                stack[sp++] = (NupWalkItem){ node, idx, it.depth + 1u };
                continue;
            }
            const u64 fidx = (u64)node - nup->dir_count;
            if (fidx >= nup->file_count)
                return false;
            const NupFileEntry* fe = &nup->files[fidx];
            if ((u64)fe->name_off + fe->name_len > nup->str_size)
                return false;
            const char* name = nup->strings + fe->name_off;
            if (is_dot_name(name, fe->name_len))
                continue;
            if (fe->codec != 0) {
                if (w->compressed++ == 0)
                    w->first_compressed = (u32)fidx;
                continue;
            }
            if (!b)
                continue;
            switch (vfsRomfsBuilderAddExtFile(b, it.vfs_dir, name, fe->name_len, (u32)fidx, fe->size, merge)) {
            case VfsRomfsAdd_New:
                added++;
                break;
            case VfsRomfsAdd_Replaced:
                replaced++;
                break;
            default:
                return false;
            }
        }
    }
    if (!b)
        return true;
    nupLogf("[romfs] nup layer[%u]: dir %u (replaced=%u added=%u)\n", walk_no, root, replaced, added);
    if (deep)
        nupLogf("[romfs] nup layer[%u]: %u dirs more than %u levels deep were not read\n",
                walk_no, deep, NUP_ROMFS_MAX_DEPTH);
    return true;
}

// Every RomFS layer, the base first, into b (or only counted, without b).
static bool walk_layers(VfsRomfsBuilder* b, NupWalk* w) {
    const NupArchive* nup = w->nup;
    // A dir is pushed once at most per layer (nup_toc_validate: one parent at most, no cycle),
    // so dir_count + 1 entries always do. Allocated here, on the loader thread, for the walk only.
    const u64 cap = nup->dir_count + 1u;
    NupWalkItem* stack = (NupWalkItem*)malloc((size_t)cap * sizeof(NupWalkItem));
    if (!stack) {
        nupLogf("[romfs] nup: no memory to walk %llu dirs\n", (unsigned long long)nup->dir_count);
        return false;
    }
    bool ok = true;
    // romfs_dirs[] is newest first; the base goes in first so that newer layers win.
    for (u32 n = 0; n < nup->romfs_layer_count && ok; n++)
        ok = walk_layer(b, w, stack, cap, n, nup->romfs_dirs[nup->romfs_layer_count - 1u - n], n > 0);
    free(stack);
    return ok;
}

static bool nup_base_walk(VfsRomfsBuilder* b, void* ctx) {
    NupWalk* w = (NupWalk*)ctx;
    const NupArchive* nup = w->nup;
    if (!b)  // a walk without a builder only counts (nupRomfsScan), and would build nothing
        return false;
    const bool ok = walk_layers(b, w);
    if (ok && w->compressed) {
        const NupFileEntry* fe = &nup->files[w->first_compressed];
        nupLogf("[romfs] nup: %u RomFS files are compressed, which is not served (first '%.*s', codec %u)\n",
                w->compressed, (int)fe->name_len, nup->strings + fe->name_off, fe->codec);
        return false;
    }
    return ok;
}

__attribute__((noinline, cold))
static Result nup_read_failed(u32 token, u64 file_off, u64 size, Result rc) {
    if (!__atomic_exchange_n(&g_read_failed, 1, __ATOMIC_RELAXED))
        nupLogf("[romfs] nup read failed: file %u at 0x%llx+0x%llx rc=0x%x (later failures are not logged)\n",
                token, (unsigned long long)file_off, (unsigned long long)size, rc);
    return rc;
}

// Runs on the game's IPC threads, possibly on a small game stack (svc_entry.s falls back to the
// caller's stack when every handler stack is busy), after the heap shrink: no malloc, no lock
// (reads at explicit offsets share no state), and no log line but the first failure's.
static Result nup_ext_read(void* ctx, u32 token, u64 file_off, void* dst, u64 size) {
    NupArchive* nup = (NupArchive*)ctx;
    if (!nup || !nup->open || !nup->files || token >= nup->file_count)
        return nup_read_failed(token, file_off, size, MAKERESULT(Module_Libnx, LibnxError_BadInput));
    const NupFileEntry* fe = &nup->files[token];
    if (file_off > fe->size || size > fe->size - file_off ||
        fe->size > (u64)INT64_MAX || fe->data_off > (u64)INT64_MAX - fe->size)
        return nup_read_failed(token, file_off, size, MAKERESULT(Module_Libnx, LibnxError_BadInput));
    u8* out = (u8*)dst;
    const u64 base = fe->data_off + file_off;
    u64 done = 0;
    while (done < size) {
        const u64 chunk = (size - done) > NUP_ROMFS_READ_CHUNK ? NUP_ROMFS_READ_CHUNK : (size - done);
        u64 got = 0;
        const Result rc = nupRawFileRead(&nup->file, (s64)(base + done), out + done, chunk, &got);
        if (R_FAILED(rc))
            return nup_read_failed(token, file_off + done, chunk, rc);
        if (got < chunk) {
            // The archive ended early: the rest reads as zeros, as an SD file that shrank does.
            memset(out + done + got, 0, (size_t)(size - done - got));
            break;
        }
        done += chunk;
    }
    return 0;
}

bool nupRomfsBuild(VfsRomfs* r, FsFileSystem* sd, NupArchive* nup,
                   const char* const* overlays, int overlay_count) {
    if (!r)
        return false;
    if (!nup || !nup->is_nup || !nup->open || !nup->has_romfs ||
        nup->romfs_layer_count == 0 || nup->romfs_layer_count > NUP_MAX_ROMFS_LAYERS) {
        memset(r, 0, sizeof(*r));
        nupLogf("[romfs] nup: the archive has no RomFS to build\n");
        return false;
    }
    char label[24];
    snprintf(label, sizeof(label), "nup:%016llx", (unsigned long long)nup->title_id);
    __atomic_store_n(&g_read_failed, 0, __ATOMIC_RELAXED);
    NupWalk w = { .nup = nup };
    const bool ok = vfsRomfsBuildLayeredEx(r, sd, label, nup_base_walk, &w, nup_ext_read, nup,
                                           overlays, overlay_count);
    if (!ok)
        nupLogf("[romfs] RomFS tables for '%s' were not built\n", label);
    return ok;
}

bool nupRomfsScan(const NupArchive* nup, NupRomfsScan* out) {
    if (!out)
        return false;
    memset(out, 0, sizeof(*out));
    // nupRomfsBuild walks nothing for these (svc_hipc does not even ask it without has_romfs).
    if (!nup || !nup->is_nup || !nup->open || !nup->has_romfs ||
        nup->romfs_layer_count == 0 || nup->romfs_layer_count > NUP_MAX_ROMFS_LAYERS)
        return true;
    NupWalk w = { .nup = nup };
    if (!walk_layers(NULL, &w))
        return false;
    out->compressed = w.compressed;
    if (w.compressed) {
        const NupFileEntry* fe = &nup->files[w.first_compressed];
        out->first_file = w.first_compressed;
        out->first_name = nup->strings + fe->name_off;
        out->first_name_len = fe->name_len;
        out->first_codec = fe->codec;
    }
    return true;
}

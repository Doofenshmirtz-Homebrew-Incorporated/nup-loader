// SPDX-License-Identifier: MIT
// A .nup writer for host tests, laying archives out as KaiDump's writer does (it runs only on the
// console): header v1 with the TOC's SHA-256, a root dir per part holding "exefs" and "romfs",
// dirs and files numbered in pre-order with each dir's children sorted by name (dirs and files
// mixed), an unterminated string pool, and non-empty files' data 16-byte aligned.
#pragma once

#include <stdbool.h>
#include <stdint.h>

typedef struct {
    const char* name;
    const void* data;    // the bytes stored in the archive
    uint64_t size;       // how many of them
    uint8_t codec;       // the TOC's codec field
    uint64_t toc_size;   // the TOC's size field when codec is not 0 (the decompressed size)
} NupPackBlob;

typedef struct {
    uint64_t title_id;
    uint32_t version;
    uint8_t kind;                // 0 base, 1 update, 2 DLC
    uint8_t flags;
    const NupPackBlob* exefs;    // NULL: the part has no exefs dir
    uint32_t exefs_count;
    const char* romfs_host_dir;  // host directory stored as the part's romfs; NULL: none
    const void* meta;            // the part's metadata ({u32 type, u32 size, data}...); NULL: none
    uint32_t meta_size;
} NupPackPart;

typedef struct {
    uint64_t toc_off;
    uint64_t toc_size;
    uint64_t archive_size;
    uint32_t dirs;
    uint32_t files;
    uint32_t children;
} NupPackInfo;

// Writes out_path, which must not exist yet. All-zero 64 KiB blocks of file data are left as
// holes, so a mostly empty multi-GiB file costs no disk space. Returns false, with a message on
// stderr, on any host error.
bool nupPackWrite(const char* out_path, const NupPackPart* parts, uint32_t part_count, NupPackInfo* info);

// SPDX-License-Identifier: MIT
// romfs_check: reads a VfsRomfs image only through vfsRomfsRead, as the SDK's RomFS driver does
// (the header, then the four tables, then one hash-chain lookup per path component, then the
// file bytes), and reports what the image means: its paths, sizes and content hashes. Builds of
// the same tree from different sources (SD, .nup) can then be compared whatever their layout.
#pragma once

#include "vfs_romfs.h"

#include <stdbool.h>
#include <stdint.h>

#define ROMFS_FNV_INIT 0xcbf29ce484222325ull
uint64_t romfsFnv1a64(uint64_t h, const void* data, size_t len);

// One line per entry, sorted bytewise:
//   "D <path>"                 every directory but the root
//   "F <path> <size> <fnv>"    every file; fnv is the FNV-1a 64 of its bytes, in hex
// Bytes 0x00-0x20, '\\' and 0x7f in a path are written as \xNN, so a line always has 2 or 4 fields.
typedef struct {
    char** lines;
    uint32_t count;
    uint32_t cap;
} RomfsListing;

void romfsListingAdd(RomfsListing* l, bool is_dir, const char* path, uint64_t size, uint64_t fnv);
// Sorts and joins the lines into one malloc'd string, and empties l.
char* romfsListingJoin(RomfsListing* l);

typedef struct {
    uint32_t dirs;        // directory entries reached from the root, root included
    uint32_t files;       // file entries reached
    uint64_t file_bytes;  // file bytes read back through vfsRomfsRead
    uint32_t problems;    // structural, lookup or read problems; each is printed to stderr
} RomfsCheckStats;

// Gets every file in file-table order, which is also the builder's span order.
typedef void (*RomfsCheckFileFn)(void* ctx, const char* path, uint32_t table_off,
                                 uint64_t data_off, uint64_t size);

enum {
    ROMFS_CHECK_NO_DATA = 1u << 0,  // check structure and lookups only; fnv is then 0
};

// Returns the listing (malloc'd, never NULL) and fills *st. A problem does not stop the check.
char* romfsCheck(VfsRomfs* r, uint32_t flags, RomfsCheckFileFn fn, void* ctx, RomfsCheckStats* st);

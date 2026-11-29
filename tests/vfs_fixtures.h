// SPDX-License-Identifier: MIT
// Fixture trees for the vfs_romfs host tests, and what a RAW build of them should mean.
#pragma once

#include <stdbool.h>
#include <stdint.h>

// Creates the fixture trees under root, which must not exist yet. Names, sizes and bytes are the
// same on every host. Paths below are SD paths with root as "/":
//   /deep/romfs      41 nested levels, a file per level, 0-byte files every 5 levels
//   /deep_mod/romfs  overlay: replace, .stub delete and adds around the depth-32 limit
//   /wide/romfs      big/ holds 50,000 files, most of them 0 bytes
//   /wide_mod/romfs  overlay: 260 replacements, 4 .stub deletes and 2 adds in big/
//   /misc/romfs      UTF-8 and odd names, 0-byte files, sizes around 16-byte alignment, 4 MiB + 5
//   /misc_a/romfs, /misc_b/romfs  overlays: replaced, added and .stub-deleted files, merged dirs
//   /empty/romfs, /onlydirs/romfs, and /notadir (a file)
bool fixturesCreate(const char* root);

typedef struct {
    char* path;     // RomFS path, "/a/b"
    bool is_dir;
    int layer;      // files: 0 = base, n = overlays[n - 1]
    char* sd_path;  // files: the SD path the bytes come from
    uint64_t size;
    uint64_t fnv;   // files: FNV-1a 64 of the bytes
} FixtureEntry;

typedef struct {
    FixtureEntry* v;
    uint32_t count;
} FixtureModel;

// What vfsRomfsBuildLayered(sd, base, overlays, n) should produce, worked out from the host tree
// alone (root is the host directory mounted as the SD):
// - overlays merge directories by name and replace same-named files;
// - in an overlay, "<name>.stub" deletes <name> from that directory, and is not itself added;
// - the base takes .stub files literally;
// - a directory deeper than 32 levels below a layer's root is listed but never read;
// - a NULL, empty, missing or non-directory overlay is skipped.
// Returns false when the build itself must fail (base missing or not a directory).
bool fixturesModel(const char* root, const char* base, const char* const* overlays, int n, FixtureModel* out);
// The model as a romfs_check listing.
char* fixturesListing(const FixtureModel* m);
void fixturesModelFree(FixtureModel* m);

// SPDX-License-Identifier: MIT
// A .nup archive's RomFS as a vfs_romfs image: the archive's RomFS layers are the base layer, and
// the SD overlays (mods, .stub deletes) go on top exactly as for a RAW dump. Loader only; the
// nupvfs plugin serves SD trees alone and never links this.
#pragma once

#include <stdbool.h>
#include <switch.h>

#include "nup.h"
#include "vfs_romfs.h"

// Builds r from nup's RomFS layers, oldest first, each newer one merging its dirs into the older
// ones and replacing same-named files, then the overlays (SD paths; skipped without sd). Fails if
// any RomFS file is compressed (codec != 0), since nothing is decompressed on the IPC path.
// The image's file bytes are read from nup->file, so nup must stay open while r is in use.
bool nupRomfsBuild(VfsRomfs* r, FsFileSystem* sd, NupArchive* nup,
                   const char* const* overlays, int overlay_count);

// The RomFS files of nup that nupRomfsBuild would refuse for codec != 0, found without building
// anything, so that a launch can refuse before it maps any code. The walk is the build's own:
// the same layers in the same order, the same depth limit and skipped names. A file listed in an
// older layer counts even when a newer one replaces it, since the build refuses those too. ExeFS
// files, which may be codec 1, are not in these layers, so nup->codec_nonzero is no substitute.
typedef struct {
    u32 compressed;          // codec != 0 files the build would meet
    u32 first_file;          // the TOC file index of the first one met (when compressed > 0)
    const char* first_name;  // its name, first_name_len bytes in nup's string pool, unterminated:
    u32 first_name_len;      // valid while nup stays open
    u8 first_codec;
} NupRomfsScan;

// Returns false if the walk could not run (no memory for its stack, or an index outside the TOC,
// which nupOpenFull's checks rule out): nothing is known then. An archive the build would not
// walk (no RomFS) scans as true with nothing found.
bool nupRomfsScan(const NupArchive* nup, NupRomfsScan* out);

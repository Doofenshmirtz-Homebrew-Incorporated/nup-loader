// SPDX-License-Identifier: MIT
#pragma once

#include "compat_caps.h"
#include "elf_loader.h"
#include "nup.h"

NupTargetStack nupNpdmDetectStack(const u8* npdm, size_t len);
NupTargetStack nupTargetStackFromTitleId(u64 title_id);
void nupCollectRuntimeCaps(NupRuntimeCapabilities* caps, NupArchive* nup,
                           const NupFileInfo* exefs, u32 exefs_count,
                           const ModuleSet* mods, u64 target_tid);
void nupLogRuntimeCaps(const NupRuntimeCapabilities* caps);

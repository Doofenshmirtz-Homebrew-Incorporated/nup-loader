#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <switch.h>

// SeedSwap-style per-game, build-ID + instruction-verified binary fixes.
// Every fix checks exact title_id, 16-byte build_id prefix, and expected instruction
// words before touching the NSO image; any mismatch leaves the image untouched.
bool nupFixesApply(u64 title_id, const char* mod_name, const u8 build_id[32],
                   u8* nso_mem, u64 nso_mem_sz, u32 text_sz);

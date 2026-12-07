#pragma once
#include <switch.h>

// Allocator imports of the host compat modules (compat1/compat2) and of the sdk.
//
// The loader runs the compat modules' DT_INIT_ARRAY before nninitInitializeSdkModule,
// which is before the game's nninitStartup sets up the game's allocator. A game whose
// malloc / operator new is only usable after that (Boruto: nn::mem::StandardAllocator
// still zeroed, operator new reading static TLS through tpidr_el0) faults inside the
// compat ctors, also when compat reaches it through the sdk (newlocale -> the sdk's
// malloc import -> the game's malloc). Until the matching Set*Ready call, those
// allocations come from the loader's own heap; afterwards they go to what the import
// would normally bind to. Frees are routed by which heap owns the pointer.

// Returns the shim address for an allocator import `name` of a compat module, after
// recording `game_addr` (the normal binding) as its post-startup target; 0 when `name`
// is not an allocator symbol.
u64 nupCompatAllocBind(const char* name, u64 game_addr);

// malloc/calloc/realloc/aligned_alloc/free: once the game's nninitStartup has returned.
void nupCompatAllocSetMallocReady(void);
// operator new/delete: once every module's initializers ran (tpidr_el0 is set).
void nupCompatAllocSetNewReady(void);

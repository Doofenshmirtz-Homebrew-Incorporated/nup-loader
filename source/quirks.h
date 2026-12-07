#pragma once
#include <stdbool.h>
#include <switch.h>

typedef struct {
    bool loaded;
    bool nv_init_heap;     // redirect nv::InitializeGraphics non-transferable .bss -> MemType_Heap
    bool hbl_exc_hook;     // hook nx-hbloader "HOMEBREW" exception slot with SP-safe trampoline
    u32  main_stack_mb;    // 0 = disabled (host stack); 1..16 = switch main thread sp before nn::init::Start
    u32  tmem_reserve_mb;  // 0 = disabled (no svc 0x15 patch); 1..32 = shadow TransferMemory pool
    u32  fast_trace_ms;    // 0 = default 25ms boot drain; 5..25 = custom boot drain interval
    bool dump_compat;
    bool test_fault;
    u32  crumb_fast_from_ms; // breadcrumbs every 5 ms (not 100) between these heartbeat times;
    u32  crumb_fast_to_ms;   // 0/0 = off. Set around a crash time seen in the crumbs file.
    bool core_ctor_set;    // core_ctor=N: write /kaihen/traces/core.bin before compat2 ctor[N]
    u32  core_ctor;       // fault on purpose right after the exception hook, to check it logs      // write host compat1/compat2 text+rodata to /kaihen/traces/ for offline analysis
} NupQuirks;

extern NupQuirks g_quirks;

// Load /kaihen/config/quirks/<tid>.ini (lowercase 16-hex title_id).
// Missing file leaves all fields zero/false (zero runtime impact on normal titles).
void nupQuirksLoad(FsFileSystem* sd, u64 title_id);

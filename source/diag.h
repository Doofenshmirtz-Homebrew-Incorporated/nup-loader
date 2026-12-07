// SPDX-License-Identifier: MIT
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <switch.h>

u64 nupStripCodePac(u64 addr);
void nupFmtAddrMod(u64 addr, char* out, size_t sz);

void nupDiagReset(void);
void nupDiagRegisterExceptionHandler(bool force);
// Routes CPU exceptions to the loader's libnx handler. The process entry is the donor's
// rtld, which on an exception jumps through a pointer in its own .data and, when that is
// empty, returns 0xf801 to the kernel (crash report, process killed). This writes
// __libnx_exception_entry into that slot.
void nupDiagHookRtldExceptionEntry(void);
void nupDiagRegisterAbortObservers(void);
// Starts the heartbeat thread. With tracing on it also rewrites
// /kaihen/traces/<title_id>.crumbs.txt every 100 ms: each game thread's pc, lr and
// frame-pointer call chain, so a crash the exception handler never sees still leaves
// where every thread was at most 100 ms before.
void nupDiagStartHeartbeat(FsFileSystem* sd, u64 title_id);
// Game thread handles, as the sdk's svcCreateThread / svcCloseHandle pass through the
// SVC layer (svc_hipc.c). Lock-free: called on game threads.
void nupDiagNoteThreadCreated(Handle h);
void nupDiagNoteHandleClosed(Handle h);
// Logs mapped sizes by memory type and the largest regions, with used/total memory.
void nupDiagLogMemoryMap(const char* tag);
void nupDiagDumpLatestErpt(Handle hen_sm, FsFileSystem* sd);

void nupOnBeforeInitSdkModule(void);
void nupOnBeforeNninitStartup(void);
void nupOnBeforeNnMain(void);
void nupRecordWorkerThread(void* thread_type, void* fn);
void nupRecordWorkerThreadName(void* thread_type, const char* name);
void nupLogBacktrace(const char* tag, u64 caller, u64 arg0, u64 arg1);
void nupDiagDumpAbortContext(u64 caller);
// Writes every readable memory region's non-zero pages, the current thread's registers
// and the module table to `path`, for replaying `entry_pc` off the console
// (tools/core_emu.py). Format: see the comment above its definition.
void nupDiagCoreSnapshot(FsFileSystem* sd, const char* path, u64 entry_pc);

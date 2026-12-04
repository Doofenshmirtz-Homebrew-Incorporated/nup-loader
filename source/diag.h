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
void nupDiagStartHeartbeat(void);
void nupDiagDumpLatestErpt(Handle hen_sm, FsFileSystem* sd);

void nupOnBeforeInitSdkModule(void);
void nupOnBeforeNninitStartup(void);
void nupOnBeforeNnMain(void);
void nupRecordWorkerThread(void* thread_type, void* fn);
void nupRecordWorkerThreadName(void* thread_type, const char* name);
void nupLogBacktrace(const char* tag, u64 caller, u64 arg0, u64 arg1);
void nupDiagDumpAbortContext(u64 caller);

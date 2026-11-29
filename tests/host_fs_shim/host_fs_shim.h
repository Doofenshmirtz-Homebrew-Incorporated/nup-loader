// SPDX-License-Identifier: MIT
// Test-side controls for the host shim (host_fs.c, log_stub.c).
#pragma once

#include <stdio.h>
#include <switch.h>

// Mounts host_root (an existing host directory) as an SD card: "/" is host_root. Close it with
// fsFsClose.
Result hostFsMount(FsFileSystem* out, const char* host_root);

// Sessions currently open (SD mounts, files, directories). After a VfsRomfs is destroyed only
// the mounts should remain.
long hostFsLiveObjects(void);

typedef struct {
    u64 file_opens;
    u64 dir_opens;
    u64 file_reads;
    u64 read_bytes;
} HostFsStats;

HostFsStats hostFsStats(void);

// Lets IFileSystem DeleteFile through (off by default: writes are refused). Only for a test that
// deletes files it made itself, such as ui.c's "once:" autolaunch.txt.
void hostFsAllowDeletes(bool allow);

// While set, one line per fsp-srv command goes to out ("ipc <sd|file|dir> <cmd> ..."), so two
// builds can be compared down to the calls they make. NULL turns it off.
void hostFsTrace(FILE* out);

// Fault injection for IFile reads: the next count reads fail with an I/O error.
void hostFsFailNextReads(u32 count);
// Every IFile read returns at most max_bytes (0 = no cap), like a file that shrank after a build.
void hostFsSetReadCap(u64 max_bytes);

// Everything nupLogf and nupLogBufferedf wrote since the last reset.
const char* hostLogText(void);
void hostLogReset(void);

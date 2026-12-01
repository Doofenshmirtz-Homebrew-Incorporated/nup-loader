// SPDX-License-Identifier: MIT
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <switch.h>

#include "ui.h"

// Returns true if /kaihen/home/<title_id>.txt exists on SD (installed by our forwarder).
bool homeForwarderIsInstalled(FsFileSystem* sd, u64 title_id);

// Builds minimal Control + Program (hbloader + game's own signed main.npdm) + Meta NCAs
// on NcmStorageId_SdCard, registers them in NCM + NS (PushApplicationRecord), and writes
// /kaihen/home/<title_id>.txt so launching the native HOME tile chain-loads nup-loader.
// Requires header_key in /switch/prod.keys (or /kaihen/prod.keys) and FS NCA sigpatch active.
Result homeForwarderInstall(FsFileSystem* sd, const NupEntry* entry,
                            char* out_msg, size_t out_msg_sz);

// Removes a forwarder installed by homeForwarderInstall() (refuses titles without
// /kaihen/home/<title_id>.txt so real installed games are never touched).
Result homeForwarderRemove(FsFileSystem* sd, u64 title_id,
                           char* out_msg, size_t out_msg_sz);

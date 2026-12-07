// SPDX-License-Identifier: MIT
#include <stdbool.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <switch.h>
#include <kaihen.h>

#include "caps.h"
#include "compat_alloc.h"
#include "diag.h"
#include "elf_loader.h"
#include "home_forwarder.h"
#include "hooks.h"
#include "log.h"
#include "native_boot.h"
#include "nup.h"
#include "quirks.h"
#include "nup_romfs.h"
#include "nupvfs_proto.h"
#include "svc_hipc.h"
#include "trace.h"
#include "ui.h"
#include "vfs_romfs.h"

#define NUP_BUILD_TAG "0325-cap72"

static bool g_romfs_ui_printed = false;

static void romfs_progress_ui(u32 dirs, u32 files) {
    printf("\r  [4/6] Indexing RomFS: %u dirs, %u files...   ", dirs, files);
    consoleUpdate(NULL);
    g_romfs_ui_printed = true;
}

// Keep libnx's own heap compact (256 MiB: enough for NSO staging)
// so ~5.8 GiB remains free for the launched game's heap and GPU/virtual memory.
size_t __nx_heap_size = 0x10000000;

static NupEntry g_entries[MAX_NUP_ENTRIES];
static int g_entry_count = 0;
static int g_cursor = 0;
static char g_skip_note[256] = {};
static FsFileSystem g_sd = {};
static bool g_sd_open = false;
static NupArchive g_nup = {};
ModuleSet g_mods = {};
static bool g_from_once_autolaunch = false;
// Set once a .nup launch has failed with NSOs still mapped (refuse_later_launches): the menu
// then refuses A and Y, the in-process launches, until this process ends. Going back to the
// homebrew menu (+ or B) keeps the process, so the line names closing the software from HOME.
static bool g_launches_refused = false;
#define NUP_RESTART_LINE "close the software from the HOME menu, then start the homebrew menu again (hold R), " \
                         "before launching another game"

static u64 read_donor_cfg(FsFileSystem* sd, bool want_sw1) {
    if (!sd) return 0;
    FsFile f = {};
    if (R_FAILED(nupRawFsOpenFile(sd, "/kaihen/donors.cfg", FsOpenMode_Read, &f)))
        return 0;
    char buf[512] = {};
    u64 got = 0;
    const Result rrc = nupRawFileRead(&f, 0, buf, sizeof(buf) - 1, &got);
    serviceClose(&f.s);
    if (R_FAILED(rrc) || got == 0 || got >= sizeof(buf)) return 0;
    buf[got] = '\0';

    const char* key = want_sw1 ? "sw1=" : "sw2=";
    char* line = buf;
    while (*line) {
        char* nl = strchr(line, '\n');
        if (nl) *nl = '\0';
        while (*line == ' ' || *line == '\t' || *line == '\r') line++;
        if (strncmp(line, key, 4) == 0) {
            const u64 tid = strtoull(line + 4, NULL, 16);
            if (want_sw1 ? ((tid >> 56) == 0x01u) : ((tid >> 56) == 0x04u || (tid >> 56) == 0x01u))
                return tid;
        }
        if (!nl) break;
        line = nl + 1;
    }
    return 0;
}

#define NCM_MODULE_ID 5u
#define SF_MODULE_ID 10u
#define NCM_RC_CONTENT_META_NOT_FOUND MAKERESULT(NCM_MODULE_ID, 7)

static bool ncm_get_platform_is_unsupported(Result rc) {
    return rc == MAKERESULT(Module_Libnx, LibnxError_IncompatSysVer) ||
           rc == MAKERESULT(NCM_MODULE_ID, 190) ||
           rc == MAKERESULT(SF_MODULE_ID, 1) ||
           rc == MAKERESULT(SF_MODULE_ID, 221);
}

static int ncm_db_key_has_sw2_program(NcmContentMetaDatabase* db, const NcmContentMetaKey* key) {
    if (!db || !key) return -1;
    u8 plat = 0;
    const Result prc = ncmContentMetaDatabaseGetPlatform(db, &plat, key);
    bool indeterminate = false;
    if (R_SUCCEEDED(prc)) {
        if (plat != 0)
            return 1;
    } else if (!ncm_get_platform_is_unsupported(prc)) {
        indeterminate = true;
    }
    NcmContentInfo infos[16] = {};
    const s32 max_infos = (s32)(sizeof(infos) / sizeof(infos[0]));
    s32 start_index = 0;
    for (int page = 0; page < 64; page++) {
        s32 written = 0;
        if (R_FAILED(ncmContentMetaDatabaseListContentInfo(db, &written, infos, max_infos, key, start_index)) ||
            written < 0 || written > max_infos)
            return -1;
        for (s32 i = 0; i < written; i++) {
            if (infos[i].content_type == NcmContentType_Program && infos[i].id_offset > 0)
                return 1;
        }
        if (written < max_infos)
            return indeterminate ? -1 : 0;
        if (start_index > INT32_MAX - written)
            return -1;
        start_index += written;
    }
    return -1;
}

static bool ncm_db_open_is_absent(Result rc) {
    if (R_MODULE(rc) != NCM_MODULE_ID)
        return false;
    const u32 desc = R_DESCRIPTION(rc);
    return desc == 12u || (desc >= 260u && desc <= 268u);
}

static int ncm_title_has_sw2_upgrade(u64 app_id, NcmContentMetaDatabase* dbs, const Result* db_rc, int db_cnt) {
    if (!dbs || !db_rc || db_cnt <= 0) return -1;
    const u64 patch_id = app_id | 0x800ULL;
    bool indeterminate = false;
    for (int d = 0; d < db_cnt; d++) {
        if (R_FAILED(db_rc[d])) {
            if (!ncm_db_open_is_absent(db_rc[d]))
                indeterminate = true;
            continue;
        }
        NcmContentMetaKey pkey = {};
        const Result rc = ncmContentMetaDatabaseGetLatestContentMetaKey(&dbs[d], &pkey, patch_id);
        if (R_SUCCEEDED(rc)) {
            const int st = ncm_db_key_has_sw2_program(&dbs[d], &pkey);
            if (st > 0)
                return 1;
            if (st < 0)
                indeterminate = true;
        } else if (rc != NCM_RC_CONTENT_META_NOT_FOUND) {
            indeterminate = true;
        }
    }
    return indeterminate ? -1 : 0;
}

static u32 read_pfs0_npdm_sysres(FsFileSystem* sd, const char* path) {
    if (!sd || !path || !path[0] || strnlen(path, FS_MAX_PATH) >= FS_MAX_PATH) return 0;
    FsFile f = {};
    if (R_FAILED(nupRawFsOpenFile(sd, path, FsOpenMode_Read, &f)))
        return 0;
    u32 sysres = 0;
    u8 hdr[0x10] = {};
    u64 got = 0;
    if (R_SUCCEEDED(fsFileRead(&f, 0, hdr, sizeof(hdr), FsReadOption_None, &got)) &&
        got == sizeof(hdr) && memcmp(hdr, "PFS0", 4) == 0) {
        u32 count = 0, str_sz = 0;
        memcpy(&count, hdr + 4, 4);
        memcpy(&str_sz, hdr + 8, 4);
        if (count >= 1 && count <= 32 && str_sz > 0 && str_sz <= 0x400) {
            const u64 str_base = 0x10ULL + (u64)count * 24ULL;
            const u64 data_base = str_base + str_sz;
            u8 meta[0x20] = {};
            for (u32 i = 0; i < count; i++) {
                u8 ent[24] = {};
                if (R_FAILED(fsFileRead(&f, 0x10 + (s64)i * 24, ent, 24, FsReadOption_None, &got)) || got != 24)
                    break;
                u64 foff = 0, fsz = 0;
                u32 noff = 0;
                memcpy(&foff, ent + 0, 8);
                memcpy(&fsz, ent + 8, 8);
                memcpy(&noff, ent + 16, 4);
                if (noff >= str_sz || fsz < 0x20) continue;
                char name[32] = {};
                u64 nlen = str_sz - noff;
                if (nlen > sizeof(name) - 1) nlen = sizeof(name) - 1;
                if (R_SUCCEEDED(fsFileRead(&f, (s64)(str_base + noff), name, nlen, FsReadOption_None, &got)) &&
                    got == nlen && memchr(name, '\0', got) != NULL &&
                    strcmp(name, "main.npdm") == 0) {
                    if (foff <= (u64)INT64_MAX - data_base &&
                        sizeof(meta) <= (u64)INT64_MAX - (data_base + foff) &&
                        R_SUCCEEDED(fsFileRead(&f, (s64)(data_base + foff), meta, sizeof(meta), FsReadOption_None, &got)) &&
                        got == sizeof(meta) && memcmp(meta, "META", 4) == 0) {
                        memcpy(&sysres, meta + 0x14, 4);
                    }
                    break;
                }
            }
        }
    }
    fsFileClose(&f);
    return sysres;
}

static bool read_target_npdm(FsFileSystem* sd, const NupEntry* entry,
                             u8* buf, size_t buf_sz, u32* out_sz) {
    if (out_sz) *out_sz = 0;
    if (!sd || !entry || entry->is_nup || !buf || buf_sz < 0x80) return false;
    if (!memchr(entry->path, '\0', sizeof(entry->path))) return false;
    char p[FS_MAX_PATH];
    if (!nupRawResolveExefsDir(sd, entry->path, p, sizeof(p))) return false;
    const size_t dir_len = strlen(p);
    static const char npdm_name[] = "/main.npdm";
    if (dir_len >= sizeof(p) - sizeof(npdm_name)) return false;
    memcpy(p + dir_len, npdm_name, sizeof(npdm_name));
    FsFile f = {};
    if (R_FAILED(nupRawFsOpenFile(sd, p, FsOpenMode_Read, &f)))
        return false;
    s64 sz = 0;
    u64 got = 0;
    const bool ok = R_SUCCEEDED(nupRawFileGetSize(&f, &sz)) &&
                    sz >= 0x80 && sz <= (s64)buf_sz &&
                    R_SUCCEEDED(nupRawFileRead(&f, 0, buf, (u64)sz, &got)) &&
                    got == (u64)sz && memcmp(buf, "META", 4) == 0;
    fsFileClose(&f);
    if (ok && out_sz) *out_sz = (u32)sz;
    return ok;
}

static u32 read_target_sysres(FsFileSystem* sd, const NupEntry* entry) {
    if (!sd || !entry || !entry->path[0]) return 0;
    // A .nup's main.npdm is inside the archive; nupProbe read its sysres when the entry was made.
    if (entry->is_nup) return entry->npdm_sysres;
    static u8 npdm[0x2000];
    u32 sz = 0;
    if (!read_target_npdm(sd, entry, npdm, sizeof(npdm), &sz) || sz < 0x18)
        return 0;
    u32 sysres = 0;
    memcpy(&sysres, npdm + 0x14, 4);
    return sysres;
}

static NupTargetStack probe_target_stack(FsFileSystem* sd, const NupEntry* entry) {
    const NupTargetStack tid_stack = entry ? nupTargetStackFromTitleId(entry->title_id)
                                           : NUP_STACK_UNKNOWN;
    if (tid_stack != NUP_STACK_UNKNOWN)
        return tid_stack;

    static u8 npdm[0x2000];
    u32 sz = 0;
    if (read_target_npdm(sd, entry, npdm, sizeof(npdm), &sz))
        return nupNpdmDetectStack(npdm, sz);
    return NUP_STACK_UNKNOWN;
}

static u32 query_title_sysres(FsFileSystem* sd, Handle ldr_root, u64 tid, u8 storage_id, u8 attr) {
    char pol[0x80];
    snprintf(pol, sizeof(pol), "/kaihen/bin/policy/%016llx.nsp", (unsigned long long)tid);
    const u32 cached = read_pfs0_npdm_sysres(sd, pol);
    if (cached > 0)
        return cached;
    if (ldr_root == INVALID_HANDLE)
        return 0;

    Service loader = {};
    serviceCreate(&loader, ldr_root);
    loader.own_handle = 0;
    const struct {
        u8 attributes;
        u8 storage_id;
        u64 program_id;
    } req = { attr, storage_id, tid };
    u8 code_info[0x1a4] = {};
    FsFileSystem code_fs = {};
    u32 sysres = 0;
    if (R_SUCCEEDED(serviceDispatchIn(&loader, 0, req,
            .buffer_attrs = {SfBufferAttr_HipcMapAlias | SfBufferAttr_Out},
            .buffers = {{code_info, sizeof(code_info)}},
            .out_num_objects = 1,
            .out_objects = &code_fs.s))) {
        FsFile npdm = {};
        if (R_SUCCEEDED(fsFsOpenFile(&code_fs, "/main.npdm", FsOpenMode_Read, &npdm))) {
            u8 meta[0x20] = {};
            u64 got = 0;
            if (R_SUCCEEDED(fsFileRead(&npdm, 0, meta, sizeof(meta), FsReadOption_None, &got)) &&
                got == sizeof(meta) && memcmp(meta, "META", 4) == 0) {
                memcpy(&sysres, meta + 0x14, 4);
            }
            fsFileClose(&npdm);
        }
        fsFsClose(&code_fs);
    }
    return sysres;
}

static u64 find_matching_donor(FsFileSystem* sd, Handle hen_sm, bool want_sw1, u32 min_sysres) {
    const u64 cfg_tid = read_donor_cfg(sd, want_sw1);
    if (cfg_tid)
        return cfg_tid;

    Result nrc = ncmInitialize();
    if (R_FAILED(nrc) && hen_sm != INVALID_HANDLE) {
        Handle ncm_h = INVALID_HANDLE;
        const SmServiceName encoded = smEncodeName("ncm");
        Service proxy = {};
        serviceCreate(&proxy, hen_sm);
        proxy.own_handle = 0;
        if (R_SUCCEEDED(serviceDispatchIn(&proxy, 1, encoded,
                .out_handle_attrs = {SfOutHandleAttr_HipcMove},
                .out_handles = &ncm_h)) && ncm_h != INVALID_HANDLE) {
            smAddOverrideHandle(encoded, ncm_h);
            nrc = ncmInitialize();
        }
    }
    if (R_FAILED(nrc))
        return 0;

    Handle ldr_root = INVALID_HANDLE;
    {
        Service ro = {}, hen = {};
        if (R_SUCCEEDED(kaihenGetRoSession(&ro))) {
            if (R_SUCCEEDED(kaihenOpenHomebrewSession(&ro, &hen))) {
                henGetLoaderRoot(&hen, &ldr_root);
                serviceClose(&hen);
            }
            serviceClose(&ro);
        }
    }

    static const NcmStorageId storages[3] = {
        NcmStorageId_SdCard,
        NcmStorageId_BuiltInUser,
        NcmStorageId_GameCard,
    };
    NcmContentMetaDatabase dbs[3] = {};
    Result db_rc[3] = {};
    bool db_ok[3] = {};
    for (int s = 0; s < 3; s++) {
        db_rc[s] = ncmOpenContentMetaDatabase(&dbs[s], storages[s]);
        db_ok[s] = R_SUCCEEDED(db_rc[s]);
    }

    u64 chosen = 0;
    u32 best_sysres = 0;
    bool best_has_s1_nsp = false;
    u64 fallback = 0;
    NcmContentMetaKey keys[64];
    const s32 max_keys = (s32)(sizeof(keys) / sizeof(keys[0]));

    if (want_sw1) {
        for (int s = 0; s < 3; s++) {
            if (!db_ok[s]) continue;
            s32 total = 0, written = 0;
            if (R_FAILED(ncmContentMetaDatabaseList(&dbs[s], &total, &written, keys, max_keys,
                    NcmContentMetaType_Application, 0,
                    0x0100000000010000ULL, 0x01FFFFFFFFFFFFFFULL,
                    NcmContentInstallType_Full)) ||
                written <= 0 || written > max_keys)
                continue;
            for (s32 i = 0; i < written; i++) {
                // Skip Switch 2 Edition titles (launching them boots 0400... program1)
                if (ncm_db_key_has_sw2_program(&dbs[s], &keys[i]) != 0 ||
                    ncm_title_has_sw2_upgrade(keys[i].id, dbs, db_rc, 3) != 0)
                    continue;
                if (homeForwarderIsInstalled(sd, keys[i].id))
                    continue;
                if (!fallback)
                    fallback = keys[i].id;
                char s1_nsp[0x80];
                snprintf(s1_nsp, sizeof(s1_nsp), "/kaihen/bin/s1/%016llx.nsp",
                         (unsigned long long)keys[i].id);
                u32 et = 0;
                const bool has_nsp = (sd && R_SUCCEEDED(nupRawFsGetEntryType(sd, s1_nsp, &et)) &&
                                      et == FsDirEntryType_File);
                const u32 sr = query_title_sysres(sd, ldr_root, keys[i].id, (u8)storages[s], 0);
                const bool meets = (min_sysres > 0) ? (sr >= min_sysres) : (sr > 0);
                const bool best_meets = (min_sysres > 0) ? (best_sysres >= min_sysres) : (best_sysres > 0);
                bool better = false;
                if (!chosen) {
                    if (sr > 0 || has_nsp) better = true;
                } else if (meets && !best_meets) {
                    better = true;
                } else if (meets == best_meets) {
                    if (sr > best_sysres) better = true;
                    else if (sr == best_sysres && has_nsp && !best_has_s1_nsp) better = true;
                }
                if (better) {
                    chosen = keys[i].id;
                    best_sysres = sr;
                    best_has_s1_nsp = has_nsp;
                }
            }
        }
    } else {
        // Prefer native Switch 2 (0400...) titles with highest sysres
        for (int s = 0; s < 3; s++) {
            if (!db_ok[s]) continue;
            s32 total = 0, written = 0;
            if (R_FAILED(ncmContentMetaDatabaseList(&dbs[s], &total, &written, keys, max_keys,
                    NcmContentMetaType_Application, 0,
                    0x0400000000010000ULL, 0x04FFFFFFFFFFFFFFULL,
                    NcmContentInstallType_Full)) ||
                written <= 0 || written > max_keys)
                continue;
            for (s32 i = 0; i < written; i++) {
                if (homeForwarderIsInstalled(sd, keys[i].id))
                    continue;
                const u32 sr = query_title_sysres(sd, ldr_root, keys[i].id, (u8)storages[s], 1);
                if (!chosen || sr > best_sysres) {
                    chosen = keys[i].id;
                    best_sysres = sr;
                }
            }
        }
        // Fallback: Switch 2 Edition (0100... with program1 upgrade)
        for (int s = 0; s < 3 && !chosen && !fallback; s++) {
            if (!db_ok[s]) continue;
            s32 total = 0, written = 0;
            if (R_FAILED(ncmContentMetaDatabaseList(&dbs[s], &total, &written, keys, max_keys,
                    NcmContentMetaType_Application, 0,
                    0x0100000000010000ULL, 0x01FFFFFFFFFFFFFFULL,
                    NcmContentInstallType_Full)) ||
                written <= 0 || written > max_keys)
                continue;
            for (s32 i = 0; i < written; i++) {
                if (homeForwarderIsInstalled(sd, keys[i].id))
                    continue;
                if (ncm_db_key_has_sw2_program(&dbs[s], &keys[i]) > 0 ||
                    ncm_title_has_sw2_upgrade(keys[i].id, dbs, db_rc, 3) > 0) {
                    fallback = keys[i].id;
                    break;
                }
            }
        }
    }

    if (ldr_root != INVALID_HANDLE)
        svcCloseHandle(ldr_root);
    for (int s = 0; s < 3; s++) {
        if (db_ok[s]) ncmContentMetaDatabaseClose(&dbs[s]);
    }
    ncmExit();
    return chosen ? chosen : fallback;
}

static void log_policy_diag(FsFileSystem* sd, const char* fmt, ...) {
    if (!sd || !fmt) return;
    char buf[0x200];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (n <= 0) return;
    if ((size_t)n >= sizeof(buf)) n = (int)sizeof(buf) - 1;
    nupLogf("%s", buf);
    nupRawFsCreateDir(sd, "/kaihen");
    nupRawFsCreateDir(sd, "/kaihen/logs");
    const char* p = "/kaihen/logs/policy_cache.log";
    u32 et = 0;
    if (R_FAILED(nupRawFsGetEntryType(sd, p, &et)) || et != FsDirEntryType_File)
        nupRawFsCreateFile(sd, p, 0, 0);
    FsFile f = {};
    if (R_SUCCEEDED(nupRawFsOpenFile(sd, p, FsOpenMode_Write | FsOpenMode_Append, &f))) {
        s64 sz = 0;
        nupRawFileGetSize(&f, &sz);
        nupRawFileSetSize(&f, sz + n);
        nupRawFileWrite(&f, sz, buf, (u64)n, FsWriteOption_Flush);
        fsFileClose(&f);
    }
}

static bool ensure_donor_policy_cached(FsFileSystem* sd, u64 donor, bool want_sw1, u32 required_sysres) {
    if (!sd || !donor) return false;
    char pol_path[0x80];
    snprintf(pol_path, sizeof(pol_path), "/kaihen/bin/policy/%016llx.nsp", (unsigned long long)donor);
    u32 min_sysres = want_sw1 ? 0x4000000u : 0x6000000u;
    if (required_sysres > min_sysres) {
        const u64 aligned = ((u64)required_sysres + 0x1FFFFFull) & ~0x1FFFFFull;
        min_sysres = (aligned > 0x1FE00000ull) ? 0x1FE00000u : (u32)aligned;
    }
    const u32 existing = read_pfs0_npdm_sysres(sd, pol_path);
    if (existing >= min_sysres)
        return true;

    Handle ldr_root = INVALID_HANDLE;
    Result rc_ro = 0, rc_hen = 0, rc_ldr = 0;
    {
        Service ro = {}, hen = {};
        rc_ro = kaihenGetRoSession(&ro);
        if (R_SUCCEEDED(rc_ro)) {
            rc_hen = kaihenOpenHomebrewSession(&ro, &hen);
            if (R_SUCCEEDED(rc_hen)) {
                rc_ldr = henGetLoaderRoot(&hen, &ldr_root);
                serviceClose(&hen);
            }
            serviceClose(&ro);
        }
    }
    if (ldr_root == INVALID_HANDLE) {
        log_policy_diag(sd, "[policy] donor=%016llx ldr_root failed (ro=0x%x hen=0x%x ldr=0x%x)\n",
                        (unsigned long long)donor, rc_ro, rc_hen, rc_ldr);
        return false;
    }

    static const u8 storages[3] = {
        NcmStorageId_SdCard,
        NcmStorageId_BuiltInUser,
        NcmStorageId_GameCard,
    };
    const u8 attr = want_sw1 ? 0u : 1u;
    static u8 npdm_buf[0x2000];
    u32 npdm_sz = 0;
    Result last_open_rc = 0;

    Service loader = {};
    serviceCreate(&loader, ldr_root);
    loader.own_handle = 0;
    for (int s = 0; s < 3 && !npdm_sz; s++) {
        const struct {
            u8 attributes;
            u8 storage_id;
            u64 program_id;
        } req = { attr, storages[s], donor };
        u8 code_info[0x1a4] = {};
        FsFileSystem code_fs = {};
        last_open_rc = serviceDispatchIn(&loader, 0, req,
            .buffer_attrs = {SfBufferAttr_HipcMapAlias | SfBufferAttr_Out},
            .buffers = {{code_info, sizeof(code_info)}},
            .out_num_objects = 1,
            .out_objects = &code_fs.s);
        if (R_SUCCEEDED(last_open_rc)) {
            FsFile f = {};
            Result frc = nupRawFsOpenFile(&code_fs, "/main.npdm", FsOpenMode_Read, &f);
            if (R_SUCCEEDED(frc)) {
                s64 sz = 0;
                u64 got = 0;
                if (R_SUCCEEDED(nupRawFileGetSize(&f, &sz)) && sz >= 0x80 && sz <= (s64)sizeof(npdm_buf) &&
                    R_SUCCEEDED(nupRawFileRead(&f, 0, npdm_buf, (u64)sz, &got)) &&
                    got == (u64)sz) {
                    npdm_sz = (u32)sz;
                }
                fsFileClose(&f);
            } else {
                last_open_rc = frc;
            }
            fsFsClose(&code_fs);
        }
    }
    svcCloseHandle(ldr_root);

    if (npdm_sz < 0x80 || memcmp(npdm_buf, "META", 4) != 0) {
        log_policy_diag(sd, "[policy] donor=%016llx read main.npdm failed (sz=%u rc=0x%x)\n",
                        (unsigned long long)donor, npdm_sz, last_open_rc);
        return false;
    }
    const u8 flags0 = npdm_buf[0x0c];
    const bool is64 = (flags0 & 1u) != 0;
    const u8 as_type = (flags0 >> 1) & 7u;
    if (!is64 || (as_type != 3u && as_type != 4u)) {
        log_policy_diag(sd, "[policy] donor=%016llx skip non-64/39-42bit (flags0=0x%02x)\n",
                        (unsigned long long)donor, flags0);
        return false;
    }
    u32 sysres = 0;
    memcpy(&sysres, npdm_buf + 0x14, 4);
    if (sysres >= min_sysres)
        return true;
    sysres = min_sysres;
    memcpy(npdm_buf + 0x14, &sysres, 4);
    u32 stack = 0;
    memcpy(&stack, npdm_buf + 0x1c, 4);
    if (stack < 0x100000u) {
        stack = 0x100000u;
        memcpy(npdm_buf + 0x1c, &stack, 4);
    }

    nupRawFsCreateDir(sd, "/kaihen");
    nupRawFsCreateDir(sd, "/kaihen/bin");
    nupRawFsCreateDir(sd, "/kaihen/bin/policy");

    enum { BASE_HDR = 16 + 24, HDR_SZ = 64, NAMES_SZ = HDR_SZ - BASE_HDR };
    u8 hdr[HDR_SZ] = {};
    memcpy(hdr, "PFS0", 4);
    const u32 cnt = 1, names_sz = NAMES_SZ;
    const u64 p_sz = npdm_sz;
    memcpy(hdr + 4, &cnt, 4);
    memcpy(hdr + 8, &names_sz, 4);
    memcpy(hdr + 16 + 8, &p_sz, 8);
    memcpy(hdr + BASE_HDR, "main.npdm", sizeof("main.npdm"));

    const s64 total_sz = (s64)HDR_SZ + (s64)npdm_sz;
    nupRawFsDeleteFile(sd, pol_path);
    Result crc = nupRawFsCreateFile(sd, pol_path, total_sz, 0);
    if (R_FAILED(crc)) {
        log_policy_diag(sd, "[policy] create %s failed rc=0x%x\n", pol_path, crc);
        return false;
    }
    FsFile out = {};
    Result orc = nupRawFsOpenFile(sd, pol_path, FsOpenMode_Write, &out);
    if (R_FAILED(orc)) {
        log_policy_diag(sd, "[policy] open %s failed rc=0x%x\n", pol_path, orc);
        return false;
    }
    Result w1 = nupRawFileWrite(&out, 0, hdr, HDR_SZ, FsWriteOption_None);
    Result w2 = nupRawFileWrite(&out, HDR_SZ, npdm_buf, npdm_sz, FsWriteOption_Flush);
    fsFileClose(&out);
    nupRawFsCommit(sd);
    log_policy_diag(sd, "[policy] wrote %s (sz=%lld sysres=0x%x w1=0x%x w2=0x%x)\n",
                    pol_path, (long long)total_sz, sysres, w1, w2);
    return R_SUCCEEDED(w1) && R_SUCCEEDED(w2);
}

static Result try_auto_donor_pivot(FsFileSystem* sd, Handle hen_sm,
                                   const NupEntry* entry, bool trace_mode,
                                   bool want_sw1, bool native_boot,
                                   bool headless, char* out_msg, size_t out_msg_sz) {
    if (!sd || !entry)
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    u64 host_tid = 0;
    svcGetInfo(&host_tid, InfoType_ProgramId, CUR_PROCESS_HANDLE, 0);
    const u32 target_sysres = read_target_sysres(sd, entry);
    const bool host_matches = want_sw1 ? ((host_tid >> 56) == 0x01u) : ((host_tid >> 56) == 0x04u);
    const u64 donor = (native_boot && host_matches)
        ? host_tid
        : find_matching_donor(sd, hen_sm, want_sw1, target_sysres);
    if (!donor) {
        if (out_msg && out_msg_sz)
            snprintf(out_msg, out_msg_sz, "No installed %s donor found (set /kaihen/donors.cfg)",
                     want_sw1 ? "Switch 1" : "Switch 2");
        return MAKERESULT(Module_Libnx, LibnxError_NotFound);
    }

    // Ensure donor's boosted Mount #1 policy PFS0 exists on SD BEFORE launching donor,
    // raising sysres to max(64/96 MiB, target_sysres) so the very first launch covers it.
    ensure_donor_policy_cached(sd, donor, want_sw1, target_sysres);

    if (!native_boot) {
        Result wrc = nupUiWriteAutolaunchOnce(sd, entry->path, trace_mode);
        if (R_FAILED(wrc)) {
            if (out_msg && out_msg_sz)
                snprintf(out_msg, out_msg_sz, "write autolaunch failed: 0x%x", wrc);
            return wrc;
        }
        Service ro = {}, hen = {};
        if (R_SUCCEEDED(kaihenGetRoSession(&ro)) &&
            R_SUCCEEDED(kaihenOpenHomebrewSession(&ro, &hen))) {
            serviceDispatch(&hen, HEN_CMD_CLEAR_NEXT_PACKAGE);
            serviceDispatch(&hen, HEN_CMD_ARM_NEXT_LAUNCH);
            serviceClose(&hen);
        }
    }

    if (!headless) {
        consoleClear();
        printf("  Auto-Donor Pivot (%s)\n", want_sw1 ? "Switch 1" : "Switch 2");
        printf("  Target: %s (%016llx)\n", entry->label, (unsigned long long)entry->title_id);
        printf("  Donor:  %016llx\n\n", (unsigned long long)donor);
        printf("  Switching donor automatically...\n");
        consoleUpdate(NULL);
    }

    Result lrc = appletRequestLaunchApplication(donor, NULL);
    nupLogf("[pivot] want_sw1=%d native=%d donor=%016llx appletRequestLaunchApplication rc=0x%x\n",
            want_sw1 ? 1 : 0, native_boot ? 1 : 0, (unsigned long long)donor, lrc);
    if (R_SUCCEEDED(lrc)) {
        svcSleepThread(300000000ULL);
        return 0;
    }

    // Never leave a stale autolaunch.txt behind on failure (would hijack next HBMenu launch)
    if (!native_boot) {
        nupRawFsDeleteFile(sd, "/kaihen/autolaunch.txt");
    }
    if (out_msg && out_msg_sz)
        snprintf(out_msg, out_msg_sz, "%s donor %016llx auto-launch failed (0x%x); open a %s donor from HOME",
                 want_sw1 ? "Sw1" : "Sw2", (unsigned long long)donor, lrc,
                 want_sw1 ? "Switch 1" : "Switch 2");
    return lrc;
}

static void cb_notify_exception_ready(void) {
    nupLogf("[6/6] nn::init::Start -> notifyExceptionHandlerReady\n");
    nupDiagRegisterExceptionHandler(false);
}

static void cb_call_initializers(void) {
    nupLogf("[6/6] nn::init::Start -> callInitializers\n");
    elfRunInitArrays(&g_mods, nupDiagRegisterAbortObservers);
    nupOnBeforeNnMain();
    // Every module's initializers (sdk DT_INIT sets tpidr_el0) have run: compat may
    // now allocate through the game's own allocator.
    nupCompatAllocSetNewReady();
    nupLogf("[6/6] callInitializers done -> entering nnMain\n");
}

static void cb_call_finalizers(void) {
    nupLogf("[6/6] nn::init::Start -> callFinalizers\n");
}

static void log_host_process_info(void) {
    u64 cm = 0, pm = 0, used = 0, tot = 0, pid = 0, sys_tot = 0, sys_used = 0, is_app = 0;
    u64 sr_a = 0, sr_s = 0, al_a = 0, al_s = 0;
    svcGetInfo(&cm, InfoType_CoreMask, CUR_PROCESS_HANDLE, 0);
    svcGetInfo(&pm, InfoType_PriorityMask, CUR_PROCESS_HANDLE, 0);
    svcGetInfo(&used, InfoType_UsedMemorySize, CUR_PROCESS_HANDLE, 0);
    svcGetInfo(&tot, InfoType_TotalMemorySize, CUR_PROCESS_HANDLE, 0);
    svcGetInfo(&pid, InfoType_ProgramId, CUR_PROCESS_HANDLE, 0);
    svcGetInfo(&sys_tot, InfoType_SystemResourceSizeTotal, CUR_PROCESS_HANDLE, 0);
    svcGetInfo(&sys_used, InfoType_SystemResourceSizeUsed, CUR_PROCESS_HANDLE, 0);
    svcGetInfo(&is_app, InfoType_IsApplication, CUR_PROCESS_HANDLE, 0);
    svcGetInfo(&sr_a, InfoType_StackRegionAddress, CUR_PROCESS_HANDLE, 0);
    svcGetInfo(&sr_s, InfoType_StackRegionSize, CUR_PROCESS_HANDLE, 0);
    svcGetInfo(&al_a, InfoType_AliasRegionAddress, CUR_PROCESS_HANDLE, 0);
    svcGetInfo(&al_s, InfoType_AliasRegionSize, CUR_PROCESS_HANDLE, 0);
    nupLogf("[5/6] host pid=%016llx is_app=%llu cm=0x%llx pm=0x%llx mem=0x%llx/0x%llx sysres=0x%llx/0x%llx\n",
            (unsigned long long)pid, (unsigned long long)is_app,
            (unsigned long long)cm, (unsigned long long)pm,
            (unsigned long long)used, (unsigned long long)tot,
            (unsigned long long)sys_used, (unsigned long long)sys_tot);
    nupLogf("[5/6] regions stack=[0x%llx+0x%llx] alias=[0x%llx+0x%llx]\n",
            (unsigned long long)sr_a, (unsigned long long)sr_s,
            (unsigned long long)al_a, (unsigned long long)al_s);
}

typedef struct {
    u64 init_start_addr;
    bool init_start_4arg;
    Handle main_thread;
} MainStartCtx;

static void __attribute__((noinline)) run_nn_init_start(void* arg) {
    const MainStartCtx* ctx = (const MainStartCtx*)arg;
    if (ctx->init_start_4arg) {
        typedef void (*NnInitStart4Fn)(u64, u64, void (*)(void), void (*)(void));
        ((NnInitStart4Fn)(uintptr_t)ctx->init_start_addr)(
            (u64)ctx->main_thread, 0,
            cb_notify_exception_ready, cb_call_initializers);
    } else {
        typedef void (*NnInitStart5Fn)(u64, u64, void (*)(void), void (*)(void), void (*)(void));
        ((NnInitStart5Fn)(uintptr_t)ctx->init_start_addr)(
            (u64)ctx->main_thread, 0,
            cb_notify_exception_ready, cb_call_initializers, cb_call_finalizers);
    }
}

static void __attribute__((noinline)) call_on_stack(u64 new_sp, void (*fn)(void*), void* arg) {
    __asm__ volatile(
        "mov x19, sp\n"
        "mov sp, %0\n"
        "mov x0, %2\n"
        "blr %1\n"
        "mov sp, x19\n"
        :
        : "r"(new_sp), "r"(fn), "r"(arg)
        : "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7",
          "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15",
          "x16", "x17", "x18", "x19", "x30", "memory"
    );
}

static u64 g_game_main_stack_end = 0;

static void shrink_libnx_heap_for_game(void) {
    u64 heap_base = 0, heap_region_sz = 0, tot_before = 0, used_before = 0;
    const Result r_hb = svcGetInfo(&heap_base, InfoType_HeapRegionAddress, CUR_PROCESS_HANDLE, 0);
    const Result r_hs = svcGetInfo(&heap_region_sz, InfoType_HeapRegionSize, CUR_PROCESS_HANDLE, 0);
    svcGetInfo(&tot_before, InfoType_TotalMemorySize, CUR_PROCESS_HANDLE, 0);
    svcGetInfo(&used_before, InfoType_UsedMemorySize, CUR_PROCESS_HANDLE, 0);

    if (R_FAILED(r_hb) || R_FAILED(r_hs) || !heap_base || !heap_region_sz ||
        heap_region_sz > UINT64_MAX - heap_base) {
        nupLogf("[5/6] heap shrink skipped: invalid heap region (rc=0x%x/0x%x base=0x%llx sz=0x%llx)\n",
                r_hb, r_hs, (unsigned long long)heap_base, (unsigned long long)heap_region_sz);
        return;
    }
    const u64 heap_limit = heap_base + heap_region_sz;

    u64 high = heap_base;
    const u64 romfs_hi = nupSvcHipcMaxHeapAddr();
    if (romfs_hi > heap_limit) {
        nupLogf("[5/6] heap shrink skipped: romfs_hi=0x%llx exceeds heap_limit=0x%llx\n",
                (unsigned long long)romfs_hi, (unsigned long long)heap_limit);
        return;
    }
    if (romfs_hi > high) high = romfs_hi;
    if (g_mods.count > MAX_LOADED_MODULES) {
        nupLogf("[5/6] heap shrink skipped: invalid module count %u\n", g_mods.count);
        return;
    }
    // A .nup's TOC stays in use after the handoff: the game's RomFS reads take each file's
    // archive offset from it (nup_romfs.c).
    if (g_nup.toc_buf) {
        const u64 base = (u64)(uintptr_t)g_nup.toc_buf;
        if (g_nup.toc_size > UINT64_MAX - base) {
            nupLogf("[5/6] heap shrink skipped: toc_buf range wrap\n");
            return;
        }
        const u64 toc_end = base + g_nup.toc_size;
        if (base >= heap_base && base < heap_limit) {
            if (toc_end > heap_limit) {
                nupLogf("[5/6] heap shrink skipped: toc_buf exceeds heap_limit\n");
                return;
            }
            if (toc_end > high) high = toc_end;
        }
    }
    for (u32 i = 0; i < g_mods.count; i++) {
        if (g_mods.mods[i].src_buf) {
            const u64 base = (u64)(uintptr_t)g_mods.mods[i].src_buf;
            const u64 sz = g_mods.mods[i].src_size ? g_mods.mods[i].src_size : g_mods.mods[i].total_size;
            if (sz > UINT64_MAX - base) {
                nupLogf("[5/6] heap shrink skipped: mod[%u] src_buf range wrap\n", i);
                return;
            }
            const u64 e = base + sz;
            if (base >= heap_base && base < heap_limit) {
                if (e > heap_limit) {
                    nupLogf("[5/6] heap shrink skipped: mod[%u] src_buf exceeds heap_limit\n", i);
                    return;
                }
                if (e > high) high = e;
            }
        }
        if (g_mods.mods[i].bss_buf) {
            const u64 base = (u64)(uintptr_t)g_mods.mods[i].bss_buf;
            const u64 sz = g_mods.mods[i].bss_size ? g_mods.mods[i].bss_size : g_mods.mods[i].total_size;
            if (sz > UINT64_MAX - base) {
                nupLogf("[5/6] heap shrink skipped: mod[%u] bss_buf range wrap\n", i);
                return;
            }
            const u64 e = base + sz;
            if (base >= heap_base && base < heap_limit) {
                if (e > heap_limit) {
                    nupLogf("[5/6] heap shrink skipped: mod[%u] bss_buf exceeds heap_limit\n", i);
                    return;
                }
                if (e > high) high = e;
            }
        }
    }
    if (g_game_main_stack_end >= heap_base && g_game_main_stack_end <= heap_limit &&
        g_game_main_stack_end > high)
        high = g_game_main_stack_end;
    u64 cursor = heap_base;
    bool reached_end = false;
    for (int i = 0; i < 256 && cursor < heap_limit; i++) {
        MemoryInfo mi = {};
        u32 pi = 0;
        if (R_FAILED(svcQueryMemory(&mi, &pi, cursor)) || !mi.size ||
            cursor < mi.addr || cursor - mi.addr >= mi.size) {
            nupLogf("[5/6] heap shrink skipped: svcQueryMemory anomaly at 0x%llx\n",
                    (unsigned long long)cursor);
            return;
        }
        if (mi.type == MemType_Unmapped) {
            reached_end = true;
            break;
        }
        if (mi.size > UINT64_MAX - mi.addr) {
            nupLogf("[5/6] heap shrink skipped: mapped region wrap at 0x%llx\n",
                    (unsigned long long)mi.addr);
            return;
        }
        const u64 region_end = mi.addr + mi.size;
        const u64 clamped_end = region_end > heap_limit ? heap_limit : region_end;
        if (mi.type != MemType_Heap && clamped_end > high)
            high = clamped_end;
        if (clamped_end <= cursor) {
            nupLogf("[5/6] heap shrink skipped: non-advancing cursor at 0x%llx\n",
                    (unsigned long long)cursor);
            return;
        }
        if (clamped_end >= heap_limit) {
            reached_end = true;
            break;
        }
        cursor = clamped_end;
    }
    if (!reached_end && cursor < heap_limit) {
        nupLogf("[5/6] heap shrink skipped: heap region scan incomplete at 0x%llx\n",
                (unsigned long long)cursor);
        return;
    }
    const u64 tmem_reserve = (u64)g_quirks.tmem_reserve_mb * 0x100000ull;
    u64 keep = 0x10000000ull;
    if (high > heap_base) {
        const u64 used_span = high - heap_base;
        const u64 pad = 0x400000ull + tmem_reserve + 0x1fffffull;
        if (used_span > UINT64_MAX - pad) {
            nupLogf("[5/6] heap shrink skipped: keep size wrap (span=0x%llx)\n",
                    (unsigned long long)used_span);
            return;
        }
        keep = (used_span + pad) & ~0x1fffffull;
    }
    if (keep > heap_region_sz || keep > (u64)SIZE_MAX) {
        nupLogf("[5/6] heap shrink skipped: keep=0x%llx exceeds heap_region_sz=0x%llx\n",
                (unsigned long long)keep, (unsigned long long)heap_region_sz);
        return;
    }
    void* shrunk_base = NULL;
    const Result shrink_rc = svcSetHeapSize(&shrunk_base, (size_t)keep);
    if (R_SUCCEEDED(shrink_rc))
        nupSvcHipcSetHostHeap((u64)(uintptr_t)shrunk_base, keep,
                              (tmem_reserve && keep >= tmem_reserve) ? tmem_reserve : 0ull);
    u64 used_after = 0;
    svcGetInfo(&used_after, InfoType_UsedMemorySize, CUR_PROCESS_HANDLE, 0);
    nupLogf("[5/6] heap shrink: heap_base=0x%llx high=0x%llx keep=0x%llx rc=0x%x used: 0x%llx -> 0x%llx (total=0x%llx)\n",
            (unsigned long long)heap_base, (unsigned long long)high,
            (unsigned long long)keep, shrink_rc,
            (unsigned long long)used_before, (unsigned long long)used_after,
            (unsigned long long)tot_before);
}

// Whether a TOC title id names a title: its application bits, bits 12-55, are not all zero.
//     (tid & 0x00FFFFFFFFFFF000) != 0
// Bits 56-63 are the platform (0x01 Switch 1, 0x04 Switch 2) and bits 0-11 the program index or
// content type, so neither 0 nor build_nup.py's default --tid 0x0400000000000000 names one.
static bool toc_tid_names_title(u64 tid) {
    return (tid & 0x00FFFFFFFFFFF000ull) != 0;
}

// The title id the game runs under (sel_tid). It becomes caps.target_tid and so svc_hipc's
// g_title_id, which keys the saves, the RomFS mods, the DLC and the ByProgramId matches.
// BASE rule: the TOC id nupOpenFull took from the best code part, else entry->title_id, which is
// main.npdm's ACI0 id (all a RAW dump has: nupOpenRaw leaves g_nup.title_id at 0). A TOC id that
// names no title (toc_tid_names_title) counts as absent. entry->title_id keys the rest: the menu,
// the audit and trace file names, the ExeFS mods and the donor pivot.
static u64 select_title_id(const NupEntry* entry) {
    return toc_tid_names_title(g_nup.title_id) ? g_nup.title_id : entry->title_id;
}

// What nupOpenFull found in a .nup's TOC: the parts the ExeFS and RomFS layers come from. toc_tid
// is the id nupOpenFull took from the best code part, sel_tid the one the game runs under.
static void log_nup_toc(const NupEntry* entry) {
    nupLogf("[2/6] TOC loaded: parts=%u dirs=%llu files=%llu romfs_layers=%u toc_tid=%016llx sel_tid=%016llx "
            "codec_nonzero=%llu\n",
            g_nup.part_count, (unsigned long long)g_nup.dir_count,
            (unsigned long long)g_nup.file_count, g_nup.romfs_layer_count,
            (unsigned long long)g_nup.title_id, (unsigned long long)select_title_id(entry),
            (unsigned long long)g_nup.codec_nonzero);
    for (u32 pi = 0; pi < g_nup.part_count && pi < 16; pi++) {
        const NupPartEntry* pe = &g_nup.parts[pi];
        nupLogf("  part[%u]: tid=%016llx kind=%u flags=0x%x ver=%u exefs=%u romfs=%u\n",
                pi, (unsigned long long)pe->title_id, pe->kind, pe->flags,
                pe->version, pe->exefs_dir_idx, pe->romfs_dir_idx);
    }
}

// One line when select_title_id splits what a .nup's TOC id and its ACI0 id key. A TOC id that
// names a title is the one it picks, so any difference between the two splits them; the mask on
// bits 0-11 only picks the wording. One that names no title is set aside for the ACI0 id, and the
// line says so unless the ACI0 id is 0 or the two differ in bits 0-11 alone.
static void log_title_ids(const NupEntry* entry) {
    const u64 toc = g_nup.title_id, aci0 = entry->title_id;
    const bool same_above_bit11 = (toc & ~0xFFFull) == (aci0 & ~0xFFFull);
    if (toc_tid_names_title(toc)) {
        if (toc != aci0)
            nupLogf("[tid] TOC id %016llx != main.npdm ACI0 id %016llx (%s): saves, RomFS mods, DLC, "
                    "ByProgramId matches and caps use the TOC id; the menu, audit/trace file names, ExeFS "
                    "mods and the pivot use the ACI0 id\n",
                    (unsigned long long)toc, (unsigned long long)aci0,
                    same_above_bit11 ? "only bits 0-11 differ, as for an update part (+0x800) or another "
                                       "program of the same title"
                                     : "they differ above bit 11 too");
        return;
    }
    if (!aci0 || same_above_bit11)
        return;
    nupLogf("[tid] TOC id %016llx names no title (bits 12-55 all 0, like build_nup.py's default --tid): "
            "saves, RomFS mods, DLC, ByProgramId matches and caps use the main.npdm ACI0 id %016llx, "
            "as the menu, audit/trace file names, ExeFS mods and the pivot do\n",
            (unsigned long long)toc, (unsigned long long)aci0);
}

// The .nup RomFS files nupRomfsBuild would refuse: codec != 0, since nothing on the IPC path
// decompresses. Run right after nupOpenFull, before anything is mapped. Returns how many, after
// one log line naming the first (copied to first, as the TOC goes with nupClose). 0 too when the
// scan could not run, which it logs: the check after hooksInit still stands then.
static u32 scan_compressed_romfs(bool launch, char* first, size_t first_sz) {
    NupRomfsScan scan;
    if (!nupRomfsScan(&g_nup, &scan)) {
        nupLogf("[romfs] the .nup's RomFS could not be scanned for compressed files; the check after hooksInit still runs\n");
        return 0;
    }
    if (!scan.compressed)
        return 0;
    snprintf(first, first_sz, "%.*s", (int)scan.first_name_len, scan.first_name);
    nupLogf("[!] %u RomFS files of the .nup are compressed (codec != 0, first '%s' with codec %u), which "
            "the loader does not serve: %s\n", scan.compressed, first, scan.first_codec,
            launch ? "not starting the game" : "a launch would refuse it");
    return scan.compressed;
}

// Whether elfLoadNupModules left anything mapped by ldr:ro: the modules it counted, and one whose
// MOD0 check failed after the mapping (load_one_nso_ex keeps that one's nro_base and buffer).
static bool mods_left_mapped(const ModuleSet* set) {
    for (u32 i = 0; i < MAX_LOADED_MODULES; i++) {
        if (set->mods[i].nro_base)
            return true;
    }
    return false;
}

// Closes the two sessions launch_nup opened, HEN's SM proxy and the nupvfs plugin, for a .nup
// launch that returns before the handoff, and clears svc_hipc's copy of the plugin session with
// it. Each handle is left INVALID_HANDLE, so a second call closes nothing. svc_hipc's copy of
// hen_sm (hooksInit's) stays until the next hooksInit; only a running game's GetService reads it.
// Her RAW returns keep their own closes, or none, as at c7bdee6.
static void close_launch_sessions(Handle* hen_sm, Handle* vfs_h) {
    if (*vfs_h != INVALID_HANDLE) {
        svcCloseHandle(*vfs_h);
        *vfs_h = INVALID_HANDLE;
        nupSvcHipcSetVfsPlugin(INVALID_HANDLE, 0);
    }
    if (*hen_sm != INVALID_HANDLE) {
        svcCloseHandle(*hen_sm);
        *hen_sm = INVALID_HANDLE;
    }
}

// For a .nup launch that stops after elfLoadNupModules mapped NSOs. The loader never unloads them
// (it makes no ldrRoUnloadNro call) or frees their buffers, and the next launch starts g_mods and
// the RomFS tables afresh, so its shrink_libnx_heap_for_game would not see the old buffers: its
// svcSetHeapSize could fail, and the game's SetHeapSize would then reach the kernel without being
// virtualized. The mappings and the loader's ldr:ro session last as long as this process, and
// going back to the homebrew menu keeps it: a loader started from there again would begin
// unlocked over them, and kaiHEN's ro may refuse its ldrRoInitialize (one context per process).
// So the lines name closing the software from the HOME menu, and in UI mode the menu refuses A
// and Y from now on; R (Native Loader Boot) leaves this process for the donor and stays. A
// headless launch (hbmenu argv, once:) leaves main() right after, into hbmenu in this same
// process; main() then shows the advice on screen too (show_headless_refusal), since otherwise
// only the log would have it. The caller closes the sessions (close_launch_sessions). Her RAW
// error paths have the same exposure upstream and are left as they are.
static void refuse_later_launches(bool headless) {
    nupLogf("[!] the failed .nup launch leaves its NSOs mapped by ldr:ro (the loader never unloads them) "
            "until this process ends, and going back to the homebrew menu keeps the process%s; "
            NUP_RESTART_LINE "\n", headless ? "" : ": the menu refuses A and Y from now on");
    g_launches_refused = true;
    if (headless)
        return;
    printf("  [!] Its NSOs stay mapped until this process ends, and + does not end it.\n"
           "      Close the software from the HOME menu, then start the homebrew menu\n"
           "      again (hold R), before launching another game.\n");
    consoleUpdate(NULL);
}

static Result audit_nup(const NupEntry* entry, char* out_status, size_t out_status_sz) {
    if (!entry)
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    // A launch that failed after nupOpenFull leaves its TOC and archive open, and the opens
    // below start from a memset.
    if (g_nup.is_nup)
        nupClose(&g_nup);
    consoleClear();
    printf("  Static Audit: %s\n", entry->label);
    printf("  Title ID: %016llx\n\n", (unsigned long long)entry->title_id);
    consoleUpdate(NULL);

    char audit_path[0x80];
    snprintf(audit_path, sizeof(audit_path), "/kaihen/audits/%016llx.txt",
             (unsigned long long)entry->title_id);
    nupLogInit(&g_sd, audit_path);
    nupLogf("=== nup-loader [build=" NUP_BUILD_TAG "] STATIC AUDIT: %s (tid=%016llx, %s) ===\n",
            entry->path, (unsigned long long)entry->title_id, entry->is_nup ? "NUP" : "RAW");

    NupFileInfo exefs[NUP_MAX_EXEFS_FILES];
    u32 exefs_count = 0;
    Result rc;
    if (entry->is_nup) {
        if (!nupProbe(&g_sd, entry->path, NULL, exefs, &exefs_count)) {
            nupLogf("[!] nupProbe failed: %s\n", nupLastProbeError());
            nupLogClose();
            if (out_status && out_status_sz)
                snprintf(out_status, out_status_sz, "audit failed: probe nup: %s", nupLastProbeError());
            return MAKERESULT(Module_Libnx, LibnxError_BadInput);
        }
        nupLogf("[2/6] .nup probed: exefs=%u npdm_sysres=0x%x\n", exefs_count, nupLastProbeNpdmSysres());
        rc = nupOpenFull(&g_nup, &g_sd, entry->path);
        if (R_FAILED(rc)) {
            nupLogf("[!] nupOpenFull failed: 0x%x (%s)\n", rc, nupLastOpenError());
            nupLogClose();
            if (out_status && out_status_sz)
                snprintf(out_status, out_status_sz, "audit open failed: 0x%x (%s)", rc, nupLastOpenError());
            return rc;
        }
        log_nup_toc(entry);
        log_title_ids(entry);
        // The audit reads only the ExeFS, so it goes on; the line tells what a launch would do.
        char first[0x80];
        scan_compressed_romfs(false, first, sizeof(first));
    } else {
        if (!nupProbeRaw(&g_sd, entry->path, NULL, exefs, &exefs_count)) {
            nupLogf("[!] nupProbeRaw failed\n");
            nupLogClose();
            if (out_status && out_status_sz)
                snprintf(out_status, out_status_sz, "audit failed: probe raw");
            return MAKERESULT(Module_Libnx, LibnxError_BadInput);
        }
        rc = nupOpenRaw(&g_nup, &g_sd, entry->path);
        if (R_FAILED(rc)) {
            nupLogf("[!] open failed: 0x%x\n", rc);
            nupLogClose();
            if (out_status && out_status_sz)
                snprintf(out_status, out_status_sz, "audit open failed: 0x%x", rc);
            return rc;
        }
    }

    const u64 sel_tid = select_title_id(entry);

    ModuleSet audit_mods = {};
    rc = elfLoadNupModulesForAudit(&audit_mods, &g_nup, exefs, exefs_count);
    if (R_FAILED(rc)) {
        nupLogf("[!] elfLoadNupModulesForAudit failed: 0x%x\n", rc);
        nupClose(&g_nup);
        nupLogClose();
        if (out_status && out_status_sz)
            snprintf(out_status, out_status_sz, "audit read NSO failed: 0x%x", rc);
        return rc;
    }

    elfAttachSwitch1Compat(&audit_mods, sel_tid,
                           probe_target_stack(&g_sd, entry) == NUP_STACK_SWITCH1);
    NupRuntimeCapabilities caps = {};
    nupCollectRuntimeCaps(&caps, &g_nup, exefs, exefs_count, &audit_mods, sel_tid);
    nupLogRuntimeCaps(&caps);

    printf("  Auditing %u modules...\n", audit_mods.count);
    consoleUpdate(NULL);

    ElfAuditSummary sum = {};
    elfRunStaticAudit(&audit_mods, &caps, hooksResolve, &sum);

    elfUnloadAuditModules(&audit_mods);
    nupClose(&g_nup);
    nupLogClose();

    if (out_status && out_status_sz) {
        snprintf(out_status, out_status_sz,
                 "Audit -> %s (m=%u %s unres=%u tr=%u/%u stk=%s vam=%s)",
                 audit_path, sum.module_count, sum.entry_kind,
                 sum.unresolved_count, sum.trace_need_tramp, NUP_TRACE_MAX_SLOTS,
                 caps.platform_stack_match ? "OK" : "MISMATCH",
                 caps.vam_capable ? "ON" : "OFF");
    }
    return 0;
}

static Result launch_nup(const NupEntry* entry, bool headless, bool trace_mode) {
    if (!entry)
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    // A launch that failed after nupOpenFull leaves its TOC and archive open, and the opens
    // below start from a memset.
    if (g_nup.is_nup)
        nupClose(&g_nup);
    Handle hen_sm = INVALID_HANDLE;
    Handle vfs_h = INVALID_HANDLE;
    NupVfsInfo vfs_info = {};
    bool vfs_active = false;
    {
        Service ro = {}, hen = {};
        if (R_SUCCEEDED(kaihenGetRoSession(&ro)) &&
            R_SUCCEEDED(kaihenOpenHomebrewSession(&ro, &hen))) {
            henGetServiceManager(&hen, &hen_sm);
            HenPluginName pname = {};
            snprintf(pname.name, sizeof(pname.name), "%s", NUPVFS_PLUGIN_NAME);
            Service vfs = {};
            if (R_SUCCEEDED(henOpenPlugin(&hen, &pname, &vfs))) {
                Handle fs_proc = INVALID_HANDLE;
                if (R_SUCCEEDED(serviceDispatch(&hen, HEN_CMD_GET_FS_PROCESS, .out_handle_attrs = { SfOutHandleAttr_HipcCopy }, .out_handles = &fs_proc)) && fs_proc != INVALID_HANDLE) {
                    u32 sp_active = 0;
                    serviceDispatchOut(&vfs, NupVfsCmd_GiveFsProcess, sp_active,
                        .in_num_handles = 1,
                        .in_handles = { fs_proc });
                    svcCloseHandle(fs_proc);
                }
                if (R_SUCCEEDED(serviceDispatchOut(&vfs, NupVfsCmd_GetInfo, vfs_info)) &&
                    vfs_info.magic == NUPVFS_MAGIC) {
                    vfs_h = vfs.session;
                    vfs_active = true;
                    if (!trace_mode && (vfs_info.flags & NUPVFS_FLAG_TRACE))
                        trace_mode = true;
                } else {
                    serviceClose(&vfs);
                }
            }
            serviceClose(&hen);
        }
    }
    u32 eff_vfs_flags = vfs_active ? vfs_info.flags : (NUPVFS_FLAG_MODS | NUPVFS_FLAG_CACHE);
    bool hold_l_vanilla = false;
    {
        padConfigureInput(1, HidNpadStyleSet_NpadStandard);
        PadState launch_pad;
        padInitializeAny(&launch_pad);
        padUpdate(&launch_pad);
        if (padGetButtons(&launch_pad) & HidNpadButton_L) {
            hold_l_vanilla = true;
            eff_vfs_flags &= ~NUPVFS_FLAG_MODS;
        }
    }
    nupSvcHipcSetVfsPlugin(vfs_h, eff_vfs_flags);
    elfSetModContext(&g_sd, entry->title_id, (eff_vfs_flags & NUPVFS_FLAG_MODS) != 0);

    nupDiagReset();
    nupTraceReset(trace_mode);

    char log_path[0x80];
    if (trace_mode)
        snprintf(log_path, sizeof(log_path), "/kaihen/traces/%016llx.log", (unsigned long long)entry->title_id);
    else
        snprintf(log_path, sizeof(log_path), "/kaihen/nup-loader.log");

    nupLogInit(&g_sd, log_path);
    nupLogf("=== nup-loader [build=" NUP_BUILD_TAG "] (%s%s%s): %s (tid=%016llx) ===\n",
            headless ? "headless" : "ui",
            trace_mode ? "+TRACE" : "",
            hold_l_vanilla ? "+VANILLA(L)" : "",
            entry->path, (unsigned long long)entry->title_id);
    if (hold_l_vanilla)
        nupLogf("[mods] Hold-L detected: vanilla boot (all LayeredFS/ExeFS/IPS mods skipped)\n");
    {
        const bool mods_enabled = (eff_vfs_flags & NUPVFS_FLAG_MODS) != 0;
        char mod_root[0x100];
        snprintf(mod_root, sizeof(mod_root), "/kaihen/mods/%016llx",
                 (unsigned long long)entry->title_id);
        nupLogf("[mods] LayeredFS %s (flags=0x%x source=%s root='%s')\n",
                mods_enabled ? "ENABLED" : "DISABLED",
                eff_vfs_flags,
                hold_l_vanilla ? "Hold-L vanilla" : (vfs_active ? "nupvfs settings" : "local fallback"),
                mod_root);
    }

    const NupTargetStack target_stack = probe_target_stack(&g_sd, entry);
    nupLogf("[stack] target=%016llx class=%s\n", (unsigned long long)entry->title_id,
            target_stack == NUP_STACK_SWITCH1 ? "Switch1" :
            target_stack == NUP_STACK_SWITCH2 ? "Switch2" : "unknown");

    // The native package is packed from SD folder files and its nupvfs.nso serves SD folders
    // only, so a .nup always boots in-process.
    if (vfs_active && (vfs_info.flags & NUPVFS_FLAG_NATIVE) && entry->is_nup)
        nupLogf("[native-boot] Native Loader Boot is on, but a .nup boots in-process (the native path reads SD folders only)\n");
    if (vfs_active && (vfs_info.flags & NUPVFS_FLAG_NATIVE) && !entry->is_nup) {
        nupLogf("[mods] Native Loader path selected: pack ExeFS overlays are not applied by this path\n");
        char msg[0x100] = {};
        if (R_SUCCEEDED(nupArmNativeLoaderBoot(&g_sd, entry, msg, sizeof(msg)))) {
            const bool want_sw1 = (target_stack == NUP_STACK_SWITCH1);
            try_auto_donor_pivot(&g_sd, hen_sm, entry, trace_mode, want_sw1, true, headless, msg, sizeof(msg));
            nupLogClose();
            if (vfs_h != INVALID_HANDLE) svcCloseHandle(vfs_h);
            if (hen_sm != INVALID_HANDLE) svcCloseHandle(hen_sm);
            return 0;
        }
    }

    // Auto-Donor Pivot when target stack (Switch 1 0100 vs Switch 2 0400) differs from host donor
    {
        u64 host_tid = 0;
        svcGetInfo(&host_tid, InfoType_ProgramId, CUR_PROCESS_HANDLE, 0);
        const bool target_is_sw1 = (target_stack == NUP_STACK_SWITCH1);
        const bool target_is_sw2 = (target_stack == NUP_STACK_SWITCH2);
        const bool host_is_sw1   = ((host_tid >> 56) == 0x01u);
        const bool host_is_sw2   = ((host_tid >> 56) == 0x04u);
        if ((target_is_sw1 && !host_is_sw1) || (target_is_sw2 && !host_is_sw2)) {
            nupLogf("[pivot] stack mismatch: host=%016llx target=%016llx once=%d\n",
                    (unsigned long long)host_tid, (unsigned long long)entry->title_id,
                    g_from_once_autolaunch ? 1 : 0);
            char pmsg[0x100] = {};
            Result prc = MAKERESULT(Module_Libnx, LibnxError_IncompatSysVer);
            if (!g_from_once_autolaunch) {
                prc = try_auto_donor_pivot(&g_sd, hen_sm, entry, trace_mode,
                                           target_is_sw1, false, headless,
                                           pmsg, sizeof(pmsg));
            } else {
                snprintf(pmsg, sizeof(pmsg), "Stack mismatch after pivot (host=%016llx vs target=%016llx)",
                         (unsigned long long)host_tid, (unsigned long long)entry->title_id);
            }
            if (R_SUCCEEDED(prc)) {
                nupLogClose();
                if (vfs_h != INVALID_HANDLE) svcCloseHandle(vfs_h);
                if (hen_sm != INVALID_HANDLE) svcCloseHandle(hen_sm);
                return 0;
            }
            // Never fall through and crash a Sw1 game inside a Sw2 process (or vice versa)
            nupLogf("[pivot] aborting mismatched launch: %s (rc=0x%x)\n", pmsg, prc);
            nupLogClose();
            if (vfs_h != INVALID_HANDLE) svcCloseHandle(vfs_h);
            if (hen_sm != INVALID_HANDLE) svcCloseHandle(hen_sm);
            if (!headless && pmsg[0]) {
                printf("\n  [pivot] %s\n", pmsg);
                consoleUpdate(NULL);
            }
            return prc;
        }
        // Same-stack sysres shortage (e.g. Sw1 donor with sysres=0 running VAM target like XCX):
        // auto-pivot once if a higher-sysres donor (or newly cached Mount #1 policy) is available.
        if (!g_from_once_autolaunch && (target_is_sw1 || target_is_sw2)) {
            u64 host_sysres = 0;
            svcGetInfo(&host_sysres, InfoType_SystemResourceSizeTotal, CUR_PROCESS_HANDLE, 0);
            const u32 target_sysres = read_target_sysres(&g_sd, entry);
            if (target_sysres > 0 && host_sysres < target_sysres) {
                ensure_donor_policy_cached(&g_sd, host_tid, target_is_sw1, target_sysres);
                char pol[0x80];
                snprintf(pol, sizeof(pol), "/kaihen/bin/policy/%016llx.nsp", (unsigned long long)host_tid);
                const u32 host_cached_sr = read_pfs0_npdm_sysres(&g_sd, pol);
                const u64 better = find_matching_donor(&g_sd, hen_sm, target_is_sw1, target_sysres);
                if ((better && better != host_tid) || host_cached_sr >= target_sysres) {
                    nupLogf("[pivot] sysres upgrade: host=%016llx (0x%llx, cached=0x%x) target=0x%x -> donor=%016llx\n",
                            (unsigned long long)host_tid, (unsigned long long)host_sysres,
                            host_cached_sr, target_sysres,
                            (unsigned long long)(better ? better : host_tid));
                    char pmsg[0x100] = {};
                    const Result prc = try_auto_donor_pivot(&g_sd, hen_sm, entry, trace_mode,
                                                            target_is_sw1, false, headless,
                                                            pmsg, sizeof(pmsg));
                    if (R_SUCCEEDED(prc)) {
                        nupLogClose();
                        if (vfs_h != INVALID_HANDLE) svcCloseHandle(vfs_h);
                        if (hen_sm != INVALID_HANDLE) svcCloseHandle(hen_sm);
                        return 0;
                    }
                    nupLogf("[pivot] sysres upgrade failed (continuing on current donor): %s (rc=0x%x)\n",
                            pmsg, prc);
                }
            }
        }
    }

    if (!headless) {
        consoleClear();
        printf("  %s %s\n", trace_mode ? "TRACE Launching" : "Launching", entry->label);
        printf("  Title ID: %016llx\n", (unsigned long long)entry->title_id);
        printf("  Log: %s\n\n", log_path);
        consoleUpdate(NULL);
    }

    nupLogf("[1/6] hen_sm=%s nupvfs=%s (slots=%u flags=0x%x cbtn=%u rc=0x%x)\n",
            hen_sm != INVALID_HANDLE ? "ready" : "unavailable",
            vfs_active ? "ACTIVE" : "fallback-local",
            vfs_info.slot_count, vfs_info.flags, vfs_info.cbutton_events, vfs_info.cbutton_rc);
    nupDiagDumpLatestErpt(hen_sm, &g_sd);
    if (!headless) {
        printf("  [1/6] HEN SM proxy: %s | nupvfs: %s\n",
               hen_sm != INVALID_HANDLE ? "ready" : "unavailable",
               vfs_active ? "resident plugin" : "local fallback");
        consoleUpdate(NULL);
    }

    Result rc = ldrRoInitialize();
    if (R_FAILED(rc)) {
        nupLogf("[!] ldrRoInitialize failed: 0x%x\n", rc);
        if (entry->is_nup)
            close_launch_sessions(&hen_sm, &vfs_h);
        return rc;
    }

    NupFileInfo exefs[NUP_MAX_EXEFS_FILES];
    u32 exefs_count = 0;
    if (entry->is_nup) {
        if (!nupProbe(&g_sd, entry->path, NULL, exefs, &exefs_count)) {
            nupLogf("[!] nupProbe failed: %s\n", nupLastProbeError());
            close_launch_sessions(&hen_sm, &vfs_h);
            return MAKERESULT(Module_Libnx, LibnxError_BadInput);
        }
        nupLogf("[2/6] .nup probed: exefs=%u npdm_sysres=0x%x\n", exefs_count, nupLastProbeNpdmSysres());
        if (!headless) { printf("  [2/6] Loading NUP TOC into RAM...\n"); consoleUpdate(NULL); }
        rc = nupOpenFull(&g_nup, &g_sd, entry->path);
        if (R_FAILED(rc)) {
            // nupOpenFull has closed the archive and freed the TOC itself.
            nupLogf("[!] nupOpenFull failed: 0x%x (%s)\n", rc, nupLastOpenError());
            close_launch_sessions(&hen_sm, &vfs_h);
            return rc;
        }
        log_nup_toc(entry);
        log_title_ids(entry);
        // The RomFS build after hooksInit would fail on these, with this launch's NSOs mapped by
        // then: refuse now, while nothing is. That check stays for the other causes.
        char first[0x80];
        const u32 compressed = scan_compressed_romfs(true, first, sizeof(first));
        if (compressed) {
            if (!headless) {
                printf("  [!] Not starting: %u RomFS files in this .nup are compressed, which the loader cannot serve (first '%.32s')\n",
                       compressed, first);
                consoleUpdate(NULL);
            }
            nupClose(&g_nup);
            close_launch_sessions(&hen_sm, &vfs_h);
            return MAKERESULT(2, 1002);
        }
    } else {
        if (!nupProbeRaw(&g_sd, entry->path, NULL, exefs, &exefs_count)) {
            nupLogf("[!] nupProbeRaw failed\n");
            return MAKERESULT(Module_Libnx, LibnxError_BadInput);
        }
        if (!headless) { printf("  [2/6] Opening raw folder %s...\n", entry->path); consoleUpdate(NULL); }
        rc = nupOpenRaw(&g_nup, &g_sd, entry->path);
        if (R_FAILED(rc)) {
            nupLogf("[!] nupOpenRaw failed: 0x%x\n", rc);
            return rc;
        }
        nupLogf("[2/6] RAW opened: %s exefs=%u (%s) romfs=%d (%s) app_root=%s\n",
                entry->path, exefs_count, g_nup.raw_exefs_root, g_nup.has_romfs ? 1 : 0,
                g_nup.raw_romfs_root[0] ? g_nup.raw_romfs_root : "none",
                g_nup.raw_app_root);
        if (!g_nup.has_romfs) {
            // Not fatal: some titles ship no RomFS and mods can supply one. A game that
            // mounts its RomFS will abort with 2002-1002 when neither exists.
            nupLogf("[!] no romfs folder under %s: a game that mounts its RomFS will abort (2002-1002)\n",
                    g_nup.raw_root);
            if (!headless) {
                printf("  [!] No romfs folder found in %s\n", g_nup.raw_root);
                consoleUpdate(NULL);
            }
        }
    }

    nupQuirksLoad(&g_sd, select_title_id(entry));

    if (!headless) { printf("  [3/6] Mapping ExeFS NSOs via ldr:ro...\n"); consoleUpdate(NULL); }
    rc = elfLoadNupModules(&g_mods, &g_nup, exefs, exefs_count);
    if (R_FAILED(rc)) {
        nupLogf("[!] elfLoadNupModules failed: 0x%x\n", rc);
        nupLogFlush();
        nupClose(&g_nup);
        if (entry->is_nup) {
            if (mods_left_mapped(&g_mods))
                refuse_later_launches(headless);
            close_launch_sessions(&hen_sm, &vfs_h);
        }
        return rc;
    }
    nupLogf("[3/6] ExeFS mapped: %u modules\n", g_mods.count);
    nupLogFlush();

    const u64 sel_tid = select_title_id(entry);
    elfAttachSwitch1Compat(&g_mods, sel_tid, target_stack == NUP_STACK_SWITCH1);
    nupDiagHookRtldExceptionEntry();
    if (g_quirks.test_fault) {
        // A working hook logs "!!! EXCEPTION ... far=0x10"; a silent crash report means
        // CPU faults never reach this process's handler.
        nupLogf("[diag] test_fault: reading address 0x10 on purpose\n");
        nupLogFlush();
        (void)*(volatile u32*)(uintptr_t)0x10;
    }
    NupRuntimeCapabilities caps = {};
    nupCollectRuntimeCaps(&caps, &g_nup, exefs, exefs_count, &g_mods, sel_tid);
    if (trace_mode) {
        if (!headless) { printf("  [4/6] Running capability + hook/capacity audit...\n"); consoleUpdate(NULL); }
        nupLogRuntimeCaps(&caps);
        elfRunStaticAudit(&g_mods, &caps, hooksResolve, NULL);
    }
    if (!headless) { printf("  [4/6] Indexing RomFS & preparing VFS...\n"); consoleUpdate(NULL); }
    nupLogf("[4/6] hooksInit start...\n");
    g_romfs_ui_printed = false;
    vfsRomfsSetProgressCallback(headless ? NULL : romfs_progress_ui);
    hooksInit(&g_nup, &g_sd, &caps, hen_sm, !headless);
    vfsRomfsSetProgressCallback(NULL);
    if (!headless && g_romfs_ui_printed) { printf("\n"); consoleUpdate(NULL); }
    // nupSvcHipcInit built the .nup's RomFS tables just now. Without them every RomFS mount of
    // the game would fail with 0x7D402 (fsp-srv's TargetNotFound), so stop here and say why.
    if (g_nup.is_nup && g_nup.has_romfs && !nupSvcHipcActiveRomfsReady()) {
        nupLogf("[!] the .nup's RomFS tables were not built (see the [romfs] lines): not starting the game\n");
        nupLogFlush();
        nupClose(&g_nup);
        if (!headless) { printf("  [!] The .nup's RomFS could not be built; see %s\n", log_path); consoleUpdate(NULL); }
        refuse_later_launches(headless);
        close_launch_sessions(&hen_sm, &vfs_h);
        return MAKERESULT(2, 1002);
    }
    if (!headless) { printf("  [4/6] Relocating %u modules...\n", g_mods.count); consoleUpdate(NULL); }
    nupLogf("[4/6] VFS/hooks ready, relocating %u modules...\n", g_mods.count);
    nupLogFlush();
    u32 unresolved = 0;
    rc = elfRelocateAll(&g_mods, hooksResolve, &unresolved);
    if (R_FAILED(rc)) {
        nupLogf("[!] elfRelocateAll failed: 0x%x\n", rc);
        nupLogFlush();
        if (g_nup.is_nup) {
            nupClose(&g_nup);
            refuse_later_launches(headless);
            close_launch_sessions(&hen_sm, &vfs_h);
        }
        return rc;
    }

    u64 init_start_addr = elfFindSymbol(&g_mods, "_ZN2nn4init5StartEmmPFvvES2_S2_");
    bool init_start_4arg = false;
    if (!init_start_addr) {
        init_start_addr = elfFindSymbol(&g_mods, "_ZN2nn4init5StartEmmPFvvES2_");
        if (init_start_addr) init_start_4arg = true;
    }
    const u64 startup_addr = elfFindSymbol(&g_mods, "nninitStartup");
    const u64 main_addr = elfFindSymbol(&g_mods, "nnMain");
    nupLogf("[4/6] reloc done: unresolved=%u compat=%d nn::init::Start=%016llx(%s) nninitStartup=%016llx nnMain=%016llx\n",
            unresolved, g_mods.has_compat ? 1 : 0, (unsigned long long)init_start_addr,
            init_start_addr ? (init_start_4arg ? "4arg" : "5arg") : "manual",
            (unsigned long long)startup_addr, (unsigned long long)main_addr);
    if (!init_start_addr && !main_addr) {
        nupLogf("[!] entry symbol not found!\n");
        if (g_nup.is_nup) {
            nupClose(&g_nup);
            refuse_later_launches(headless);
            close_launch_sessions(&hen_sm, &vfs_h);
        }
        return MAKERESULT(Module_Libnx, LibnxError_NotFound);
    }

    if (!headless) {
        printf("  [5/6] Tearing down loader UI/applet & handing off...\n");
        consoleUpdate(NULL);
        nupLogf("[5/6] tearing down console/win/fsdev/time/hid/applet\n");
        svcSleepThread(300000000ULL);
        consoleExit(NULL);
    } else {
        nupLogf("[5/6] headless handoff: tearing down __appInit win/fsdev/time/hid/applet\n");
    }
    extern void __nx_win_exit(void);
    __nx_win_exit();
    fsdevUnmountAll();
    timeExit();
    hidExit();

    if (caps.target_is_switch1 && !caps.has_compat2) {
        Result gsv_rc = gsvInitialize();
        Handle nv_h = INVALID_HANDLE;
        Result nv_rc = R_SUCCEEDED(gsv_rc) ? gsvOpenNvServices(&nv_h) : gsv_rc;
        nupLogf("[5/6] Switch1 GSV nvservices: gsv=0x%x nv=0x%x h=0x%x\n", gsv_rc, nv_rc, nv_h);
        if (R_SUCCEEDED(nv_rc) && nv_h != INVALID_HANDLE)
            hooksSetNvHandle(nv_h);
        if (R_SUCCEEDED(gsv_rc))
            appletExit();
    }
    appletExit();

    void* game_main_stack = NULL;
    u64 want_main_stack = (u64)g_quirks.main_stack_mb * 0x100000ull;
    g_game_main_stack_end = 0;
    if (want_main_stack > 0) {
        game_main_stack = aligned_alloc(0x1000, (size_t)want_main_stack);
        if (game_main_stack) {
            memset(game_main_stack, 0, (size_t)want_main_stack);
            g_game_main_stack_end = (u64)(uintptr_t)game_main_stack + want_main_stack;
        }
    }

    log_host_process_info();
    nupLogSetPersistentHandle(true);
    nupDiagStartHeartbeat(&g_sd, entry->title_id);
    shrink_libnx_heap_for_game();
    nupDiagLogMemoryMap("after heap shrink");

    // Clear libnx's ThreadVars from main thread TLS [0x120..0x200) before handing off
    // to the game's SDK (SDK 16+/19+/20+/22+ expect this area zeroed and use 0x1E0..0x1FF
    // for their own C-library/TLS pointers). Preserve [0x100..0x120) which holds kernel
    // state (pin count at 0x100, thread handle at 0x110).
    {
        u8* tls = (u8*)armGetTls();
        if (tls) {
            nupLogf("[5/6] main TLS kernel=[0x%llx, 0x%llx, 0x%llx, 0x%llx] clearing [0x120..0x200)\n",
                    (unsigned long long)*(const u64*)(tls + 0x100),
                    (unsigned long long)*(const u64*)(tls + 0x108),
                    (unsigned long long)*(const u64*)(tls + 0x110),
                    (unsigned long long)*(const u64*)(tls + 0x118));
            memset(tls + 0x120, 0, 0xE0);
        }
    }

    const Handle main_thread = envGetMainThreadHandle();
    if (init_start_addr) {
        MainStartCtx mctx = { init_start_addr, init_start_4arg, main_thread };
        if (game_main_stack) {
            const u64 new_sp = ((u64)(uintptr_t)game_main_stack + want_main_stack) & ~0xfull;
            nupLogf("[6/6] main stack switch (quirk): new_sp=0x%llx (size=0x%llx)\n",
                    (unsigned long long)new_sp, (unsigned long long)want_main_stack);
            nupLogf("[6/6] calling nn::init::Start(%s, thread=0x%x) @ %016llx\n",
                    init_start_4arg ? "4arg" : "5arg",
                    main_thread, (unsigned long long)init_start_addr);
            call_on_stack(new_sp, run_nn_init_start, &mctx);
        } else {
            nupLogf("[6/6] calling nn::init::Start(%s, thread=0x%x) @ %016llx\n",
                    init_start_4arg ? "4arg" : "5arg",
                    main_thread, (unsigned long long)init_start_addr);
            run_nn_init_start(&mctx);
        }
        nupLogf("[6/6] nn::init::Start returned\n");
    } else {
        nupLogf("[6/6] manual Switch 1 SDK startup sequence (thread=0x%x)\n", main_thread);
        u64 fn = 0;
        if ((fn = elfFindSymbolSkipCompat1(&g_mods, "__nnDetailInitLibc0"))) {
            nupLogf("[6/6] calling __nnDetailInitLibc0 @ %016llx\n", (unsigned long long)fn);
            ((void (*)(void))(uintptr_t)fn)();
        }
        if ((fn = elfFindSymbolSkipCompat1(&g_mods, "nnosInitialize"))) {
            nupLogf("[6/6] calling nnosInitialize @ %016llx\n", (unsigned long long)fn);
            ((void (*)(u32, void*))(uintptr_t)fn)(main_thread, NULL);
        }
        nupDiagRegisterExceptionHandler(false);
        elfInitSwitch1CompatParams(&g_mods);
        elfRunCompatInitArrays(&g_mods);
        hooksMarkCompatHeapEnd();
        if ((fn = elfFindSymbolSkipCompat1(&g_mods, "__nnDetailInitLibc1")) ||
            (fn = elfFindSymbolSkipCompat1(&g_mods, "_init_libc1"))) {
            nupLogf("[6/6] calling InitLibc1 @ %016llx\n", (unsigned long long)fn);
            ((void (*)(void))(uintptr_t)fn)();
        }
        if ((fn = elfFindSymbolSkipCompat1(&g_mods, "nndiagStartup"))) {
            nupLogf("[6/6] calling nndiagStartup @ %016llx\n", (unsigned long long)fn);
            ((void (*)(void))(uintptr_t)fn)();
        }
        if ((fn = elfFindSymbolSkipCompat1(&g_mods, "nninitInitializeSdkModule"))) {
            nupLogf("[6/6] calling nninitInitializeSdkModule @ %016llx\n", (unsigned long long)fn);
            ((void (*)(void))(uintptr_t)fn)();
        }
        nupDiagRegisterExceptionHandler(false);
        if (startup_addr) {
            nupLogf("[6/6] calling nninitStartup @ %016llx\n", (unsigned long long)startup_addr);
            ((void (*)(void))(uintptr_t)startup_addr)();
        }
        if ((fn = elfFindSymbolSkipCompat1(&g_mods, "__nnDetailInitLibc2")) ||
            (fn = elfFindSymbolSkipCompat1(&g_mods, "_init_libc2"))) {
            nupLogf("[6/6] calling InitLibc2 @ %016llx\n", (unsigned long long)fn);
            ((void (*)(void))(uintptr_t)fn)();
        }
        elfRunInitArrays(&g_mods, nupDiagRegisterAbortObservers);
        nupOnBeforeNnMain();
        nupLogf("[6/6] calling nnMain @ %016llx\n", (unsigned long long)main_addr);
        ((void (*)(void))(uintptr_t)main_addr)();
    }
    nupLogClose();
    return 0;
}

// After a headless .nup launch failed with NSOs mapped (refuse_later_launches): main() is about
// to return into hbmenu in this same process, so put the advice on screen and wait for a button.
// Only .nup failures set g_launches_refused, so a RAW headless launch never shows this.
static void show_headless_refusal(void) {
    fflush(stdout);  // nothing pending may reach the console before consoleInit has set it up
    consoleInit(NULL);
    printf("\n  [!] A .nup launch failed after its NSOs were mapped; the loader's log in\n"
           "      /kaihen has the details. They stay mapped until this process ends, and\n"
           "      going back to the homebrew menu does not end it. Close the software from\n"
           "      the HOME menu, then start the homebrew menu again (hold R), before\n"
           "      launching another game.\n\n"
           "  Press any button to go back to the homebrew menu.\n");
    consoleUpdate(NULL);
    padConfigureInput(1, HidNpadStyleSet_NpadStandard);
    PadState pad;
    padInitializeDefault(&pad);
    padUpdate(&pad);  // a button still held from the launch (L for a vanilla boot) is not a press
    while (appletMainLoop()) {
        padUpdate(&pad);
        if (padGetButtonsDown(&pad))
            break;
        svcSleepThread(16000000ULL);
    }
    consoleExit(NULL);
}

int main(int argc, char** argv) {
    if (R_SUCCEEDED(fsOpenSdCardFileSystem(&g_sd)))
        g_sd_open = true;

    // Donate FS's process handle to nupvfs.nso from foreground homebrew so FS
    // sigpatches activate cleanly without plugin->RO->HEN deadlock.
    {
        Service ro = {}, hen = {}, vfs = {};
        Handle fs_proc = INVALID_HANDLE;
        if (R_SUCCEEDED(kaihenGetRoSession(&ro)) &&
            R_SUCCEEDED(kaihenOpenHomebrewSession(&ro, &hen))) {
            if (R_SUCCEEDED(serviceDispatch(&hen, HEN_CMD_GET_FS_PROCESS, .out_handle_attrs = { SfOutHandleAttr_HipcCopy }, .out_handles = &fs_proc)) && fs_proc != INVALID_HANDLE) {
                HenPluginName pname = {};
                snprintf(pname.name, sizeof(pname.name), "%s", NUPVFS_PLUGIN_NAME);
                if (R_SUCCEEDED(henOpenPlugin(&hen, &pname, &vfs))) {
                    u32 sp_active = 0;
                    serviceDispatchOut(&vfs, NupVfsCmd_GiveFsProcess, sp_active,
                        .in_num_handles = 1,
                        .in_handles = { fs_proc });
                    serviceClose(&vfs);
                }
                svcCloseHandle(fs_proc);
            }
            serviceClose(&hen);
        }
    }

    NupEntry auto_entry = {};
    bool auto_trace = false;
    bool from_once = false;
    if (g_sd_open &&
        (nupUiProbeArgv(&g_sd, argc, argv, &auto_entry, &auto_trace) ||
         nupUiReadAutolaunch(&g_sd, &auto_entry, &auto_trace, &from_once))) {
        g_from_once_autolaunch = from_once;
        launch_nup(&auto_entry, true, auto_trace);
        if (g_launches_refused)
            show_headless_refusal();
        fsFsClose(&g_sd);
        return 0;
    }

    consoleInit(NULL);
    fsdevMountSdmc();

    padConfigureInput(1, HidNpadStyleSet_NpadStandard);
    PadState pad;
    padInitializeDefault(&pad);

    char status[0x100] = {};
    if (g_sd_open) {
        nupUiScanAll(&g_sd, g_entries, &g_entry_count, g_skip_note, sizeof(g_skip_note));
        if (g_entry_count < 0) g_entry_count = 0;
        if (g_entry_count > MAX_NUP_ENTRIES) g_entry_count = MAX_NUP_ENTRIES;
        if (g_cursor < 0 || g_cursor >= g_entry_count) g_cursor = 0;
        snprintf(status, sizeof(status), "Minus: Add/Remove selected game on Switch 2 HOME menu");
    } else {
        snprintf(status, sizeof(status), "failed to open SD filesystem");
    }
    nupUiDrawMenu(g_entries, g_entry_count, g_cursor, status, g_skip_note);

    while (appletMainLoop()) {
        padUpdate(&pad);
        const u64 down = padGetButtonsDown(&pad);

        if (down & (HidNpadButton_Plus | HidNpadButton_B))
            break;

        if (down & (HidNpadButton_Up | HidNpadButton_Down)) {
            if (g_entry_count > 0) {
                g_cursor += (down & HidNpadButton_Down) ? 1 : -1;
                if (g_cursor < 0) g_cursor = g_entry_count - 1;
                if (g_cursor >= g_entry_count) g_cursor = 0;
            }
            nupUiDrawMenu(g_entries, g_entry_count, g_cursor, status, g_skip_note);
            continue;
        }

        if (down & HidNpadButton_X) {
            if (g_sd_open) {
                nupUiScanAll(&g_sd, g_entries, &g_entry_count, g_skip_note, sizeof(g_skip_note));
                if (g_entry_count < 0) g_entry_count = 0;
                if (g_entry_count > MAX_NUP_ENTRIES) g_entry_count = MAX_NUP_ENTRIES;
                if (g_cursor < 0 || g_cursor >= g_entry_count) g_cursor = 0;
                snprintf(status, sizeof(status), "rescanned (%d found)", g_entry_count);
            } else {
                snprintf(status, sizeof(status), "SD filesystem not open");
            }
            nupUiDrawMenu(g_entries, g_entry_count, g_cursor, status, g_skip_note);
            continue;
        }

        if ((down & HidNpadButton_L) && g_sd_open && g_entry_count > 0 &&
            g_cursor >= 0 && g_cursor < g_entry_count) {
            audit_nup(&g_entries[g_cursor], status, sizeof(status));
            nupUiDrawMenu(g_entries, g_entry_count, g_cursor, status, g_skip_note);
            continue;
        }

        if ((down & HidNpadButton_Minus) && g_sd_open && g_entry_count > 0 &&
            g_cursor >= 0 && g_cursor < g_entry_count) {
            const NupEntry* e = &g_entries[g_cursor];
            if (homeForwarderIsInstalled(&g_sd, e->title_id)) {
                snprintf(status, sizeof(status), "Removing %s from HOME...", e->label);
                nupUiDrawMenu(g_entries, g_entry_count, g_cursor, status, g_skip_note);
                homeForwarderRemove(&g_sd, e->title_id, status, sizeof(status));
            } else {
                snprintf(status, sizeof(status), "Adding %s to HOME...", e->label);
                nupUiDrawMenu(g_entries, g_entry_count, g_cursor, status, g_skip_note);
                homeForwarderInstall(&g_sd, e, status, sizeof(status));
            }
            nupUiDrawMenu(g_entries, g_entry_count, g_cursor, status, g_skip_note);
            continue;
        }

        // A .nup launch failed with NSOs still mapped (refuse_later_launches): no in-process launch
        // (A, Y) until this process ends. R stays, since Native Loader Boot leaves this process for
        // the donor, and so do +, B, X and L.
        if ((down & (HidNpadButton_A | HidNpadButton_Y)) && g_launches_refused) {
            snprintf(status, sizeof(status), "a .nup launch failed earlier, so " NUP_RESTART_LINE);
            nupUiDrawMenu(g_entries, g_entry_count, g_cursor, status, g_skip_note);
            continue;
        }

        // The native package is packed from SD folder files and its nupvfs.nso serves SD folders
        // only, so a .nup has nothing to pack. While A is refused, the hint says what to do instead.
        if ((down & HidNpadButton_R) && g_sd_open && g_entry_count > 0 &&
            g_cursor >= 0 && g_cursor < g_entry_count && g_entries[g_cursor].is_nup) {
            snprintf(status, sizeof(status), "%s", g_launches_refused
                     ? "Native Loader Boot needs a RAW folder, and a .nup launch failed earlier, so " NUP_RESTART_LINE
                     : "Native Loader Boot needs a RAW folder; A boots this .nup in-process");
            nupUiDrawMenu(g_entries, g_entry_count, g_cursor, status, g_skip_note);
            continue;
        }

        if ((down & HidNpadButton_R) && g_sd_open && g_entry_count > 0 &&
            g_cursor >= 0 && g_cursor < g_entry_count) {
            snprintf(status, sizeof(status), "Packing /kaihen/bin/game/next.nsp for Native Loader Boot...");
            nupUiDrawMenu(g_entries, g_entry_count, g_cursor, status, g_skip_note);
            if (R_SUCCEEDED(nupArmNativeLoaderBoot(&g_sd, &g_entries[g_cursor], status, sizeof(status)))) {
                Handle hen_sm = INVALID_HANDLE;
                Service ro = {}, hen = {};
                if (R_SUCCEEDED(kaihenGetRoSession(&ro)) &&
                    R_SUCCEEDED(kaihenOpenHomebrewSession(&ro, &hen))) {
                    henGetServiceManager(&hen, &hen_sm);
                    serviceClose(&hen);
                }
                const bool want_sw1 = (probe_target_stack(&g_sd, &g_entries[g_cursor]) == NUP_STACK_SWITCH1);
                const Result prc = try_auto_donor_pivot(&g_sd, hen_sm, &g_entries[g_cursor],
                                                        false, want_sw1, true, false,
                                                        status, sizeof(status));
                if (hen_sm != INVALID_HANDLE) svcCloseHandle(hen_sm);
                if (R_SUCCEEDED(prc))
                    break;
            }
            nupUiDrawMenu(g_entries, g_entry_count, g_cursor, status, g_skip_note);
            continue;
        }

        if ((down & (HidNpadButton_A | HidNpadButton_Y)) && g_sd_open && g_entry_count > 0 &&
            g_cursor >= 0 && g_cursor < g_entry_count) {
            const bool trace_mode = (down & HidNpadButton_Y) != 0;
            const Result rc = launch_nup(&g_entries[g_cursor], false, trace_mode);
            if (R_FAILED(rc)) {
                snprintf(status, sizeof(status), "launch failed: 0x%x (press any key)", rc);
                printf("\n  %s\n", status);
                consoleUpdate(NULL);
                while (appletMainLoop()) {
                    padUpdate(&pad);
                    if (padGetButtonsDown(&pad))
                        break;
                    svcSleepThread(16000000ULL);
                }
                if (g_launches_refused)
                    snprintf(status, sizeof(status), "launch failed: 0x%x; " NUP_RESTART_LINE, rc);
                nupUiDrawMenu(g_entries, g_entry_count, g_cursor, status, g_skip_note);
            }
        }
    }

    if (g_sd_open)
        fsFsClose(&g_sd);
    fsdevUnmountDevice("sdmc");
    consoleExit(NULL);
    return 0;
}

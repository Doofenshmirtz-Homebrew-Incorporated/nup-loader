// SPDX-License-Identifier: MIT
#include "nup.h"
#include "log.h"
#include "zbic.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static bool join_path(char* dst, size_t dst_sz, const char* a, const char* b, const char* c) {
    if (!dst || dst_sz == 0 || !a || !b)
        return false;
    const size_t la = strlen(a);
    const size_t lb = strlen(b);
    const size_t lc = c ? strlen(c) : 0;
    if (la >= dst_sz || lb >= dst_sz - la || lc >= dst_sz - la - lb)
        return false;
    memcpy(dst, a, la);
    memcpy(dst + la, b, lb);
    if (lc > 0)
        memcpy(dst + la + lb, c, lc);
    dst[la + lb + lc] = '\0';
    return true;
}

static bool read_exact(FsFile* file, u64 offset, void* out, size_t size) {
    if (!file || (size > 0 && !out))
        return false;
    if (offset > (u64)INT64_MAX || (u64)size > (u64)INT64_MAX - offset)
        return false;
    u64 done = 0;
    while (done < size) {
        const size_t chunk = (size - done) > 0x400000 ? 0x400000 : (size - done);
        u64 got = 0;
        const Result rc = nupRawFileRead(file, (s64)(offset + done),
                                         (u8*)out + done, chunk, &got);
        if (R_FAILED(rc) || got != chunk)
            return false;
        done += got;
    }
    return true;
}

static bool parse_npdm_title(const u8* buf, size_t len, u64* out_id) {
    if (!buf || !out_id || len < 0x18)
        return false;
    for (size_t i = 0; i <= len - 0x18; i++) {
        if (memcmp(buf + i, "ACI0", 4) != 0)
            continue;
        u64 id = 0;
        memcpy(&id, buf + i + 0x10, sizeof(id));
        if (id != 0) {
            *out_id = id;
            return true;
        }
    }
    return false;
}

static bool resolve_raw_game_dir(FsFileSystem* sd, const char* dir_path,
                                 char* out_game_dir, size_t out_sz) {
    if (!sd || !dir_path || !dir_path[0] || !out_game_dir || out_sz == 0)
        return false;
    char probe[FS_MAX_PATH];
    u32 et = 0;

    if (join_path(probe, sizeof(probe), dir_path, "/game/exefs", NULL) &&
        R_SUCCEEDED(nupRawFsGetEntryType(sd, probe, &et)) && et == FsDirEntryType_Dir) {
        return join_path(out_game_dir, out_sz, dir_path, "/game", NULL);
    }

    if (join_path(probe, sizeof(probe), dir_path, "/exefs", NULL) &&
        R_SUCCEEDED(nupRawFsGetEntryType(sd, probe, &et)) && et == FsDirEntryType_Dir) {
        return join_path(out_game_dir, out_sz, dir_path, "", NULL);
    }

    return false;
}

bool nupProbeRaw(FsFileSystem* sd, const char* dir_path, u64* out_title_id,
                 NupFileInfo* out_exefs, u32* out_exefs_count) {
    if (out_exefs_count)
        *out_exefs_count = 0;
    if (!sd || !dir_path || !dir_path[0])
        return false;

    char game_dir[0x300];
    if (!resolve_raw_game_dir(sd, dir_path, game_dir, sizeof(game_dir)))
        return false;

    char exefs_dir[FS_MAX_PATH];
    if (!join_path(exefs_dir, sizeof(exefs_dir), game_dir, "/exefs", NULL))
        return false;

    FsDir dir = {};
    if (R_FAILED(nupRawFsOpenDir(sd, exefs_dir, FsDirOpenMode_ReadFiles, &dir)))
        return false;

    bool has_main = false;
    u32 count = 0;
    u64 tid = 0;
    FsDirectoryEntry entries[32];
    while (count < NUP_MAX_EXEFS_FILES) {
        s64 got = 0;
        if (R_FAILED(nupRawDirRead(&dir, &got, entries, 32)) || got <= 0)
            break;
        if (got > 32) {
            serviceClose(&dir.s);
            return false;
        }
        for (s64 i = 0; i < got && count < NUP_MAX_EXEFS_FILES; i++) {
            const char* name = entries[i].name;
            const char* nul = (const char*)memchr(name, '\0', sizeof(entries[i].name));
            if (!nul) {
                serviceClose(&dir.s);
                return false;
            }
            const size_t name_len = (size_t)(nul - name);
            if (name_len == 0 || name_len > NUP_MAX_NAME ||
                memchr(name, '/', name_len) != NULL ||
                strcmp(name, ".") == 0 || strcmp(name, "..") == 0)
                continue;
            if (entries[i].file_size < 0) {
                serviceClose(&dir.s);
                return false;
            }
            if (strcmp(name, "main") == 0)
                has_main = true;
            if (strcmp(name, "main.npdm") == 0 && out_title_id) {
                char npdm_path[FS_MAX_PATH];
                if (join_path(npdm_path, sizeof(npdm_path), game_dir, "/exefs/main.npdm", NULL)) {
                    FsFile nf = {};
                    if (R_SUCCEEDED(nupRawFsOpenFile(sd, npdm_path, FsOpenMode_Read, &nf))) {
                        u8 npdm[0x1000];
                        u64 rd = 0;
                        if (R_SUCCEEDED(nupRawFileRead(&nf, 0, npdm, sizeof(npdm), &rd)) &&
                            rd > 0 && rd <= sizeof(npdm))
                            parse_npdm_title(npdm, (size_t)rd, &tid);
                        serviceClose(&nf.s);
                    }
                }
            }
            if (out_exefs) {
                memset(&out_exefs[count], 0, sizeof(out_exefs[count]));
                memcpy(out_exefs[count].name, name, name_len + 1);
                out_exefs[count].size = (u64)entries[i].file_size;
            }
            count++;
        }
    }
    serviceClose(&dir.s);

    if (!has_main)
        return false;
    if (out_title_id)
        *out_title_id = tid;
    if (out_exefs_count)
        *out_exefs_count = count;
    return true;
}

static bool strip_program_subdir_tail(const char* path, char* out_parent, size_t out_sz) {
    if (!path || !out_parent || out_sz == 0)
        return false;
    const size_t len = strlen(path);
    // Match trailing "/program<1..9>"
    if (len < 10)
        return false;
    const char last = path[len - 1];
    if (last < '1' || last > '9')
        return false;
    if (strncmp(path + len - 9, "/program", 8) != 0)
        return false;
    const size_t pfx = len - 9;
    if (pfx == 0) {
        if (out_sz < 2)
            return false;
        out_parent[0] = '/';
        out_parent[1] = '\0';
    } else {
        if (pfx >= out_sz)
            return false;
        memcpy(out_parent, path, pfx);
        out_parent[pfx] = '\0';
    }
    return true;
}

Result nupOpenRaw(NupArchive* nup, FsFileSystem* sd, const char* dir_path) {
    if (!nup)
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    memset(nup, 0, sizeof(*nup));
    if (!sd || !dir_path || !dir_path[0])
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    nup->raw_sd = sd;
    if (!join_path(nup->raw_app_root, sizeof(nup->raw_app_root), dir_path, "", NULL))
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    if (!resolve_raw_game_dir(sd, dir_path, nup->raw_root, sizeof(nup->raw_root))) {
        if (!join_path(nup->raw_root, sizeof(nup->raw_root), dir_path, "", NULL))
            return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    }

    char sub_parent[0x300] = {};
    if (strip_program_subdir_tail(nup->raw_root, sub_parent, sizeof(sub_parent))) {
        nup->raw_is_subprogram = true;
        // Derive app root above optional "/game" parent so shared "<App>/dlc" is discovered.
        const size_t plen = strlen(sub_parent);
        if (plen > 5 && strcmp(sub_parent + plen - 5, "/game") == 0) {
            const size_t alen = plen - 5;
            if (alen >= sizeof(nup->raw_app_root))
                return MAKERESULT(Module_Libnx, LibnxError_BadInput);
            memcpy(nup->raw_app_root, sub_parent, alen);
            nup->raw_app_root[alen] = '\0';
        } else {
            if (!join_path(nup->raw_app_root, sizeof(nup->raw_app_root), sub_parent, "", NULL))
                return MAKERESULT(Module_Libnx, LibnxError_BadInput);
        }
    }

    char romfs_dir[0x300] = {};
    u32 etype = 0;
    if (join_path(romfs_dir, sizeof(romfs_dir), nup->raw_root, "/romfs", NULL) &&
        R_SUCCEEDED(nupRawFsGetEntryType(sd, romfs_dir, &etype)) && etype == FsDirEntryType_Dir) {
        nup->has_romfs = true;
        memcpy(nup->raw_romfs_root, romfs_dir, strlen(romfs_dir) + 1);
    } else if (nup->raw_is_subprogram && sub_parent[0] &&
               join_path(romfs_dir, sizeof(romfs_dir), sub_parent, "/romfs", NULL) &&
               R_SUCCEEDED(nupRawFsGetEntryType(sd, romfs_dir, &etype)) && etype == FsDirEntryType_Dir) {
        nup->has_romfs = true;
        memcpy(nup->raw_romfs_root, romfs_dir, strlen(romfs_dir) + 1);
    }
    nup->open = true;
    return 0;
}

void nupClose(NupArchive* nup) {
    if (!nup)
        return;
    if (nup->is_nup) {
        // The TOC pointers go with the buffer, and is_nup with the file, so a second close (or one
        // after a failed nupOpenFull) does nothing.
        free(nup->toc_buf);
        nup->toc_buf = NULL;
        nup->parts = NULL;
        nup->dirs = NULL;
        nup->files = NULL;
        nup->children = NULL;
        nup->strings = NULL;
        fsFileClose(&nup->file);
        nup->is_nup = false;
    }
    nup->open = false;
}

Result nupReadExefs(NupArchive* nup, const NupFileInfo* fi, u64 offset, void* dst, size_t size) {
    if (!nup || !nup->open || !fi)
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    if (size > 0 && !dst)
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    if (offset > (u64)INT64_MAX || (u64)size > (u64)INT64_MAX - offset)
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);

    if (nup->is_nup) {
        if (fi->codec == 1 && fi->comp_size > 0) {
            if (offset > fi->size || size > fi->size - offset)
                return MAKERESULT(Module_Libnx, LibnxError_BadInput);
            if (size == 0)
                return 0;
            if (fi->offset > nup->archive_size || fi->comp_size > nup->archive_size - fi->offset)
                return MAKERESULT(Module_Libnx, LibnxError_BadInput);
            u8* cbuf = (u8*)malloc((size_t)fi->comp_size);
            if (!cbuf) return MAKERESULT(Module_Libnx, LibnxError_OutOfMemory);
            Result rc = nupReadRaw(nup, fi->offset, cbuf, (size_t)fi->comp_size);
            if (R_FAILED(rc)) { free(cbuf); return rc; }
            if (offset == 0 && size == fi->size) {
                const bool ok = zbicDecompress(dst, (size_t)fi->size, cbuf, (size_t)fi->comp_size);
                free(cbuf);
                return ok ? 0 : MAKERESULT(Module_Libnx, LibnxError_IoError);
            }
            u8* ubuf = (u8*)malloc((size_t)fi->size);
            if (!ubuf) { free(cbuf); return MAKERESULT(Module_Libnx, LibnxError_OutOfMemory); }
            const bool ok = zbicDecompress(ubuf, (size_t)fi->size, cbuf, (size_t)fi->comp_size);
            free(cbuf);
            if (!ok) { free(ubuf); return MAKERESULT(Module_Libnx, LibnxError_IoError); }
            memcpy(dst, ubuf + offset, size);
            free(ubuf);
            return 0;
        }
        // An unknown codec's bytes are not the file's own, and a range past the file's end would
        // be the next file's: both fail, as reading past the end of a RAW file does.
        if (fi->codec > 1 || offset > fi->size || size > fi->size - offset)
            return MAKERESULT(Module_Libnx, LibnxError_BadInput);
        if (size == 0)
            return 0;
        if (fi->offset > (u64)INT64_MAX || offset > (u64)INT64_MAX - fi->offset)
            return MAKERESULT(Module_Libnx, LibnxError_BadInput);
        return nupReadRaw(nup, fi->offset + offset, dst, size);
    }

    if (!nup->raw_sd)
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    if (!memchr(nup->raw_root, '\0', sizeof(nup->raw_root)))
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);

    const char* name_nul = (const char*)memchr(fi->name, '\0', sizeof(fi->name));
    if (!name_nul)
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    const size_t name_len = (size_t)(name_nul - fi->name);
    if (name_len == 0 || memchr(fi->name, '/', name_len) != NULL ||
        strcmp(fi->name, ".") == 0 || strcmp(fi->name, "..") == 0)
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);

    char fpath[FS_MAX_PATH];
    if (!join_path(fpath, sizeof(fpath), nup->raw_root, "/exefs/", fi->name))
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    FsFile f = {};
    Result rc = nupRawFsOpenFile(nup->raw_sd, fpath, FsOpenMode_Read, &f);
    if (R_FAILED(rc))
        return rc;
    const bool ok = read_exact(&f, offset, dst, size);
    serviceClose(&f.s);
    return ok ? 0 : MAKERESULT(Module_Libnx, LibnxError_IoError);
}

void nupFormatRawRomPath(const NupArchive* nup, const char* rel_path, char* out, size_t out_sz) {
    if (!out || out_sz == 0)
        return;
    out[0] = '\0';
    if (!nup)
        return;
    const char* p = rel_path ? rel_path : "";
    while (*p == '/')
        p++;
    if (nup->raw_romfs_root[0]) {
        if (*p)
            snprintf(out, out_sz, "%s/%s", nup->raw_romfs_root, p);
        else
            snprintf(out, out_sz, "%s", nup->raw_romfs_root);
    } else if (*p) {
        snprintf(out, out_sz, "%s/romfs/%s", nup->raw_root, p);
    } else {
        snprintf(out, out_sz, "%s/romfs", nup->raw_root);
    }
    // Strip trailing slashes (Switch FS rejects trailing '/' on non-root paths).
    size_t len = strlen(out);
    while (len > 1 && out[len - 1] == '/')
        out[--len] = '\0';
}

// --- .nup archives (KaiDump) ---
//
// Header (0x80): "NUP\x01", u16 header_size, u16 header_version, u64 toc_off @0x08,
// u64 toc_size @0x10, the TOC's SHA-256 @0x18 (header v1). TOC: "TOC\x01", u32 part_count,
// u64 dir_count, u64 file_count, u64 str_off, u64 str_size (str_off from the TOC's start), then
// the parts, dirs, files, the u32 children[] (an id below dir_count is a dir, the rest are files)
// and the string pool. Each part has its own root dir holding "exefs" and/or "romfs".

static bool part_code_better(const NupPartEntry* a, u32 ai, const NupPartEntry* b, u32 bi) {
    const int a_s2 = ((a->title_id >> 56) == 0x04) ? 1 : 0;
    const int b_s2 = ((b->title_id >> 56) == 0x04) ? 1 : 0;
    if (a_s2 != b_s2) return a_s2 > b_s2;
    const int a_upd = (a->kind != 0) ? 1 : 0;
    const int b_upd = (b->kind != 0) ? 1 : 0;
    if (a_upd != b_upd) return a_upd > b_upd;
    if (a->version != b->version) return a->version > b->version;
    return ai > bi;
}

static char g_probe_err[128] = {};
static u64  g_probe_toc_title = 0;
static u32  g_probe_npdm_sysres = 0;
static char g_open_err[160] = {};

const char* nupLastProbeError(void) {
    return g_probe_err;
}

u64 nupLastProbeTocTitle(void) {
    return g_probe_toc_title;
}

u32 nupLastProbeNpdmSysres(void) {
    return g_probe_npdm_sysres;
}

const char* nupLastOpenError(void) {
    return g_open_err;
}

// The fallback search for a dir named "exefs", when no part names one, reads this many child
// slots at most in all (each costs up to 3 reads). It remembers nothing it has read, so without
// a cap, a dir that lists itself in the 64 slots it scans cost 34.6 million reads (a 706-byte
// file, and the menu probes every .nup). A real archive keeps exefs next to its part's root.
#define NUP_EXEFS_SEARCH_SLOTS 256u

static bool toc_region(u64* at, u64 count, u64 elem, u64 limit) {
    if (*at > limit || count > (limit - *at) / elem)
        return false;
    *at += count * elem;
    return true;
}

static bool find_exefs_dir_rec(FsFile* file, u64 dir_base, u64 dir_count,
                               u64 child_base, u64 child_count,
                               u64 str_base, u64 str_size,
                               const NupDirEntry* cur, int depth, u32* budget,
                               NupDirEntry* out_exefs) {
    if (depth > 3 || (u64)cur->first_child + cur->child_count > child_count)
        return false;
    const u32 scan = cur->child_count < 64 ? cur->child_count : 64;
    for (u32 i = 0; i < scan; i++) {
        if (*budget == 0)
            return false;
        (*budget)--;
        u32 node = 0;
        if (!read_exact(file, child_base + ((u64)cur->first_child + i) * sizeof(u32), &node, sizeof(node)))
            break;
        if (node >= dir_count)
            continue;
        NupDirEntry d = {};
        if (!read_exact(file, dir_base + (u64)node * sizeof(NupDirEntry), &d, sizeof(d)))
            continue;
        if (d.name_len == 5 && (u64)d.name_off + 5 <= str_size) {
            char name[5];
            if (read_exact(file, str_base + d.name_off, name, 5) &&
                memcmp(name, "exefs", 5) == 0) {
                *out_exefs = d;
                return true;
            }
        }
    }
    if (depth < 3) {
        for (u32 i = 0; i < scan; i++) {
            if (*budget == 0)
                return false;
            (*budget)--;
            u32 node = 0;
            if (!read_exact(file, child_base + ((u64)cur->first_child + i) * sizeof(u32), &node, sizeof(node)))
                break;
            if (node >= dir_count)
                continue;
            NupDirEntry d = {};
            if (!read_exact(file, dir_base + (u64)node * sizeof(NupDirEntry), &d, sizeof(d)))
                continue;
            if (find_exefs_dir_rec(file, dir_base, dir_count, child_base, child_count,
                                   str_base, str_size, &d, depth + 1, budget, out_exefs))
                return true;
        }
    }
    return false;
}

static bool find_named_dir_rec(const NupArchive* nup, u32 cur_idx, const char* target,
                               int depth, u32* out_idx) {
    if (depth > 3 || cur_idx >= nup->dir_count)
        return false;
    const size_t tlen = strlen(target);
    const NupDirEntry* d = &nup->dirs[cur_idx];
    if ((u64)d->first_child + d->child_count > nup->child_count)
        return false;
    for (u32 i = 0; i < d->child_count; i++) {
        const u32 node = nup->children[(u64)d->first_child + i];
        if (node >= nup->dir_count)
            continue;
        const NupDirEntry* cd = &nup->dirs[node];
        if (cd->name_len == tlen && memcmp(nup->strings + cd->name_off, target, tlen) == 0) {
            *out_idx = node;
            return true;
        }
    }
    if (depth < 3) {
        for (u32 i = 0; i < d->child_count; i++) {
            const u32 node = nup->children[(u64)d->first_child + i];
            if (node >= nup->dir_count)
                continue;
            if (find_named_dir_rec(nup, node, target, depth + 1, out_idx))
                return true;
        }
    }
    return false;
}

bool nupProbe(FsFileSystem* sd, const char* path, u64* out_title_id,
              NupFileInfo* out_exefs, u32* out_exefs_count) {
    g_probe_err[0] = '\0';
    g_probe_toc_title = 0;
    g_probe_npdm_sysres = 0;
    if (out_exefs_count)
        *out_exefs_count = 0;
    if (!sd || !path || !path[0]) {
        snprintf(g_probe_err, sizeof(g_probe_err), "bad input");
        return false;
    }
    FsFile file = {};
    Result rc = fsFsOpenFile(sd, path, FsOpenMode_Read, &file);
    if (R_FAILED(rc)) {
        snprintf(g_probe_err, sizeof(g_probe_err), "open failed 0x%x", rc);
        return false;
    }

    bool ok = false;
    u8 hdr[0x80];
    u8 toc_hdr[0x30];
    s64 file_size = 0;
    rc = nupRawFileGetSize(&file, &file_size);
    if (R_FAILED(rc)) {
        snprintf(g_probe_err, sizeof(g_probe_err), "size query failed 0x%x", rc);
        goto done;
    }
    if (file_size < (s64)sizeof(hdr)) {
        snprintf(g_probe_err, sizeof(g_probe_err), "hdr read failed");
        goto done;
    }
    const u64 archive_size = (u64)file_size;

    if (!read_exact(&file, 0, hdr, sizeof(hdr))) {
        snprintf(g_probe_err, sizeof(g_probe_err), "hdr read failed");
        goto done;
    }
    if (memcmp(hdr, "NUP\x01", 4) != 0) {
        snprintf(g_probe_err, sizeof(g_probe_err), "bad magic %02x%02x%02x%02x",
                 hdr[0], hdr[1], hdr[2], hdr[3]);
        goto done;
    }

    u64 toc_off = 0, toc_size = 0;
    memcpy(&toc_off, hdr + 0x08, 8);
    memcpy(&toc_size, hdr + 0x10, 8);
    if (toc_size < sizeof(toc_hdr) + sizeof(NupPartEntry) + sizeof(NupDirEntry)) {
        snprintf(g_probe_err, sizeof(g_probe_err), "toc_size too small (%llu)", (unsigned long long)toc_size);
        goto done;
    }
    if (toc_off > archive_size || toc_size > archive_size - toc_off) {
        snprintf(g_probe_err, sizeof(g_probe_err), "toc past eof off=0x%llx sz=0x%llx",
                 (unsigned long long)toc_off, (unsigned long long)toc_size);
        goto done;
    }

    if (!read_exact(&file, toc_off, toc_hdr, sizeof(toc_hdr))) {
        snprintf(g_probe_err, sizeof(g_probe_err), "toc read failed off=0x%llx", (unsigned long long)toc_off);
        goto done;
    }
    if (memcmp(toc_hdr, "TOC\x01", 4) != 0) {
        snprintf(g_probe_err, sizeof(g_probe_err), "bad toc magic %02x%02x%02x%02x",
                 toc_hdr[0], toc_hdr[1], toc_hdr[2], toc_hdr[3]);
        goto done;
    }

    u32 part_count = 0;
    u64 dir_count = 0, file_count = 0, str_off = 0, str_size = 0;
    memcpy(&part_count, toc_hdr + 0x04, 4);
    memcpy(&dir_count, toc_hdr + 0x08, 8);
    memcpy(&file_count, toc_hdr + 0x10, 8);
    memcpy(&str_off, toc_hdr + 0x18, 8);
    memcpy(&str_size, toc_hdr + 0x20, 8);
    if (part_count == 0 || part_count > 128 || dir_count < 2 || file_count < 2 ||
        str_off > toc_size || str_size > toc_size - str_off) {
        snprintf(g_probe_err, sizeof(g_probe_err), "bad counts p=%u d=%llu f=%llu",
                 part_count, (unsigned long long)dir_count, (unsigned long long)file_count);
        goto done;
    }

    u64 at = sizeof(toc_hdr);
    const u64 part_rel = at;
    if (!toc_region(&at, part_count, sizeof(NupPartEntry), str_off)) {
        snprintf(g_probe_err, sizeof(g_probe_err), "toc tables past str_off");
        goto done;
    }
    const u64 dir_rel = at;
    if (!toc_region(&at, dir_count, sizeof(NupDirEntry), str_off)) {
        snprintf(g_probe_err, sizeof(g_probe_err), "toc tables past str_off");
        goto done;
    }
    const u64 file_rel = at;
    if (!toc_region(&at, file_count, sizeof(NupFileEntry), str_off)) {
        snprintf(g_probe_err, sizeof(g_probe_err), "toc tables past str_off");
        goto done;
    }
    const u64 child_rel = at;
    const u64 child_count = (str_off - child_rel) / sizeof(u32);
    const u64 part_base = toc_off + part_rel;
    const u64 dir_base = toc_off + dir_rel;
    const u64 file_base = toc_off + file_rel;
    const u64 child_base = toc_off + child_rel;
    const u64 str_base = toc_off + str_off;

    u64 toc_title = 0;
    u32 exefs_idx = 0xFFFFFFFFu;
    NupPartEntry best_pe = {};
    u32 best_pi = 0;
    bool have_best = false;
    for (u32 pi = 0; pi < part_count; pi++) {
        NupPartEntry pe = {};
        if (!read_exact(&file, part_base + (u64)pi * sizeof(NupPartEntry), &pe, sizeof(pe)))
            break;
        if (pi == 0)
            toc_title = pe.title_id;
        if (pe.exefs_dir_idx < dir_count) {
            if (!have_best || part_code_better(&pe, pi, &best_pe, best_pi)) {
                best_pe = pe;
                best_pi = pi;
                have_best = true;
                exefs_idx = pe.exefs_dir_idx;
                if (pe.title_id)
                    toc_title = pe.title_id;
            }
        }
    }

    NupDirEntry exefs_dir = {};
    if (exefs_idx < dir_count) {
        if (!read_exact(&file, dir_base + (u64)exefs_idx * sizeof(NupDirEntry),
                        &exefs_dir, sizeof(exefs_dir))) {
            snprintf(g_probe_err, sizeof(g_probe_err), "exefs dir read failed");
            goto done;
        }
    } else {
        NupDirEntry root = {};
        u32 budget = NUP_EXEFS_SEARCH_SLOTS;
        if (!read_exact(&file, dir_base, &root, sizeof(root)) ||
            !find_exefs_dir_rec(&file, dir_base, dir_count, child_base, child_count,
                                str_base, str_size, &root, 0, &budget, &exefs_dir)) {
            snprintf(g_probe_err, sizeof(g_probe_err), "no exefs dir (parts=%u)", part_count);
            goto done;
        }
    }
    if (exefs_dir.child_count < 2) {
        snprintf(g_probe_err, sizeof(g_probe_err), "exefs too few files (%u)", exefs_dir.child_count);
        goto done;
    }
    // Ids that are not files do not count toward NUP_MAX_EXEFS_FILES, so without this a crafted
    // child_count would cost one read per slot, up to the end of the file, and the menu probes
    // every .nup it lists.
    if (exefs_dir.child_count > NUP_MAX_EXEFS_CHILDREN) {
        snprintf(g_probe_err, sizeof(g_probe_err), "exefs lists %u entries (at most %u)",
                 exefs_dir.child_count, NUP_MAX_EXEFS_CHILDREN);
        goto done;
    }
    if ((u64)exefs_dir.first_child + exefs_dir.child_count > child_count) {
        snprintf(g_probe_err, sizeof(g_probe_err), "exefs children %u+%u past %llu",
                 exefs_dir.first_child, exefs_dir.child_count, (unsigned long long)child_count);
        goto done;
    }

    u32 count = 0;
    bool has_main = false;
    u64 npdm_off = 0, npdm_size = 0;
    for (u32 i = 0; i < exefs_dir.child_count && count < NUP_MAX_EXEFS_FILES; i++) {
        u32 node = 0;
        if (!read_exact(&file, child_base + ((u64)exefs_dir.first_child + i) * sizeof(u32),
                        &node, sizeof(node)))
            break;
        if ((u64)node < dir_count || (u64)node - dir_count >= file_count)
            continue;
        NupFileEntry fe = {};
        if (!read_exact(&file, file_base + ((u64)node - dir_count) * sizeof(NupFileEntry),
                        &fe, sizeof(fe)))
            continue;
        if (fe.name_len == 0 || fe.name_len > NUP_MAX_NAME ||
            (u64)fe.name_off + fe.name_len > str_size)
            continue;
        char fname[NUP_MAX_NAME + 1] = {};
        if (!read_exact(&file, str_base + fe.name_off, fname, fe.name_len))
            continue;
        fname[fe.name_len] = '\0';
        // A module's name becomes part of SD paths (its ExeFS override under /kaihen/mods/<tid>/exefs/
        // and in each mod pack), so it must be a plain file name: no '/', not "." or "..". A RAW
        // ExeFS name comes from an SD listing and can't hold a '/'.
        if (memchr(fname, '\0', fe.name_len) != NULL ||
            strchr(fname, '/') || strcmp(fname, ".") == 0 || strcmp(fname, "..") == 0) {
            snprintf(g_probe_err, sizeof(g_probe_err), "exefs entry \"%.64s\" is not a plain file name", fname);
            goto done;
        }
        if (strcmp(fname, "main") == 0)
            has_main = true;
        if (strcmp(fname, "main.npdm") == 0) {
            if (fe.codec == 0 && fe.data_off <= archive_size && fe.size <= archive_size - fe.data_off) {
                npdm_off = fe.data_off;
                npdm_size = fe.size;
            } else {
                npdm_off = 0;
                npdm_size = 0;
            }
        }
        if (out_exefs) {
            memset(&out_exefs[count], 0, sizeof(out_exefs[count]));
            memcpy(out_exefs[count].name, fname, fe.name_len + 1);
            out_exefs[count].size = fe.size;
            out_exefs[count].offset = fe.data_off;
            out_exefs[count].comp_size = fe.comp_size;
            out_exefs[count].codec = fe.codec;
        }
        count++;
    }
    if (!has_main) {
        snprintf(g_probe_err, sizeof(g_probe_err), "no main in exefs (cnt=%u)", count);
        goto done;
    }

    u64 tid = 0;
    u32 sysres = 0;
    if (npdm_size > 0) {
        u8 npdm[0x1000];
        const size_t n = npdm_size < sizeof(npdm) ? (size_t)npdm_size : sizeof(npdm);
        if (read_exact(&file, npdm_off, npdm, n)) {
            if (out_title_id)
                parse_npdm_title(npdm, n, &tid);
            // The same field main.c's read_target_sysres takes from a RAW dump's main.npdm, so the
            // sysres donor pivot works for a .nup too.
            if (n >= 0x20 && memcmp(npdm, "META", 4) == 0)
                memcpy(&sysres, npdm + 0x14, 4);
        }
    }
    if (out_title_id)
        *out_title_id = tid ? tid : toc_title;
    if (out_exefs_count)
        *out_exefs_count = count;
    // What nupOpenFull puts in nup->title_id: the launch's save id when it names a title (bits
    // 12-55 not all 0), else the launch saves under main.npdm's ACI0 id.
    g_probe_toc_title = toc_title;
    g_probe_npdm_sysres = sysres;
    ok = true;

done:
    fsFileClose(&file);
    return ok;
}

// The TOC's size limits: the smallest that holds a TOC header, one part and two dirs, and the
// largest anyone has a reason to load (MKW's is about 25 MB).
#define NUP_TOC_MIN 0x80ull
#define NUP_TOC_MAX 0x10000000ull

static Result open_fail(Result rc, const char* fmt, ...) __attribute__((format(printf, 2, 3)));
static Result open_fail(Result rc, const char* fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(g_open_err, sizeof(g_open_err), fmt, ap);
    va_end(ap);
    return rc;
}

#define TOC_BAD(...) open_fail(MAKERESULT(Module_Libnx, LibnxError_BadInput), __VA_ARGS__)

static bool toc_name_ok(const NupArchive* nup, u32 off, u32 len) {
    return len <= NUP_MAX_ENTRY_NAME && (u64)off + len <= nup->str_size;
}

static bool bit_test_set(u8* bits, u64 i) {
    const u8 m = (u8)(1u << (i & 7u));
    const bool was = (bits[i >> 3] & m) != 0;
    bits[i >> 3] |= m;
    return was;
}

// The dir below `before` whose child range holds slot, for the error message: the ranges of the
// dirs below `before` are disjoint by then, so it is the one that took the slot first.
static u64 slot_owner(const NupArchive* nup, u64 before, u64 slot) {
    for (u64 j = 0; j < before; j++) {
        const NupDirEntry* d = &nup->dirs[j];
        if (slot >= d->first_child && slot - d->first_child < d->child_count)
            return j;
    }
    return before;
}

// Checks, once and in O(dirs + files + children) (and parts^2, for 128 parts at most), every
// index, range and extent that the probe's successors rely on, so that nothing after it (the
// RomFS walk, the game-thread reader) has to: the tables and the string pool lie inside the TOC,
// every name inside the pool, every child range inside children[] and no slot of it in two dirs'
// ranges, every child id below dir_count + file_count, every stored extent and every part's
// metadata inside the archive, part dir indices valid or NUP_NO_DIR and no RomFS dir named by two
// parts, and the dirs form a forest (one parent at most, never the root, no cycle), so every walk
// over them ends.
// The disjoint ranges are what keep this check and each layer's walk in nup_romfs.c linear: dirs
// sharing one range of slots would cost dirs x slots here and again in every walk, which hands the
// builder one entry per listing. Both writers we have (KaiDump's build_prefix, build_nup.py) lay
// the ranges out one after the other and list each file once. A file may still be listed in
// several slots, under one dir or several, since nothing relies on one parent per file: each
// listing then has a slot of its own, so a walk reads child_count slots and hands the builder as
// many entries at most, which the TOC's size bounds. That bound covers the checks here and the
// walks, not the builder's merge of a newer layer into the older ones, which looks each entry up
// among those already in its dir: vfs_romfs.c's EXT merge index keeps that linear too, and
// refusing two parts that name one RomFS dir keeps any dir from being walked as two layers.
// Sets the TOC fields and pointers of nup; nupLastOpenError says why it failed.
static Result nup_toc_validate(NupArchive* nup) {
    const u8* toc = nup->toc_buf;
    const u64 toc_size = nup->toc_size;
    memcpy(&nup->part_count, toc + 0x04, 4);
    memcpy(&nup->dir_count, toc + 0x08, 8);
    memcpy(&nup->file_count, toc + 0x10, 8);
    memcpy(&nup->str_off, toc + 0x18, 8);
    memcpy(&nup->str_size, toc + 0x20, 8);
    if (nup->part_count == 0 || nup->part_count > 128 || nup->dir_count < 2)
        return TOC_BAD("bad counts p=%u d=%llu f=%llu", nup->part_count,
                       (unsigned long long)nup->dir_count, (unsigned long long)nup->file_count);

    u64 at = 0x30;
    const u64 part_rel = at;
    if (!toc_region(&at, nup->part_count, sizeof(NupPartEntry), toc_size))
        return TOC_BAD("%u parts do not fit in the %llu-byte TOC", nup->part_count,
                       (unsigned long long)toc_size);
    const u64 dir_rel = at;
    if (!toc_region(&at, nup->dir_count, sizeof(NupDirEntry), toc_size))
        return TOC_BAD("%llu dirs do not fit in the %llu-byte TOC",
                       (unsigned long long)nup->dir_count, (unsigned long long)toc_size);
    const u64 file_rel = at;
    if (!toc_region(&at, nup->file_count, sizeof(NupFileEntry), toc_size))
        return TOC_BAD("%llu files do not fit in the %llu-byte TOC",
                       (unsigned long long)nup->file_count, (unsigned long long)toc_size);
    const u64 child_rel = at;
    if (nup->str_off < child_rel || nup->str_off > toc_size || nup->str_size > toc_size - nup->str_off)
        return TOC_BAD("string pool 0x%llx+0x%llx not between the tables' end 0x%llx and the TOC's 0x%llx",
                       (unsigned long long)nup->str_off, (unsigned long long)nup->str_size,
                       (unsigned long long)child_rel, (unsigned long long)toc_size);
    nup->child_count = (nup->str_off - child_rel) / sizeof(u32);
    // Under NUP_TOC_MAX, dir_count + file_count stays below 2^24, so every id fits its u32.
    const u64 dir_count = nup->dir_count;
    const u64 nodes = dir_count + nup->file_count;
    nup->parts = (const NupPartEntry*)(toc + part_rel);
    nup->dirs = (const NupDirEntry*)(toc + dir_rel);
    nup->files = (const NupFileEntry*)(toc + file_rel);
    nup->children = (const u32*)(toc + child_rel);
    nup->strings = (const char*)(toc + nup->str_off);

    for (u64 i = 0; i < dir_count; i++) {
        const NupDirEntry* d = &nup->dirs[i];
        if (!toc_name_ok(nup, d->name_off, d->name_len))
            return TOC_BAD("dir %llu: name 0x%x+%u outside the %llu-byte string pool",
                           (unsigned long long)i, d->name_off, d->name_len, (unsigned long long)nup->str_size);
        if ((u64)d->first_child + d->child_count > nup->child_count)
            return TOC_BAD("dir %llu: children %u+%u past the %llu in the TOC", (unsigned long long)i,
                           d->first_child, d->child_count, (unsigned long long)nup->child_count);
    }
    for (u64 i = 0; i < nup->file_count; i++) {
        const NupFileEntry* f = &nup->files[i];
        if (!toc_name_ok(nup, f->name_off, f->name_len))
            return TOC_BAD("file %llu: name 0x%x+%u outside the %llu-byte string pool",
                           (unsigned long long)i, f->name_off, f->name_len, (unsigned long long)nup->str_size);
        if (f->codec != 0)
            nup->codec_nonzero++;
        // What a reader takes from the archive: size bytes when stored, comp_size when codec 1
        // (0 falls back to size, as nupReadExefs does). Other codecs are never read, and a 0-byte
        // file reads nothing, so where those point does not matter.
        const u64 stored = (f->codec == 1 && f->comp_size) ? f->comp_size : f->size;
        if (f->codec <= 1 && stored &&
            (f->data_off > nup->archive_size || stored > nup->archive_size - f->data_off))
            return TOC_BAD("file %llu: data 0x%llx+0x%llx past the end of the %llu-byte archive",
                           (unsigned long long)i, (unsigned long long)f->data_off,
                           (unsigned long long)stored, (unsigned long long)nup->archive_size);
    }
    for (u32 i = 0; i < nup->part_count; i++) {
        const NupPartEntry* p = &nup->parts[i];
        if ((p->exefs_dir_idx != NUP_NO_DIR && p->exefs_dir_idx >= dir_count) ||
            (p->romfs_dir_idx != NUP_NO_DIR && p->romfs_dir_idx >= dir_count))
            return TOC_BAD("part %u: exefs dir %u / romfs dir %u not among the %llu dirs", i,
                           p->exefs_dir_idx, p->romfs_dir_idx, (unsigned long long)dir_count);
        if (p->meta_size && (p->meta_off > nup->archive_size || p->meta_size > nup->archive_size - p->meta_off))
            return TOC_BAD("part %u: metadata 0x%llx+0x%x past the end of the archive", i,
                           (unsigned long long)p->meta_off, p->meta_size);
        // No two parts may name one RomFS dir: walked as two layers (nupOpenFull), it would only
        // merge into itself, a layer's worth of work for nothing, and no writer we have shares a
        // part's tree with another.
        for (u32 j = 0; j < i && p->romfs_dir_idx != NUP_NO_DIR; j++) {
            if (nup->parts[j].romfs_dir_idx == p->romfs_dir_idx)
                return TOC_BAD("part %u: romfs dir %u is part %u's too", i, p->romfs_dir_idx, j);
        }
    }

    // has_parent: a bit per dir, set by the slot that lists it. in_range: a bit per slot of
    // children[], set by the dir whose range holds it, so that each slot is read once at most.
    u8* has_parent = (u8*)calloc((size_t)((dir_count + 7u) / 8u), 1);
    u8* in_range = (u8*)calloc((size_t)(nup->child_count / 8u + 1u), 1);
    if (!has_parent || !in_range) {
        free(in_range);
        free(has_parent);
        return open_fail(MAKERESULT(Module_Libnx, LibnxError_OutOfMemory),
                         "no memory to check %llu dirs and %llu children", (unsigned long long)dir_count,
                         (unsigned long long)nup->child_count);
    }
    Result rc = 0;
    for (u64 i = 0; i < dir_count && R_SUCCEEDED(rc); i++) {
        const NupDirEntry* d = &nup->dirs[i];
        for (u32 k = 0; k < d->child_count; k++) {
            const u64 slot = (u64)d->first_child + k;
            if (bit_test_set(in_range, slot)) {
                const u64 o = slot_owner(nup, i, slot);  // <= i, so a dir
                rc = TOC_BAD("dir %llu: children %u+%u overlap dir %llu's %u+%u at slot %llu",
                             (unsigned long long)i, d->first_child, d->child_count, (unsigned long long)o,
                             nup->dirs[o].first_child, nup->dirs[o].child_count, (unsigned long long)slot);
                break;
            }
            const u32 c = nup->children[slot];
            if (c >= nodes) {
                rc = TOC_BAD("dir %llu: child id %u past the %llu entries", (unsigned long long)i, c,
                             (unsigned long long)nodes);
                break;
            }
            if (c == 0) {
                rc = TOC_BAD("dir %llu lists the root dir as a child", (unsigned long long)i);
                break;
            }
            const u32 name_len = c < dir_count ? nup->dirs[c].name_len : nup->files[c - dir_count].name_len;
            if (name_len == 0) {
                rc = TOC_BAD("dir %llu: child %u has no name", (unsigned long long)i, c);
                break;
            }
            if (c >= dir_count)
                continue;
            if (bit_test_set(has_parent, c)) {
                rc = TOC_BAD("dir %u is a child of two dirs (the second is dir %llu)", c, (unsigned long long)i);
                break;
            }
        }
    }
    free(in_range);
    // With one parent at most per dir, a dir that no parentless dir leads to sits on a cycle (or
    // below one): a cycle has no way in from outside. Each dir is pushed once at most, so the
    // stack never holds more than dir_count, and as no two ranges share a slot, the walk reads
    // each slot once at most.
    u32* stack = R_SUCCEEDED(rc) ? (u32*)malloc((size_t)dir_count * sizeof(u32)) : NULL;
    if (R_SUCCEEDED(rc) && !stack)
        rc = open_fail(MAKERESULT(Module_Libnx, LibnxError_OutOfMemory),
                       "no memory to check %llu dirs", (unsigned long long)dir_count);
    if (R_SUCCEEDED(rc)) {
        u64 sp = 0, reached = 0;
        for (u64 i = 0; i < dir_count; i++) {
            if (!(has_parent[i >> 3] & (1u << (i & 7u))))
                stack[sp++] = (u32)i;
        }
        while (sp) {
            const NupDirEntry* d = &nup->dirs[stack[--sp]];
            reached++;
            for (u32 k = 0; k < d->child_count; k++) {
                const u32 c = nup->children[(u64)d->first_child + k];
                if (c < dir_count)
                    stack[sp++] = c;
            }
        }
        if (reached != dir_count)
            rc = TOC_BAD("%llu dirs are on or below a cycle", (unsigned long long)(dir_count - reached));
    }
    free(stack);
    free(has_parent);
    return rc;
}

// Warn-only for now: no KaiDump archive's header hash has been checked against its TOC yet.
static u8 toc_hash_state(const u8* hdr, const u8* toc, u64 toc_size) {
    static const u8 zero[SHA256_HASH_SIZE] = {};
    u16 header_version = 0;
    memcpy(&header_version, hdr + 0x06, sizeof(header_version));
    if (header_version < 1 || memcmp(hdr + 0x18, zero, SHA256_HASH_SIZE) == 0)
        return NUP_TOC_HASH_NONE;
    u8 h[SHA256_HASH_SIZE];
    sha256CalculateHash(h, toc, (size_t)toc_size);
    return memcmp(h, hdr + 0x18, SHA256_HASH_SIZE) == 0 ? NUP_TOC_HASH_OK : NUP_TOC_HASH_MISMATCH;
}

Result nupOpenFull(NupArchive* nup, FsFileSystem* sd, const char* path) {
    g_open_err[0] = '\0';
    if (!nup)
        return open_fail(MAKERESULT(Module_Libnx, LibnxError_BadInput), "bad input");
    memset(nup, 0, sizeof(*nup));
    nupSpinInit(&nup->io_lock);
    if (!sd || !path || !path[0])
        return open_fail(MAKERESULT(Module_Libnx, LibnxError_BadInput), "bad input");

    Result rc = fsFsOpenFile(sd, path, FsOpenMode_Read, &nup->file);
    if (R_FAILED(rc))
        return open_fail(rc, "open failed 0x%x", rc);
    nup->is_nup = true;  // from here on, nupClose closes the file and frees the TOC

    s64 file_size = 0;
    rc = nupRawFileGetSize(&nup->file, &file_size);
    if (R_FAILED(rc)) {
        nupClose(nup);
        return open_fail(rc, "size query failed 0x%x", rc);
    }
    nup->archive_size = file_size > 0 ? (u64)file_size : 0;

    u8 hdr[0x80];
    if (nup->archive_size < sizeof(hdr) || !read_exact(&nup->file, 0, hdr, sizeof(hdr))) {
        nupClose(nup);
        return TOC_BAD("no header (the file is %llu bytes)", (unsigned long long)nup->archive_size);
    }
    if (memcmp(hdr, "NUP\x01", 4) != 0) {
        nupClose(nup);
        return TOC_BAD("bad magic %02x%02x%02x%02x", hdr[0], hdr[1], hdr[2], hdr[3]);
    }
    memcpy(&nup->toc_off, hdr + 0x08, 8);
    memcpy(&nup->toc_size, hdr + 0x10, 8);
    if (nup->toc_size < NUP_TOC_MIN || nup->toc_size > NUP_TOC_MAX) {
        nupClose(nup);
        return TOC_BAD("toc_size %llu outside 0x%llx..0x%llx", (unsigned long long)nup->toc_size,
                       NUP_TOC_MIN, NUP_TOC_MAX);
    }
    if (nup->toc_off > nup->archive_size || nup->toc_size > nup->archive_size - nup->toc_off) {
        nupClose(nup);
        return TOC_BAD("TOC 0x%llx+0x%llx past the end of the %llu-byte file",
                       (unsigned long long)nup->toc_off, (unsigned long long)nup->toc_size,
                       (unsigned long long)nup->archive_size);
    }

    nup->toc_buf = (u8*)malloc((size_t)nup->toc_size);
    if (!nup->toc_buf) {
        nupClose(nup);
        return open_fail(MAKERESULT(Module_Libnx, LibnxError_OutOfMemory),
                         "no memory for the %llu-byte TOC", (unsigned long long)nup->toc_size);
    }
    if (!read_exact(&nup->file, nup->toc_off, nup->toc_buf, (size_t)nup->toc_size)) {
        nupClose(nup);
        return open_fail(MAKERESULT(Module_Libnx, LibnxError_IoError), "TOC read failed");
    }
    if (memcmp(nup->toc_buf, "TOC\x01", 4) != 0) {
        const u8* t = nup->toc_buf;
        rc = TOC_BAD("bad toc magic %02x%02x%02x%02x", t[0], t[1], t[2], t[3]);
        nupClose(nup);
        return rc;
    }
    rc = nup_toc_validate(nup);
    if (R_FAILED(rc)) {
        nupClose(nup);
        return rc;
    }
    nup->toc_hash = toc_hash_state(hdr, nup->toc_buf, nup->toc_size);

    nup->title_id = nup->parts[0].title_id;
    u32 best_pi = 0;
    bool have_best = false;
    u32 layer_pis[NUP_MAX_ROMFS_LAYERS];
    u32 layer_cnt = 0;
    for (u32 pi = 0; pi < nup->part_count; pi++) {
        const NupPartEntry* pe = &nup->parts[pi];
        if (pe->exefs_dir_idx < nup->dir_count) {
            if (!have_best || part_code_better(pe, pi, &nup->parts[best_pi], best_pi)) {
                best_pi = pi;
                have_best = true;
                if (pe->title_id)
                    nup->title_id = pe->title_id;
            }
        }
        // Include base (kind 0), updates (kind 1), and any code-bearing upgrade (e.g. Switch 2 Edition) in RomFS overlay
        if (pe->romfs_dir_idx < nup->dir_count &&
            (pe->kind == 0 || pe->kind == 1 || pe->exefs_dir_idx < nup->dir_count)) {
            if (layer_cnt < NUP_MAX_ROMFS_LAYERS)
                layer_pis[layer_cnt++] = pi;
        }
    }
    // Sort RomFS layers newest-first (Switch 2 Edition / highest update version first, base game last)
    for (u32 i = 1; i < layer_cnt; i++) {
        u32 key = layer_pis[i];
        int j = (int)i - 1;
        while (j >= 0 && part_code_better(&nup->parts[key], key, &nup->parts[layer_pis[j]], layer_pis[j])) {
            layer_pis[j + 1] = layer_pis[j];
            j--;
        }
        layer_pis[j + 1] = key;
    }
    for (u32 i = 0; i < layer_cnt; i++)
        nup->romfs_dirs[i] = nup->parts[layer_pis[i]].romfs_dir_idx;
    nup->romfs_layer_count = layer_cnt;
    if (layer_cnt > 0) {
        nup->romfs_dir_idx = nup->romfs_dirs[0];
        nup->has_romfs = true;
    }
    if (!nup->has_romfs) {
        u32 rom_idx = 0;
        if (find_named_dir_rec(nup, 0, "romfs", 0, &rom_idx)) {
            nup->romfs_dir_idx = rom_idx;
            nup->romfs_dirs[0] = rom_idx;
            nup->romfs_layer_count = 1;
            nup->has_romfs = true;
        }
    }
    u32 dlc_idx = 0;
    if (find_named_dir_rec(nup, 0, "dlc", 0, &dlc_idx) ||
        find_named_dir_rec(nup, 0, "aoc", 0, &dlc_idx)) {
        nup->dlc_dir_idx = dlc_idx;
        nup->has_dlc = true;
    }
    nup->open = true;

    if (nup->toc_hash == NUP_TOC_HASH_OK)
        nupLogf("[nup] TOC SHA-256 matches the header\n");
    else if (nup->toc_hash == NUP_TOC_HASH_MISMATCH)
        nupLogf("[nup] TOC SHA-256 does not match the header (reported only: the TOC passed every check)\n");
    else
        nupLogf("[nup] TOC SHA-256 not stored in the header\n");
    return 0;
}

Result nupReadRaw(NupArchive* nup, u64 offset, void* dst, size_t size) {
    // A RAW dump is open too, but has no archive file to read.
    if (!nup || !nup->open || !nup->is_nup)
        return MAKERESULT(Module_Libnx, LibnxError_NotInitialized);
    nupSpinLock(&nup->io_lock);
    const bool ok = read_exact(&nup->file, offset, dst, size);
    nupSpinUnlock(&nup->io_lock);
    return ok ? 0 : MAKERESULT(Module_Libnx, LibnxError_IoError);
}

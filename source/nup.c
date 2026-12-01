// SPDX-License-Identifier: MIT
#include "nup.h"

#include <stdio.h>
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
    if (!nup || !sd || !dir_path || !dir_path[0])
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    memset(nup, 0, sizeof(*nup));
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
    if (nup)
        nup->open = false;
}

Result nupReadExefs(NupArchive* nup, const NupFileInfo* fi, u64 offset, void* dst, size_t size) {
    if (!nup || !nup->open || !nup->raw_sd || !fi)
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    if (size > 0 && !dst)
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    if (offset > (u64)INT64_MAX || (u64)size > (u64)INT64_MAX - offset)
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

// SPDX-License-Identifier: MIT
#include "home_forwarder.h"
#include "log.h"
#include "nup.h"

#include <ctype.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <switch/crypto/aes_xts.h>
#include <switch/crypto/sha256.h>

// Minimal valid 16x16 baseline JPEG (fallback when game has no icon.jpg / icon_*.dat)
static const u8 k_fallback_icon_jpg[] = {
    0xff,0xd8,0xff,0xe0,0x00,0x10,0x4a,0x46,0x49,0x46,0x00,0x01,0x01,0x00,0x00,0x01,
    0x00,0x01,0x00,0x00,0xff,0xdb,0x00,0x43,0x00,0x08,0x06,0x06,0x07,0x06,0x05,0x08,
    0x07,0x07,0x07,0x09,0x09,0x08,0x0a,0x0c,0x14,0x0d,0x0c,0x0b,0x0b,0x0c,0x19,0x12,
    0x13,0x0f,0x14,0x1d,0x1a,0x1f,0x1e,0x1d,0x1a,0x1c,0x1c,0x20,0x24,0x2e,0x27,0x20,
    0x22,0x2c,0x23,0x1c,0x1c,0x28,0x37,0x29,0x2c,0x30,0x31,0x34,0x34,0x34,0x1f,0x27,
    0x39,0x3d,0x38,0x32,0x3c,0x2e,0x33,0x34,0x32,0xff,0xc0,0x00,0x0b,0x08,0x00,0x10,
    0x00,0x10,0x01,0x01,0x11,0x00,0xff,0xc4,0x00,0x14,0x00,0x01,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x08,0xff,0xc4,0x00,0x14,
    0x10,0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0xff,0xda,0x00,0x08,0x01,0x01,0x00,0x00,0x3f,0x00,0x37,0xff,0xd9
};

static u64 align_up(u64 v, u64 a) {
    return (v + (a - 1)) & ~(a - 1);
}

static void wr16(u8* p, u16 v) { memcpy(p, &v, 2); }
static void wr32(u8* p, u32 v) { memcpy(p, &v, 4); }
static void wr64(u8* p, u64 v) { memcpy(p, &v, 8); }

static void set_msg(char* out, size_t sz, const char* fmt, ...) {
    if (!out || !sz) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(out, sz, fmt, ap);
    va_end(ap);
}

static bool sd_read_file_alloc(FsFileSystem* sd, const char* path, u8** out_buf, size_t* out_sz, size_t max_sz) {
    *out_buf = NULL;
    *out_sz = 0;
    FsFile f = {};
    if (R_FAILED(nupRawFsOpenFile(sd, path, FsOpenMode_Read, &f)))
        return false;
    s64 sz = 0;
    if (R_FAILED(nupRawFileGetSize(&f, &sz)) || sz <= 0 || (u64)sz > max_sz) {
        serviceClose(&f.s);
        return false;
    }
    u8* buf = (u8*)malloc((size_t)sz);
    if (!buf) {
        serviceClose(&f.s);
        return false;
    }
    u64 got = 0;
    const Result rc = nupRawFileRead(&f, 0, buf, (u64)sz, &got);
    serviceClose(&f.s);
    if (R_FAILED(rc) || got != (u64)sz) {
        free(buf);
        return false;
    }
    *out_buf = buf;
    *out_sz = (size_t)sz;
    return true;
}

static bool sd_write_file(FsFileSystem* sd, const char* path, const void* data, size_t sz) {
    nupRawFsDeleteFile(sd, path);
    if (R_FAILED(nupRawFsCreateFile(sd, path, (s64)sz, 0)))
        return false;
    FsFile f = {};
    if (R_FAILED(nupRawFsOpenFile(sd, path, FsOpenMode_Write, &f))) {
        nupRawFsDeleteFile(sd, path);
        return false;
    }
    const Result rc = nupRawFileWrite(&f, 0, data, (u64)sz, FsWriteOption_Flush);
    nupRawFileFlush(&f);
    serviceClose(&f.s);
    nupRawFsCommit(sd);
    return R_SUCCEEDED(rc);
}

static int hex_nib(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static bool load_header_key(FsFileSystem* sd, u8 out_key[32]) {
    static const char* const paths[] = {
        "/switch/prod.keys",
        "/kaihen/prod.keys",
        "/prod.keys",
    };
    for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
        u8* txt = NULL;
        size_t sz = 0;
        if (!sd_read_file_alloc(sd, paths[i], &txt, &sz, 512 * 1024))
            continue;
        char* s = (char*)malloc(sz + 1);
        if (!s) { free(txt); continue; }
        memcpy(s, txt, sz);
        s[sz] = '\0';
        free(txt);

        char* line = s;
        bool found = false;
        while (*line) {
            char* nl = strchr(line, '\n');
            if (nl) *nl = '\0';
            while (*line == ' ' || *line == '\t') line++;
            if (strncmp(line, "header_key", 10) == 0 &&
                (line[10] == ' ' || line[10] == '\t' || line[10] == '=')) {
                char* eq = strchr(line + 10, '=');
                if (eq) {
                    eq++;
                    while (*eq == ' ' || *eq == '\t') eq++;
                    bool ok = true;
                    for (int k = 0; k < 32; k++) {
                        int hi = hex_nib(eq[2 * k]);
                        int lo = hi >= 0 ? hex_nib(eq[2 * k + 1]) : -1;
                        if (lo < 0) { ok = false; break; }
                        out_key[k] = (u8)((hi << 4) | lo);
                    }
                    if (ok) { found = true; break; }
                }
            }
            if (!nl) break;
            line = nl + 1;
        }
        free(s);
        if (found)
            return true;
    }
    return false;
}

// --- PFS0 builder (in-memory) ---

typedef struct {
    const char* name;
    const u8* data;
    size_t size;
} PfsFile;

static bool build_pfs0(const PfsFile* files, u32 count, u8** out_buf, size_t* out_sz) {
    size_t str_sz = 0;
    size_t data_sz = 0;
    for (u32 i = 0; i < count; i++) {
        str_sz += strlen(files[i].name) + 1;
        data_sz += files[i].size;
    }
    const size_t str_aligned = (size_t)align_up(str_sz, 0x20);
    const size_t hdr_sz = 16 + (size_t)count * 24 + str_aligned;
    const size_t total = hdr_sz + data_sz;
    u8* buf = (u8*)calloc(1, total);
    if (!buf) return false;

    memcpy(buf, "PFS0", 4);
    wr32(buf + 4, count);
    wr32(buf + 8, (u32)str_aligned);

    size_t str_off = 0, data_off = 0;
    u8* ents = buf + 16;
    u8* strs = ents + (size_t)count * 24;
    u8* body = buf + hdr_sz;
    for (u32 i = 0; i < count; i++) {
        wr64(ents + i * 24 + 0, data_off);
        wr64(ents + i * 24 + 8, files[i].size);
        wr32(ents + i * 24 + 16, (u32)str_off);
        const size_t nlen = strlen(files[i].name) + 1;
        memcpy(strs + str_off, files[i].name, nlen);
        memcpy(body + data_off, files[i].data, files[i].size);
        str_off += nlen;
        data_off += files[i].size;
    }
    *out_buf = buf;
    *out_sz = total;
    return true;
}

// --- Minimal 2-file RomFS builder for Control NCA (control.nacp + icon_AmericanEnglish.dat) ---

static u32 romfs_hash(u32 parent_off, const char* name, u32 len) {
    u32 h = parent_off ^ 123456789u;
    for (u32 i = 0; i < len; i++) {
        h = (h >> 5) | (h << 27);
        h ^= (u8)name[i];
    }
    return h;
}

static bool build_control_romfs(const u8* nacp, size_t nacp_sz,
                                const u8* icon, size_t icon_sz,
                                u8** out_buf, size_t* out_sz) {
    static const char* const names[2] = { "control.nacp", "icon_AmericanEnglish.dat" };
    const u8* datas[2] = { nacp, icon };
    const size_t sizes[2] = { nacp_sz, icon_sz };

    const u32 n0 = (u32)strlen(names[0]);
    const u32 n1 = (u32)strlen(names[1]);
    const u32 e0_sz = 0x20u + (u32)align_up(n0, 4);
    const u32 e1_sz = 0x20u + (u32)align_up(n1, 4);

    const u64 dir_hash_off = 0x50;
    const u64 dir_hash_sz = 3 * 4;       // 3 buckets
    const u64 dir_tbl_off = dir_hash_off + dir_hash_sz;
    const u64 dir_tbl_sz = 0x18;         // single root dir
    const u64 file_hash_off = dir_tbl_off + dir_tbl_sz;
    const u64 file_hash_sz = 3 * 4;      // 3 buckets
    const u64 file_tbl_off = file_hash_off + file_hash_sz;
    const u64 file_tbl_sz = e0_sz + e1_sz;
    const u64 data_off = align_up(file_tbl_off + file_tbl_sz, 0x10);
    const u64 f0_off = 0;
    const u64 f1_off = align_up(nacp_sz, 0x10);
    const u64 total = align_up(data_off + f1_off + icon_sz, 0x10);

    u8* buf = (u8*)calloc(1, (size_t)total);
    if (!buf) return false;

    // Header (0x50 bytes)
    wr64(buf + 0x00, 0x50);
    wr64(buf + 0x08, dir_hash_off);
    wr64(buf + 0x10, dir_hash_sz);
    wr64(buf + 0x18, dir_tbl_off);
    wr64(buf + 0x20, dir_tbl_sz);
    wr64(buf + 0x28, file_hash_off);
    wr64(buf + 0x30, file_hash_sz);
    wr64(buf + 0x38, file_tbl_off);
    wr64(buf + 0x40, file_tbl_sz);
    wr64(buf + 0x48, data_off);

    // Init hash tables to 0xFFFFFFFF
    u32* dhash = (u32*)(buf + dir_hash_off);
    u32* fhash = (u32*)(buf + file_hash_off);
    for (int i = 0; i < 3; i++) { dhash[i] = 0xFFFFFFFFu; fhash[i] = 0xFFFFFFFFu; }

    // Root dir entry at offset 0
    const u32 rb = romfs_hash(0, "", 0) % 3u;
    dhash[rb] = 0;
    u8* rd = buf + dir_tbl_off;
    wr32(rd + 0x00, 0);           // parent = 0
    wr32(rd + 0x04, 0xFFFFFFFFu); // sibling
    wr32(rd + 0x08, 0xFFFFFFFFu); // child dir
    wr32(rd + 0x0c, 0);           // first file = 0
    wr32(rd + 0x10, 0xFFFFFFFFu); // hash next
    wr32(rd + 0x14, 0);           // name_len = 0

    // File entries
    const u32 foffs[2] = { 0, e0_sz };
    const u64 doffs[2] = { f0_off, f1_off };
    for (int i = 0; i < 2; i++) {
        const u32 nl = (u32)strlen(names[i]);
        const u32 b = romfs_hash(0, names[i], nl) % 3u;
        const u32 prev = fhash[b];
        fhash[b] = foffs[i];
        u8* fe = buf + file_tbl_off + foffs[i];
        wr32(fe + 0x00, 0);                                  // parent dir = 0
        wr32(fe + 0x04, i == 0 ? foffs[1] : 0xFFFFFFFFu);    // next sibling
        wr64(fe + 0x08, doffs[i]);                           // data offset
        wr64(fe + 0x10, sizes[i]);                           // data size
        wr32(fe + 0x18, prev);                               // hash chain
        wr32(fe + 0x1c, nl);                                 // name len
        memcpy(fe + 0x20, names[i], nl);
        memcpy(buf + data_off + doffs[i], datas[i], sizes[i]);
    }

    *out_buf = buf;
    *out_sz = (size_t)total;
    return true;
}

// --- NCA3 encryption helper ---

static void encrypt_nca_header(u8 hdr[0xC00], const u8 header_key[32]) {
    Aes128XtsContext xts;
    aes128XtsContextCreate(&xts, header_key, header_key + 16, true);
    for (u64 s = 0; s < 6; s++) {
        aes128XtsContextResetSector(&xts, s, true);
        aes128XtsEncrypt(&xts, hdr + s * 0x200, hdr + s * 0x200, 0x200);
    }
}

// --- Build PFS0-backed NCA3 (Program or Meta, crypto_type = 1 None) ---

static bool build_pfs0_nca(u64 title_id, u8 content_type,
                           const u8* pfs0, size_t pfs0_sz,
                           const u8 header_key[32],
                           u8** out_nca, size_t* out_sz,
                           u8 out_sha256[32]) {
    const u32 block_sz = 0x10000u;
    const size_t num_blocks = (pfs0_sz + block_sz - 1) / block_sz;
    const size_t hash_tbl_sz = num_blocks * 32;
    const size_t pfs0_off = (size_t)align_up(hash_tbl_sz, 0x200);
    const size_t sec_sz = (size_t)align_up(pfs0_off + pfs0_sz, 0x200);
    const size_t total = 0xC00 + sec_sz;

    u8* nca = (u8*)calloc(1, total);
    if (!nca) return false;

    // Copy PFS0 and compute block hashes
    u8* sec = nca + 0xC00;
    memcpy(sec + pfs0_off, pfs0, pfs0_sz);
    for (size_t b = 0; b < num_blocks; b++) {
        const size_t off = b * block_sz;
        const size_t len = (pfs0_sz - off > block_sz) ? block_sz : (pfs0_sz - off);
        sha256CalculateHash(sec + b * 32, sec + pfs0_off + off, len);
    }

    // FS header[0] at +0x400
    u8* fsh = nca + 0x400;
    wr16(fsh + 0x00, 2); // version
    fsh[0x02] = 1;       // fs_type = PFS0
    fsh[0x03] = 2;       // hash_type = HierarchicalSha256
    fsh[0x04] = 1;       // encryption_type = None
    // HierarchicalSha256Data at fsh + 0x08
    sha256CalculateHash(fsh + 0x08, sec, hash_tbl_sz); // master_hash
    wr32(fsh + 0x28, block_sz);
    wr32(fsh + 0x2c, 2); // layer_count
    wr64(fsh + 0x30, 0);
    wr64(fsh + 0x38, hash_tbl_sz);
    wr64(fsh + 0x40, pfs0_off);
    wr64(fsh + 0x48, pfs0_sz);

    // NCA3 header at +0x200
    memcpy(nca + 0x200, "NCA3", 4);
    nca[0x204] = 0;            // distribution_type = Download
    nca[0x205] = content_type; // 0=Program, 1=Meta, 2=Control
    nca[0x206] = 0;            // key_gen_old
    nca[0x207] = 0;            // kaek_index = Application
    wr64(nca + 0x208, total);
    wr64(nca + 0x210, title_id);
    wr32(nca + 0x218, 0);
    wr32(nca + 0x21c, 0x00140500u); // sdk_version
    nca[0x220] = 0;
    nca[0x221] = 0;
    // section_table[0] at +0x240
    wr32(nca + 0x240, 0xC00u / 0x200u);
    wr32(nca + 0x244, (u32)(total / 0x200u));
    nca[0x248] = 1;
    // section_hashes[0] at +0x280
    sha256CalculateHash(nca + 0x280, fsh, 0x200);

    encrypt_nca_header(nca, header_key);
    sha256CalculateHash(out_sha256, nca, total);
    *out_nca = nca;
    *out_sz = total;
    return true;
}

// --- Build RomFS-backed NCA3 (Control, IVFC 6-level, crypto_type = 1 None) ---

static bool build_romfs_nca(u64 title_id, u8 content_type,
                            const u8* romfs, size_t romfs_sz,
                            const u8 header_key[32],
                            u8** out_nca, size_t* out_sz,
                            u8 out_sha256[32]) {
    const size_t blk = 0x4000; // 16 KiB (log2 = 14)
    u64 lv_sz[6];
    lv_sz[5] = align_up(romfs_sz, blk);
    for (int i = 4; i >= 0; i--) {
        const u64 blocks = (lv_sz[i + 1] + blk - 1) / blk;
        lv_sz[i] = align_up(blocks * 32, blk);
    }
    u64 lv_off[6];
    lv_off[0] = 0;
    for (int i = 1; i < 6; i++)
        lv_off[i] = lv_off[i - 1] + lv_sz[i - 1];

    const size_t sec_sz = (size_t)(lv_off[5] + lv_sz[5]);
    const size_t total = 0xC00 + sec_sz;
    u8* nca = (u8*)calloc(1, total);
    if (!nca) return false;

    u8* sec = nca + 0xC00;
    memcpy(sec + lv_off[5], romfs, romfs_sz);
    for (int i = 4; i >= 0; i--) {
        const u64 blocks = lv_sz[i + 1] / blk;
        for (u64 b = 0; b < blocks; b++)
            sha256CalculateHash(sec + lv_off[i] + b * 32, sec + lv_off[i + 1] + b * blk, blk);
    }

    // FS header[0] at +0x400
    u8* fsh = nca + 0x400;
    wr16(fsh + 0x00, 2);
    fsh[0x02] = 0; // fs_type = RomFS
    fsh[0x03] = 3; // hash_type = HierarchicalIntegrity (IVFC)
    fsh[0x04] = 1; // encryption_type = None
    // IntegrityMetaInfo at fsh + 0x08
    memcpy(fsh + 0x08, "IVFC", 4);
    wr32(fsh + 0x0c, 0x20000u); // version
    wr32(fsh + 0x10, 0x20u);    // master_hash_size
    // InfoLevelHash at fsh + 0x14
    wr32(fsh + 0x14, 7u);       // max_layers = 7 (6 levels + master)
    for (int i = 0; i < 6; i++) {
        u8* lv = fsh + 0x18 + i * 24;
        wr64(lv + 0x00, lv_off[i]);
        wr64(lv + 0x08, lv_sz[i]);
        wr32(lv + 0x10, 14u); // block_size_log2 = 14 (16 KiB)
    }
    // master_hash at fsh + 0x18 + 6*24 + 0x20 (signature_salt) = fsh + 0xC8
    sha256CalculateHash(fsh + 0xc8, sec + lv_off[0], (size_t)lv_sz[0]);

    // NCA3 header at +0x200
    memcpy(nca + 0x200, "NCA3", 4);
    nca[0x204] = 0;
    nca[0x205] = content_type;
    nca[0x206] = 0;
    nca[0x207] = 0;
    wr64(nca + 0x208, total);
    wr64(nca + 0x210, title_id);
    wr32(nca + 0x218, 0);
    wr32(nca + 0x21c, 0x00140500u);
    wr32(nca + 0x240, 0xC00u / 0x200u);
    wr32(nca + 0x244, (u32)(total / 0x200u));
    nca[0x248] = 1;
    sha256CalculateHash(nca + 0x280, fsh, 0x200);

    encrypt_nca_header(nca, header_key);
    sha256CalculateHash(out_sha256, nca, total);
    *out_nca = nca;
    *out_sz = total;
    return true;
}

// --- NCM / NS helpers ---

static Result ncm_install_nca(NcmContentStorage* cs, const u8 id[16], const u8* nca, size_t sz) {
    NcmPlaceHolderId ph = {};
    Result rc = ncmContentStorageGeneratePlaceHolderId(cs, &ph);
    if (R_FAILED(rc)) return rc;
    NcmContentId cid = {};
    memcpy(&cid, id, 16);
    rc = ncmContentStorageCreatePlaceHolder(cs, &cid, &ph, (s64)sz);
    if (R_FAILED(rc)) return rc;

    const size_t chunk = 0x100000;
    for (size_t off = 0; off < sz; off += chunk) {
        const size_t n = (sz - off > chunk) ? chunk : (sz - off);
        rc = ncmContentStorageWritePlaceHolder(cs, &ph, off, nca + off, n);
        if (R_FAILED(rc)) {
            ncmContentStorageDeletePlaceHolder(cs, &ph);
            return rc;
        }
    }
    bool has = false;
    if (R_SUCCEEDED(ncmContentStorageHas(cs, &has, &cid)) && has)
        ncmContentStorageDelete(cs, &cid);
    rc = ncmContentStorageRegister(cs, &cid, &ph);
    if (R_FAILED(rc))
        ncmContentStorageDeletePlaceHolder(cs, &ph);
    return rc;
}

static Result ns_push_record(Service* am, u64 app_id, const NcmContentMetaKey* key, u8 storage_id) {
    struct {
        NcmContentMetaKey key;
        u8 storage;
        u8 pad[7];
    } rec = {};
    rec.key = *key;
    rec.storage = storage_id;
    const struct { u8 event; u8 pad[7]; u64 app; } in = { 3, {0}, app_id };
    return serviceDispatchIn(am, 16, in,
        .buffer_attrs = {SfBufferAttr_HipcMapAlias | SfBufferAttr_In},
        .buffers = {{&rec, sizeof(rec)}});
}

static Result ns_delete_record(Service* am, u64 app_id) {
    return serviceDispatchIn(am, 27, app_id);
}

static Result ns_invalidate_control(Service* am, u64 app_id) {
    return serviceDispatchIn(am, 404, app_id);
}

// --- Public API ---

bool homeForwarderIsInstalled(FsFileSystem* sd, u64 title_id) {
    if (!sd || !title_id) return false;
    char p[96];
    snprintf(p, sizeof(p), "/kaihen/home/%016llx.txt", (unsigned long long)title_id);
    FsFile f = {};
    if (R_FAILED(nupRawFsOpenFile(sd, p, FsOpenMode_Read, &f)))
        return false;
    serviceClose(&f.s);
    return true;
}

static bool read_game_npdm(FsFileSystem* sd, const NupEntry* entry, u8** out_buf, size_t* out_sz) {
    *out_buf = NULL;
    *out_sz = 0;
    if (entry->is_nup) {
        NupFileInfo exefs[NUP_MAX_EXEFS_FILES];
        u32 cnt = 0;
        if (!nupProbe(sd, entry->path, NULL, exefs, &cnt))
            return false;
        NupArchive nup = {};
        if (R_FAILED(nupOpenFull(&nup, sd, entry->path)))
            return false;
        bool ok = false;
        for (u32 i = 0; i < cnt; i++) {
            if (strcmp(exefs[i].name, "main.npdm") == 0 && exefs[i].size >= 0x80 && exefs[i].size <= 0x4000) {
                u8* b = (u8*)malloc((size_t)exefs[i].size);
                if (b && R_SUCCEEDED(nupReadExefs(&nup, &exefs[i], 0, b, (size_t)exefs[i].size)) &&
                    memcmp(b, "META", 4) == 0) {
                    *out_buf = b;
                    *out_sz = (size_t)exefs[i].size;
                    ok = true;
                } else {
                    free(b);
                }
                break;
            }
        }
        nupClose(&nup);
        return ok;
    }

    static const char* const sufs[2] = { "/game/exefs/main.npdm", "/exefs/main.npdm" };
    for (int i = 0; i < 2; i++) {
        char p[FS_MAX_PATH];
        snprintf(p, sizeof(p), "%s%s", entry->path, sufs[i]);
        if (sd_read_file_alloc(sd, p, out_buf, out_sz, 0x4000) &&
            *out_sz >= 0x80 && memcmp(*out_buf, "META", 4) == 0)
            return true;
        free(*out_buf);
        *out_buf = NULL;
        *out_sz = 0;
    }
    return false;
}

static void load_or_build_control_assets(FsFileSystem* sd, const NupEntry* entry,
                                         u8** out_nacp, size_t* out_nacp_sz,
                                         u8** out_icon, size_t* out_icon_sz) {
    *out_nacp = NULL; *out_nacp_sz = 0;
    *out_icon = NULL; *out_icon_sz = 0;

    if (!entry->is_nup) {
        static const char* const nacp_sufs[] = {
            "/control.nacp", "/game/control.nacp", "/control/control.nacp"
        };
        for (size_t i = 0; i < sizeof(nacp_sufs) / sizeof(nacp_sufs[0]); i++) {
            char p[FS_MAX_PATH];
            snprintf(p, sizeof(p), "%s%s", entry->path, nacp_sufs[i]);
            if (sd_read_file_alloc(sd, p, out_nacp, out_nacp_sz, 0x4000) && *out_nacp_sz == 0x4000)
                break;
            free(*out_nacp); *out_nacp = NULL; *out_nacp_sz = 0;
        }
        static const char* const icon_sufs[] = {
            "/icon_AmericanEnglish.dat", "/control/icon_AmericanEnglish.dat",
            "/icon.jpg", "/game/icon.jpg"
        };
        for (size_t i = 0; i < sizeof(icon_sufs) / sizeof(icon_sufs[0]); i++) {
            char p[FS_MAX_PATH];
            snprintf(p, sizeof(p), "%s%s", entry->path, icon_sufs[i]);
            if (sd_read_file_alloc(sd, p, out_icon, out_icon_sz, 0x40000) &&
                *out_icon_sz > 16 && (*out_icon)[0] == 0xFF && (*out_icon)[1] == 0xD8)
                break;
            free(*out_icon); *out_icon = NULL; *out_icon_sz = 0;
        }
    }

    if (!*out_nacp) {
        NacpStruct* n = (NacpStruct*)calloc(1, sizeof(NacpStruct));
        if (n) {
            NacpLanguageEntry* langs = (NacpLanguageEntry*)n;
            for (int l = 0; l < 16; l++) {
                snprintf(langs[l].name, sizeof(langs[l].name), "%s", entry->label);
                snprintf(langs[l].author, sizeof(langs[l].author), "nup-loader");
            }
            n->startup_user_account = 1;
            n->presence_group_id = entry->title_id;
            snprintf(n->display_version, sizeof(n->display_version), "1.0.0");
            n->add_on_content_base_id = entry->title_id + 0x1000ull;
            n->save_data_owner_id = entry->title_id;
            n->user_account_save_data_size = 0x1000000;
            n->user_account_save_data_journal_size = 0x1000000;
            n->logo_type = 2; // Nintendo
            *out_nacp = (u8*)n;
            *out_nacp_sz = sizeof(NacpStruct);
        }
    } else {
        // Clear BCAT fields so offline launch never blocks
        NacpStruct* n = (NacpStruct*)(*out_nacp);
        n->bcat_delivery_cache_storage_size = 0;
        memset(n->bcat_passphrase, 0, sizeof(n->bcat_passphrase));
    }

    if (!*out_icon) {
        *out_icon = (u8*)malloc(sizeof(k_fallback_icon_jpg));
        if (*out_icon) {
            memcpy(*out_icon, k_fallback_icon_jpg, sizeof(k_fallback_icon_jpg));
            *out_icon_sz = sizeof(k_fallback_icon_jpg);
        }
    }
}

typedef struct {
    NcmContentMetaKey meta_key;
    u8 prog_id[16];
    u8 ctrl_id[16];
    u8 meta_id[16];
    u8 storage_id;
    u8 pad[7];
} HomeIdsRecord;

Result homeForwarderInstall(FsFileSystem* sd, const NupEntry* entry,
                            char* out_msg, size_t out_msg_sz) {
    if (!sd || !entry || !entry->title_id || !entry->path[0]) {
        set_msg(out_msg, out_msg_sz, "HOME install: invalid entry");
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    }

    u8 header_key[32] = {};
    if (!load_header_key(sd, header_key)) {
        set_msg(out_msg, out_msg_sz, "HOME install: header_key not found in /switch/prod.keys");
        return MAKERESULT(Module_Libnx, LibnxError_NotFound);
    }

    u8* hbl_main = NULL;
    size_t hbl_main_sz = 0;
    if (!sd_read_file_alloc(sd, "/kaihen/bin/game/main", &hbl_main, &hbl_main_sz, 2 * 1024 * 1024)) {
        set_msg(out_msg, out_msg_sz, "HOME install: /kaihen/bin/game/main missing");
        return MAKERESULT(Module_Libnx, LibnxError_NotFound);
    }

    u8* npdm = NULL;
    size_t npdm_sz = 0;
    if (!read_game_npdm(sd, entry, &npdm, &npdm_sz)) {
        free(hbl_main);
        set_msg(out_msg, out_msg_sz, "HOME install: failed to read game main.npdm");
        return MAKERESULT(Module_Libnx, LibnxError_NotFound);
    }

    // Raise unsigned META sysres (+0x14) to at least 64 MiB (Sw1) / 96 MiB (Sw2) and stack >= 1 MiB
    const bool is_sw1 = ((entry->title_id >> 56) == 0x01u);
    const u32 min_sysres = is_sw1 ? 0x4000000u : 0x6000000u;
    u32 cur_sysres = 0, cur_stack = 0;
    memcpy(&cur_sysres, npdm + 0x14, 4);
    memcpy(&cur_stack, npdm + 0x1c, 4);
    if (cur_sysres < min_sysres) {
        cur_sysres = min_sysres;
        memcpy(npdm + 0x14, &cur_sysres, 4);
    }
    if (cur_stack < 0x100000u) {
        cur_stack = 0x100000u;
        memcpy(npdm + 0x1c, &cur_stack, 4);
    }

    u8 *nacp = NULL, *icon = NULL;
    size_t nacp_sz = 0, icon_sz = 0;
    load_or_build_control_assets(sd, entry, &nacp, &nacp_sz, &icon, &icon_sz);

    u8 *prog_pfs0 = NULL, *ctrl_romfs = NULL, *meta_pfs0 = NULL;
    size_t prog_pfs0_sz = 0, ctrl_romfs_sz = 0, meta_pfs0_sz = 0;
    u8 *prog_nca = NULL, *ctrl_nca = NULL, *meta_nca = NULL;
    size_t prog_nca_sz = 0, ctrl_nca_sz = 0, meta_nca_sz = 0;
    u8 prog_sha[32] = {}, ctrl_sha[32] = {}, meta_sha[32] = {};
    Result rc = MAKERESULT(Module_Libnx, LibnxError_OutOfMemory);

    const PfsFile prog_files[2] = {
        { "main", hbl_main, hbl_main_sz },
        { "main.npdm", npdm, npdm_sz },
    };
    if (!nacp || !icon ||
        !build_pfs0(prog_files, 2, &prog_pfs0, &prog_pfs0_sz) ||
        !build_pfs0_nca(entry->title_id, 0, prog_pfs0, prog_pfs0_sz, header_key,
                        &prog_nca, &prog_nca_sz, prog_sha) ||
        !build_control_romfs(nacp, nacp_sz, icon, icon_sz, &ctrl_romfs, &ctrl_romfs_sz) ||
        !build_romfs_nca(entry->title_id, 2, ctrl_romfs, ctrl_romfs_sz, header_key,
                         &ctrl_nca, &ctrl_nca_sz, ctrl_sha)) {
        set_msg(out_msg, out_msg_sz, "HOME install: NCA build failed (OOM)");
        goto cleanup;
    }

    // Build packaged CNMT (header 0x20 + ApplicationExtendedHeader 0x10 + 2 PackagedContentInfo 0x38 each + 0x20 digest)
    u8 cnmt[0x20 + 0x10 + 2 * 0x38 + 0x20] = {};
    wr64(cnmt + 0x00, entry->title_id);
    wr32(cnmt + 0x08, 0);                 // version = 0
    cnmt[0x0c] = NcmContentMetaType_Application; // 0x80
    wr16(cnmt + 0x0e, 0x10);              // extended_header_size
    wr16(cnmt + 0x10, 2);                 // content_count (Program + Control)
    wr16(cnmt + 0x12, 0);                 // content_meta_count
    // Extended header at +0x20
    wr64(cnmt + 0x20, entry->title_id | 0x800ull); // patch_id
    // Entry 0: Program at +0x30
    memcpy(cnmt + 0x30, prog_sha, 32);
    memcpy(cnmt + 0x50, prog_sha, 16);
    for (int i = 0; i < 6; i++) cnmt[0x60 + i] = (u8)((prog_nca_sz >> (8 * i)) & 0xFFu);
    cnmt[0x66] = NcmContentType_Program;
    // Entry 1: Control at +0x68
    memcpy(cnmt + 0x68, ctrl_sha, 32);
    memcpy(cnmt + 0x88, ctrl_sha, 16);
    for (int i = 0; i < 6; i++) cnmt[0x98 + i] = (u8)((ctrl_nca_sz >> (8 * i)) & 0xFFu);
    cnmt[0x9e] = NcmContentType_Control;

    char cnmt_name[64];
    snprintf(cnmt_name, sizeof(cnmt_name), "Application_%016llx.cnmt", (unsigned long long)entry->title_id);
    const PfsFile meta_files[1] = { { cnmt_name, cnmt, sizeof(cnmt) } };
    if (!build_pfs0(meta_files, 1, &meta_pfs0, &meta_pfs0_sz) ||
        !build_pfs0_nca(entry->title_id, 1, meta_pfs0, meta_pfs0_sz, header_key,
                        &meta_nca, &meta_nca_sz, meta_sha)) {
        set_msg(out_msg, out_msg_sz, "HOME install: Meta NCA build failed");
        goto cleanup;
    }

    // Ensure hosversion is populated so libounce's [2.0.0+] NCM wrappers don't return 0x4b59
    if (hosversionGet() == 0) {
        if (R_SUCCEEDED(setsysInitialize())) {
            SetSysFirmwareVersion fw = {};
            if (R_SUCCEEDED(setsysGetFirmwareVersion(&fw)))
                hosversionSet(MAKEHOSVERSION(fw.major, fw.minor, fw.micro));
            setsysExit();
        }
        if (hosversionGet() == 0)
            hosversionSet(MAKEHOSVERSION(23, 0, 1));
    }

    // Install into NCM (try SdCard first; fall back to BuiltInUser on non-Express SD cards)
    rc = ncmInitialize();
    if (R_FAILED(rc)) { set_msg(out_msg, out_msg_sz, "HOME install: ncmInit failed 0x%x", rc); goto cleanup; }
    NcmContentStorage cs = {};
    NcmContentMetaDatabase db = {};
    NcmStorageId target_storage = NcmStorageId_SdCard;
    bool ncm_opened = false;
    static const NcmStorageId k_storages[2] = { NcmStorageId_SdCard, NcmStorageId_BuiltInUser };
    for (int si = 0; si < 2; si++) {
        NcmStorageId st = k_storages[si];
        Result rc_cs = ncmOpenContentStorage(&cs, st);
        if (R_FAILED(rc_cs)) {
            (void)ncmActivateContentStorage(st);
            rc_cs = ncmOpenContentStorage(&cs, st);
        }
        if (R_FAILED(rc_cs)) {
            rc = rc_cs;
            continue;
        }
        Result rc_db = ncmOpenContentMetaDatabase(&db, st);
        if (R_FAILED(rc_db)) {
            (void)ncmActivateContentMetaDatabase(st);
            rc_db = ncmOpenContentMetaDatabase(&db, st);
        }
        if (R_SUCCEEDED(rc_db)) {
            target_storage = st;
            ncm_opened = true;
            rc = 0;
            break;
        }
        ncmContentStorageClose(&cs);
        rc = rc_db;
    }
    if (!ncm_opened) {
        ncmExit();
        set_msg(out_msg, out_msg_sz, "HOME install: open NCM (SD+User) failed 0x%x", rc);
        goto cleanup;
    }

    rc = ncm_install_nca(&cs, prog_sha, prog_nca, prog_nca_sz);
    if (R_SUCCEEDED(rc)) rc = ncm_install_nca(&cs, ctrl_sha, ctrl_nca, ctrl_nca_sz);
    if (R_SUCCEEDED(rc)) rc = ncm_install_nca(&cs, meta_sha, meta_nca, meta_nca_sz);

    NcmContentMetaKey mkey = {};
    mkey.id = entry->title_id;
    mkey.version = 0;
    mkey.type = NcmContentMetaType_Application;
    mkey.install_type = NcmContentInstallType_Full;

    if (R_SUCCEEDED(rc)) {
        // NCM database record: NcmContentMetaHeader (8) + AppExtHdr (16) + 3 * NcmContentInfo (24) = 96 bytes
        u8 dbrec[8 + 16 + 3 * 24] = {};
        wr16(dbrec + 0, 16); // extended_header_size
        wr16(dbrec + 2, 3);  // content_count (Meta + Program + Control)
        wr64(dbrec + 8, entry->title_id | 0x800ull);
        // ContentInfo[0]: Meta
        memcpy(dbrec + 24, meta_sha, 16);
        for (int i = 0; i < 6; i++) dbrec[24 + 16 + i] = (u8)((meta_nca_sz >> (8 * i)) & 0xFFu);
        dbrec[24 + 22] = NcmContentType_Meta;
        // ContentInfo[1]: Program
        memcpy(dbrec + 48, prog_sha, 16);
        for (int i = 0; i < 6; i++) dbrec[48 + 16 + i] = (u8)((prog_nca_sz >> (8 * i)) & 0xFFu);
        dbrec[48 + 22] = NcmContentType_Program;
        // ContentInfo[2]: Control
        memcpy(dbrec + 72, ctrl_sha, 16);
        for (int i = 0; i < 6; i++) dbrec[72 + 16 + i] = (u8)((ctrl_nca_sz >> (8 * i)) & 0xFFu);
        dbrec[72 + 22] = NcmContentType_Control;

        rc = ncmContentMetaDatabaseSet(&db, &mkey, dbrec, sizeof(dbrec));
        if (R_SUCCEEDED(rc))
            rc = ncmContentMetaDatabaseCommit(&db);
    }
    ncmContentMetaDatabaseClose(&db);
    ncmContentStorageClose(&cs);
    ncmExit();

    if (R_FAILED(rc)) {
        set_msg(out_msg, out_msg_sz, "HOME install: NCM register failed 0x%x", rc);
        goto cleanup;
    }

    Result ctl_rc = 0;
    rc = nsInitialize();
    if (R_SUCCEEDED(rc)) {
        Service am = {};
        rc = nsGetApplicationManagerInterface(&am);
        if (R_SUCCEEDED(rc)) {
            rc = ns_push_record(&am, entry->title_id, &mkey, (u8)target_storage);
            if (R_SUCCEEDED(rc)) {
                ns_invalidate_control(&am, entry->title_id);
                NsApplicationControlData* cd = (NsApplicationControlData*)malloc(sizeof(NsApplicationControlData));
                if (cd) {
                    u64 csz = 0;
                    ctl_rc = nsGetApplicationControlData(NsApplicationControlSource_Storage, entry->title_id, cd, sizeof(*cd), &csz);
                    free(cd);
                }
            }
            serviceClose(&am);
        }
        nsExit();
    }
    if (R_FAILED(rc)) {
        set_msg(out_msg, out_msg_sz, "HOME install: NS PushApplicationRecord failed 0x%x", rc);
        goto cleanup;
    }

    // Record /kaihen/home/<tid>.txt (game path) and .ids (for clean uninstall)
    nupRawFsCreateDir(sd, "/kaihen");
    nupRawFsCreateDir(sd, "/kaihen/home");
    char tpath[96], ipath[96];
    snprintf(tpath, sizeof(tpath), "/kaihen/home/%016llx.txt", (unsigned long long)entry->title_id);
    snprintf(ipath, sizeof(ipath), "/kaihen/home/%016llx.ids", (unsigned long long)entry->title_id);
    HomeIdsRecord ids = {};
    ids.meta_key = mkey;
    memcpy(ids.prog_id, prog_sha, 16);
    memcpy(ids.ctrl_id, ctrl_sha, 16);
    memcpy(ids.meta_id, meta_sha, 16);
    ids.storage_id = (u8)target_storage;
    sd_write_file(sd, tpath, entry->path, strlen(entry->path));
    sd_write_file(sd, ipath, &ids, sizeof(ids));

    set_msg(out_msg, out_msg_sz, "Added to HOME (%s, ctl=0x%x): %s",
            target_storage == NcmStorageId_SdCard ? "SD" : "Internal",
            ctl_rc, entry->label);
    rc = 0;

cleanup:
    free(meta_nca);
    free(ctrl_nca);
    free(prog_nca);
    free(meta_pfs0);
    free(ctrl_romfs);
    free(prog_pfs0);
    free(icon);
    free(nacp);
    free(npdm);
    free(hbl_main);
    return rc;
}

Result homeForwarderRemove(FsFileSystem* sd, u64 title_id,
                           char* out_msg, size_t out_msg_sz) {
    if (!sd || !title_id || !homeForwarderIsInstalled(sd, title_id)) {
        set_msg(out_msg, out_msg_sz, "HOME remove: not a nup-loader forwarder");
        return MAKERESULT(Module_Libnx, LibnxError_NotFound);
    }

    char tpath[96], ipath[96];
    snprintf(tpath, sizeof(tpath), "/kaihen/home/%016llx.txt", (unsigned long long)title_id);
    snprintf(ipath, sizeof(ipath), "/kaihen/home/%016llx.ids", (unsigned long long)title_id);

    u8* idbuf = NULL;
    size_t idsz = 0;
    const bool have_ids = sd_read_file_alloc(sd, ipath, &idbuf, &idsz, sizeof(HomeIdsRecord)) &&
                          idsz == sizeof(HomeIdsRecord);

    Result rc = nsInitialize();
    if (R_SUCCEEDED(rc)) {
        Service am = {};
        rc = nsGetApplicationManagerInterface(&am);
        if (R_SUCCEEDED(rc)) {
            rc = ns_delete_record(&am, title_id);
            ns_invalidate_control(&am, title_id);
            serviceClose(&am);
        }
        nsExit();
    }

    if (have_ids && R_SUCCEEDED(ncmInitialize())) {
        const HomeIdsRecord* ids = (const HomeIdsRecord*)idbuf;
        const NcmStorageId st = ids->storage_id ? (NcmStorageId)ids->storage_id : NcmStorageId_SdCard;
        NcmContentStorage cs = {};
        NcmContentMetaDatabase db = {};
        if (R_SUCCEEDED(ncmOpenContentMetaDatabase(&db, st))) {
            bool has = false;
            if (R_SUCCEEDED(ncmContentMetaDatabaseHas(&db, &has, &ids->meta_key)) && has) {
                ncmContentMetaDatabaseRemove(&db, &ids->meta_key);
                ncmContentMetaDatabaseCommit(&db);
            }
            ncmContentMetaDatabaseClose(&db);
        }
        if (R_SUCCEEDED(ncmOpenContentStorage(&cs, st))) {
            const u8* cids[3] = { ids->prog_id, ids->ctrl_id, ids->meta_id };
            for (int i = 0; i < 3; i++) {
                NcmContentId cid = {};
                memcpy(&cid, cids[i], 16);
                bool has = false;
                if (R_SUCCEEDED(ncmContentStorageHas(&cs, &has, &cid)) && has)
                    ncmContentStorageDelete(&cs, &cid);
            }
            ncmContentStorageClose(&cs);
        }
        ncmExit();
    }
    free(idbuf);

    nupRawFsDeleteFile(sd, tpath);
    nupRawFsDeleteFile(sd, ipath);
    nupRawFsCommit(sd);

    set_msg(out_msg, out_msg_sz, "Removed from HOME: %016llx (rc=0x%x)", (unsigned long long)title_id, rc);
    return rc;
}

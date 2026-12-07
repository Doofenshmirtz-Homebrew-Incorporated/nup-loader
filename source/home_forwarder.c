// SPDX-License-Identifier: MIT
#include "home_forwarder.h"
#include "home_forwarder_pkg.h"
#include "home_fallback_icon.h"
#include "log.h"
#include "nup.h"
#include "nupvfs_proto.h"

#include <ctype.h>
#include <setjmp.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <jpeglib.h>
#include <png.h>
#include <kaihen.h>
#include <switch/crypto/aes_xts.h>
#include <switch/crypto/sha256.h>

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

// --- NCA3 encryption helper ---

static void encrypt_nca_header(u8 hdr[0xC00], const u8 header_key[32]) {
    Aes128XtsContext xts;
    aes128XtsContextCreate(&xts, header_key, header_key + 16, true);
    for (u64 s = 0; s < 6; s++) {
        aes128XtsContextResetSector(&xts, s, true);
        aes128XtsEncrypt(&xts, hdr + s * 0x200, hdr + s * 0x200, 0x200);
    }
}

static bool build_encrypted_nca(u64 title_id, u8 content_type,
                                const HomeFwdNcaSection* sections, u32 section_count,
                                const u8 header_key[32],
                                const u8* donor_code_info,
                                u8** out_nca, size_t* out_sz,
                                u8 out_sha256[32],
                                u8 out_hdr_hash[32]) {
    if (!homeFwdBuildPlainNca(title_id, content_type, sections, section_count,
                              donor_code_info, out_nca, out_sz, out_hdr_hash))
        return false;
    encrypt_nca_header(*out_nca, header_key);
    sha256CalculateHash(out_sha256, *out_nca, *out_sz);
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

static Result probe_open_code_fs(u64 title_id, u8 storage_id, u8* out_has_data) {
    if (out_has_data) *out_has_data = 0xFF;
    Service ldr = {};
    bool owned = false;
    Handle h = smGetServiceOverride(smEncodeName("fsp-ldr"));
    if (h != INVALID_HANDLE) {
        serviceCreate(&ldr, h);
        ldr.own_handle = 0;
    } else {
        Service ro = {}, hen = {};
        Result rc = kaihenGetRoSession(&ro);
        if (R_SUCCEEDED(rc)) rc = kaihenOpenHomebrewSession(&ro, &hen);
        if (R_FAILED(rc)) return rc;
        h = INVALID_HANDLE;
        rc = serviceDispatch(&hen, 23, // GetLoaderRoot
            .out_handle_attrs = {SfOutHandleAttr_HipcCopy},
            .out_handles = &h);
        serviceClose(&hen);
        if (R_FAILED(rc)) return rc;
        serviceCreate(&ldr, h);
        owned = true;
    }
    // Our forwarder NCAs are Switch 1-format NCA3s (ContentAttributes = 0).
    const struct {
        u8 attributes;
        u8 storage_id;
        u8 pad[6];
        u64 program_id;
    } in = { 0, storage_id, {0}, title_id };
    u8 code_info[0x1a4] = {};
    FsFileSystem code = {};
    Result rc = serviceDispatchIn(&ldr, 0, in,
        .buffer_attrs = {SfBufferAttr_HipcMapAlias | SfBufferAttr_Out},
        .buffers = {{code_info, sizeof(code_info)}},
        .out_num_objects = 1,
        .out_objects = &code.s);
    if (R_SUCCEEDED(rc)) {
        if (out_has_data) *out_has_data = code_info[0x1a0];
        fsFsClose(&code);
    }
    if (owned) serviceClose(&ldr);
    return rc;
}

static bool donor_matches_target(const u8* npdm, size_t npdm_sz, u64 target_tid, u32 want_bits) {
    HomeFwdNpdmInfo info;
    if (!homeFwdInspectNpdm(npdm, npdm_sz, &info))
        return false;
    return info.key_bits == want_bits &&
           target_tid != info.host_pid &&
           target_tid >= info.pid_min &&
           target_tid <= info.pid_max;
}

// Captures a matching donor's complete Nintendo-signed main.npdm and CodeVerificationData (0x1a4).
// 1) Tries the currently running donor process via fsp-ldr OpenCodeFileSystem.
// 2) Falls back to SeedSwap's cached host folders (/switch/seedswap/hosts/<tid>/main.npdm + codeinfo.bin).
static bool capture_matching_donor(FsFileSystem* sd, u64 target_tid,
                                   u8 out_code_info[0x1a4],
                                   u8** out_donor_npdm, size_t* out_donor_npdm_sz) {
    memset(out_code_info, 0, 0x1a4);
    *out_donor_npdm = NULL;
    *out_donor_npdm_sz = 0;

    const bool want_sw2 = ((target_tid >> 56) == 0x04u);
    const u32 want_bits = want_sw2 ? 3072u : 2048u;

    // 1. Try currently running donor process
    u64 donor_pid = 0;
    if (R_SUCCEEDED(svcGetInfo(&donor_pid, InfoType_ProgramId, CUR_PROCESS_HANDLE, 0)) &&
        donor_pid && donor_pid != target_tid &&
        ((donor_pid >> 56) == (want_sw2 ? 0x04u : 0x01u))) {
        Service ldr = {};
        bool owned = false;
        Handle h = smGetServiceOverride(smEncodeName("fsp-ldr"));
        if (h != INVALID_HANDLE) {
            serviceCreate(&ldr, h);
            ldr.own_handle = 0;
        } else {
            Service ro = {}, hen = {};
            Result rc = kaihenGetRoSession(&ro);
            if (R_SUCCEEDED(rc)) rc = kaihenOpenHomebrewSession(&ro, &hen);
            if (R_SUCCEEDED(rc)) {
                h = INVALID_HANDLE;
                rc = serviceDispatch(&hen, 23,
                    .out_handle_attrs = {SfOutHandleAttr_HipcCopy},
                    .out_handles = &h);
                serviceClose(&hen);
                if (R_SUCCEEDED(rc)) {
                    serviceCreate(&ldr, h);
                    owned = true;
                }
            }
        }
        if (serviceIsActive(&ldr)) {
            static const u8 k_storages[3] = {
                (u8)NcmStorageId_SdCard, (u8)NcmStorageId_BuiltInUser, (u8)NcmStorageId_GameCard
            };
            bool ok = false;
            for (int i = 0; i < 3 && !ok; i++) {
                const struct {
                    u8 attributes;
                    u8 storage_id;
                    u8 pad[6];
                    u64 program_id;
                } in = { (u8)(want_sw2 ? 1 : 0), k_storages[i], {0}, donor_pid };
                u8 ci[0x1a4] = {};
                FsFileSystem code = {};
                Result rc = serviceDispatchIn(&ldr, 0, in,
                    .buffer_attrs = {SfBufferAttr_HipcMapAlias | SfBufferAttr_Out},
                    .buffers = {{ci, sizeof(ci)}},
                    .out_num_objects = 1,
                    .out_objects = &code.s);
                if (R_FAILED(rc)) continue;
                if (ci[0x1a0] != 0) {
                    FsFile f = {};
                    if (R_SUCCEEDED(fsFsOpenFile(&code, "/main.npdm", FsOpenMode_Read, &f))) {
                        s64 fsz = 0;
                        if (R_SUCCEEDED(fsFileGetSize(&f, &fsz)) &&
                            fsz >= 0x80 && fsz <= (s64)HOME_FWD_MAX_NPDM_SIZE) {
                            u8* buf = (u8*)malloc((size_t)fsz);
                            u64 got = 0;
                            if (buf && R_SUCCEEDED(fsFileRead(&f, 0, buf, (u64)fsz, FsReadOption_None, &got)) &&
                                got == (u64)fsz && donor_matches_target(buf, (size_t)fsz, target_tid, want_bits)) {
                                memcpy(out_code_info, ci, sizeof(ci));
                                *out_donor_npdm = buf;
                                *out_donor_npdm_sz = (size_t)fsz;
                                buf = NULL;
                                ok = true;
                            }
                            free(buf);
                        }
                        fsFileClose(&f);
                    }
                }
                fsFsClose(&code);
            }
            if (owned) serviceClose(&ldr);
            if (ok) return true;
        }
    }

    // 2. Fallback: scan SeedSwap cached host folders on SD
    static const char* const host_roots[] = {
        "/switch/seedswap/hosts",
        "/seedswap/hosts",
    };
    for (size_t r = 0; r < sizeof(host_roots) / sizeof(host_roots[0]); r++) {
        FsDir dir = {};
        if (R_FAILED(nupRawFsOpenDir(sd, host_roots[r], FsDirOpenMode_ReadDirs, &dir)))
            continue;
        FsDirectoryEntry ent;
        s64 total = 0;
        bool ok = false;
        while (!ok && R_SUCCEEDED(fsDirRead(&dir, &total, 1, &ent)) && total == 1) {
            if (ent.type != FsDirEntryType_Dir || strlen(ent.name) != 16)
                continue;
            const u64 hid = strtoull(ent.name, NULL, 16);
            if ((hid >> 56) != (want_sw2 ? 0x04u : 0x01u) || hid == target_tid)
                continue;
            char npdm_path[FS_MAX_PATH], ci_path[FS_MAX_PATH];
            snprintf(npdm_path, sizeof(npdm_path), "%s/%s/main.npdm", host_roots[r], ent.name);
            snprintf(ci_path, sizeof(ci_path), "%s/%s/codeinfo.bin", host_roots[r], ent.name);
            u8 *nbuf = NULL, *cbuf = NULL;
            size_t nsz = 0, csz = 0;
            if (sd_read_file_alloc(sd, npdm_path, &nbuf, &nsz, HOME_FWD_MAX_NPDM_SIZE) &&
                sd_read_file_alloc(sd, ci_path, &cbuf, &csz, 0x1a4) &&
                csz == 0x1a4 && cbuf[0x1a0] != 0 &&
                donor_matches_target(nbuf, nsz, target_tid, want_bits)) {
                memcpy(out_code_info, cbuf, 0x1a4);
                *out_donor_npdm = nbuf;
                *out_donor_npdm_sz = nsz;
                nbuf = NULL;
                ok = true;
            }
            free(nbuf);
            free(cbuf);
        }
        fsDirClose(&dir);
        if (ok) return true;
    }

    return false;
}

static bool sd_file_exists(FsFileSystem* sd, const char* path) {
    FsFile f = {};
    if (R_FAILED(nupRawFsOpenFile(sd, path, FsOpenMode_Read, &f)))
        return false;
    serviceClose(&f.s);
    return true;
}

static const char* find_nup_loader_nro_path(FsFileSystem* sd) {
    static const char* const candidates[] = {
        "/switch/nup-loader/nup-loader.nro",
        "/switch/nup-loader.nro",
        "/kaihen/programs/nup-loader.nro",
        "/nup-loader.nro",
    };
    for (size_t i = 0; i < sizeof(candidates) / sizeof(candidates[0]); i++) {
        if (sd_file_exists(sd, candidates[i]))
            return candidates[i];
    }
    return candidates[0];
}

// Loads a SW2FWD01 universal loader_main if present on SD, else falls back to /kaihen/bin/game/main.
static bool load_forwarder_main(FsFileSystem* sd, const NupEntry* entry,
                                u8** out_main, size_t* out_sz,
                                bool* out_used_universal) {
    *out_main = NULL;
    *out_sz = 0;
    if (out_used_universal) *out_used_universal = false;

    static const char* const loader_paths[] = {
        "/kaihen/bin/game/loader_main",
        "/switch/nup-loader/loader_main",
        "/switch/sw2-nro-forwarder/loader_main",
        "/kaihen/bin/game/main",
    };
    u8* raw = NULL;
    size_t raw_sz = 0;
    for (size_t i = 0; i < sizeof(loader_paths) / sizeof(loader_paths[0]); i++) {
        if (sd_read_file_alloc(sd, loader_paths[i], &raw, &raw_sz, 4 * 1024 * 1024))
            break;
    }
    if (!raw) return false;

    char target_nro[256];
    char target_argv[HOME_FWD_ARGV_CAP];
    snprintf(target_nro, sizeof(target_nro), "sdmc:%s", find_nup_loader_nro_path(sd));
    snprintf(target_argv, sizeof(target_argv), "\"%s\" \"%s\"", target_nro, entry->path);

    const bool ok = homeFwdPatchNso(raw, raw_sz, target_nro, target_argv, false,
                                    out_main, out_sz, out_used_universal);
    free(raw);
    return ok;
}

// --- Public API ---

bool homeForwarderIsInstalled(FsFileSystem* sd, u64 title_id) {
    if (!sd || !title_id) return false;
    char p[96];
    snprintf(p, sizeof(p), "/kaihen/home/%016llx.txt", (unsigned long long)title_id);
    return sd_file_exists(sd, p);
}

// --- Icon decode / resize / baseline JPEG encode (256x256 for Switch HOME) ---

typedef struct {
    struct jpeg_error_mgr pub;
    jmp_buf env;
} JpgErrMgr;

static void jpg_error_exit(j_common_ptr cinfo) {
    JpgErrMgr* err = (JpgErrMgr*)cinfo->err;
    longjmp(err->env, 1);
}

typedef struct {
    const u8* data;
    size_t size;
    size_t pos;
} PngMemReader;

static void png_mem_read(png_structp png, png_bytep out, png_size_t len) {
    PngMemReader* r = (PngMemReader*)png_get_io_ptr(png);
    if (!r || r->pos + len > r->size) {
        png_error(png, "EOF");
        return;
    }
    memcpy(out, r->data + r->pos, len);
    r->pos += len;
}

static bool decode_png_rgb(const u8* data, size_t sz, u8** out_rgb, u32* out_w, u32* out_h) {
    *out_rgb = NULL; *out_w = 0; *out_h = 0;
    if (sz < 8 || png_sig_cmp(data, 0, 8) != 0)
        return false;

    png_structp png = png_create_read_struct(PNG_LIBPNG_VER_STRING, NULL, NULL, NULL);
    if (!png) return false;
    png_infop info = png_create_info_struct(png);
    if (!info) {
        png_destroy_read_struct(&png, NULL, NULL);
        return false;
    }

    u8* volatile rgb = NULL;
    png_bytep* volatile rows = NULL;
    if (setjmp(png_jmpbuf(png))) {
        free(rows);
        free(rgb);
        png_destroy_read_struct(&png, &info, NULL);
        return false;
    }

    PngMemReader reader = { data, sz, 0 };
    png_set_read_fn(png, &reader, png_mem_read);
    png_read_info(png, info);

    const png_uint_32 w = png_get_image_width(png, info);
    const png_uint_32 h = png_get_image_height(png, info);
    const int color_type = png_get_color_type(png, info);
    const int bit_depth = png_get_bit_depth(png, info);
    if (w == 0 || h == 0 || w > 4096 || h > 4096) {
        png_destroy_read_struct(&png, &info, NULL);
        return false;
    }

    if (bit_depth == 16)
        png_set_strip_16(png);
    if (color_type == PNG_COLOR_TYPE_PALETTE)
        png_set_palette_to_rgb(png);
    if (color_type == PNG_COLOR_TYPE_GRAY && bit_depth < 8)
        png_set_expand_gray_1_2_4_to_8(png);
    if (png_get_valid(png, info, PNG_INFO_tRNS))
        png_set_tRNS_to_alpha(png);
    if (color_type == PNG_COLOR_TYPE_GRAY || color_type == PNG_COLOR_TYPE_GRAY_ALPHA)
        png_set_gray_to_rgb(png);

    png_color_16 bg = { 0, 0, 0, 0, 0 };
    png_set_background(png, &bg, PNG_BACKGROUND_GAMMA_SCREEN, 0, 1.0);
    png_set_strip_alpha(png);
    png_read_update_info(png, info);

    const size_t rowbytes = png_get_rowbytes(png, info);
    if (rowbytes != (size_t)w * 3) {
        png_destroy_read_struct(&png, &info, NULL);
        return false;
    }

    rgb = (u8*)malloc((size_t)w * (size_t)h * 3);
    rows = (png_bytep*)malloc((size_t)h * sizeof(png_bytep));
    if (!rgb || !rows) {
        free(rows);
        free(rgb);
        png_destroy_read_struct(&png, &info, NULL);
        return false;
    }
    for (png_uint_32 y = 0; y < h; y++)
        rows[y] = rgb + (size_t)y * rowbytes;

    png_read_image(png, rows);
    png_read_end(png, NULL);
    free(rows);
    png_destroy_read_struct(&png, &info, NULL);

    *out_rgb = rgb;
    *out_w = (u32)w;
    *out_h = (u32)h;
    return true;
}

static bool decode_jpeg_rgb(const u8* data, size_t sz, u8** out_rgb, u32* out_w, u32* out_h,
                            bool* out_passthrough_ok) {
    *out_rgb = NULL; *out_w = 0; *out_h = 0;
    if (out_passthrough_ok) *out_passthrough_ok = false;
    if (sz < 4 || data[0] != 0xFF || data[1] != 0xD8)
        return false;

    struct jpeg_decompress_struct cinfo;
    JpgErrMgr jerr;
    cinfo.err = jpeg_std_error(&jerr.pub);
    jerr.pub.error_exit = jpg_error_exit;

    u8* volatile rgb = NULL;
    if (setjmp(jerr.env)) {
        free(rgb);
        jpeg_destroy_decompress(&cinfo);
        return false;
    }

    jpeg_create_decompress(&cinfo);
    jpeg_mem_src(&cinfo, (const unsigned char*)data, (unsigned long)sz);
    if (jpeg_read_header(&cinfo, TRUE) != JPEG_HEADER_OK) {
        jpeg_destroy_decompress(&cinfo);
        return false;
    }

    if (out_passthrough_ok &&
        cinfo.image_width == 256 && cinfo.image_height == 256 &&
        !cinfo.progressive_mode && cinfo.jpeg_color_space == JCS_YCbCr &&
        sz <= 0x20000) {
        *out_passthrough_ok = true;
        jpeg_destroy_decompress(&cinfo);
        return true;
    }

    if (cinfo.image_width == 0 || cinfo.image_height == 0 ||
        cinfo.image_width > 4096 || cinfo.image_height > 4096) {
        jpeg_destroy_decompress(&cinfo);
        return false;
    }

    cinfo.out_color_space = JCS_RGB;
    jpeg_start_decompress(&cinfo);

    const u32 w = cinfo.output_width;
    const u32 h = cinfo.output_height;
    const size_t stride = (size_t)w * 3;
    rgb = (u8*)malloc(stride * (size_t)h);
    if (!rgb) {
        jpeg_destroy_decompress(&cinfo);
        return false;
    }

    while (cinfo.output_scanline < h) {
        JSAMPROW row = rgb + (size_t)cinfo.output_scanline * stride;
        jpeg_read_scanlines(&cinfo, &row, 1);
    }

    jpeg_finish_decompress(&cinfo);
    jpeg_destroy_decompress(&cinfo);

    *out_rgb = rgb;
    *out_w = w;
    *out_h = h;
    return true;
}

static u8* resize_rgb_bilinear(const u8* src, u32 sw, u32 sh, u32 dw, u32 dh) {
    u8* dst = (u8*)malloc((size_t)dw * (size_t)dh * 3);
    if (!dst) return NULL;

    for (u32 y = 0; y < dh; y++) {
        const float gy = ((float)y + 0.5f) * (float)sh / (float)dh - 0.5f;
        const int y0 = gy < 0.0f ? 0 : (int)gy;
        const int y1 = (y0 + 1 < (int)sh) ? (y0 + 1) : ((int)sh - 1);
        const float fy = gy < 0.0f ? 0.0f : (gy - (float)y0);

        for (u32 x = 0; x < dw; x++) {
            const float gx = ((float)x + 0.5f) * (float)sw / (float)dw - 0.5f;
            const int x0 = gx < 0.0f ? 0 : (int)gx;
            const int x1 = (x0 + 1 < (int)sw) ? (x0 + 1) : ((int)sw - 1);
            const float fx = gx < 0.0f ? 0.0f : (gx - (float)x0);

            const u8* p00 = src + ((size_t)y0 * sw + (size_t)x0) * 3;
            const u8* p10 = src + ((size_t)y0 * sw + (size_t)x1) * 3;
            const u8* p01 = src + ((size_t)y1 * sw + (size_t)x0) * 3;
            const u8* p11 = src + ((size_t)y1 * sw + (size_t)x1) * 3;
            u8* out = dst + ((size_t)y * dw + (size_t)x) * 3;

            for (int c = 0; c < 3; c++) {
                const float top = p00[c] + (p10[c] - p00[c]) * fx;
                const float bot = p01[c] + (p11[c] - p01[c]) * fx;
                int v = (int)(top + (bot - top) * fy + 0.5f);
                if (v < 0) v = 0;
                if (v > 255) v = 255;
                out[c] = (u8)v;
            }
        }
    }
    return dst;
}

static bool encode_baseline_jpeg_256(const u8* rgb256, int quality, u8** out_jpg, size_t* out_sz) {
    *out_jpg = NULL; *out_sz = 0;
    struct jpeg_compress_struct cinfo;
    JpgErrMgr jerr;
    cinfo.err = jpeg_std_error(&jerr.pub);
    jerr.pub.error_exit = jpg_error_exit;

    unsigned char* volatile mem = NULL;
    unsigned long mem_sz = 0;
    if (setjmp(jerr.env)) {
        free(mem);
        jpeg_destroy_compress(&cinfo);
        return false;
    }

    jpeg_create_compress(&cinfo);
    jpeg_mem_dest(&cinfo, (unsigned char**)&mem, &mem_sz);

    cinfo.image_width = 256;
    cinfo.image_height = 256;
    cinfo.input_components = 3;
    cinfo.in_color_space = JCS_RGB;
    jpeg_set_defaults(&cinfo);
    jpeg_set_quality(&cinfo, quality, TRUE);
    jpeg_start_compress(&cinfo, TRUE);

    const size_t stride = 256 * 3;
    while (cinfo.next_scanline < 256) {
        JSAMPROW row = (JSAMPROW)(rgb256 + (size_t)cinfo.next_scanline * stride);
        jpeg_write_scanlines(&cinfo, &row, 1);
    }

    jpeg_finish_compress(&cinfo);
    jpeg_destroy_compress(&cinfo);

    if (!mem || mem_sz <= 16) {
        free(mem);
        return false;
    }
    *out_jpg = mem;
    *out_sz = (size_t)mem_sz;
    return true;
}

static bool convert_image_to_switch_icon(const u8* data, size_t sz, u8** out_jpg, size_t* out_sz) {
    *out_jpg = NULL; *out_sz = 0;
    if (!data || sz < 8) return false;

    u8* rgb = NULL;
    u32 w = 0, h = 0;
    bool passthrough = false;

    if (data[0] == 0xFF && data[1] == 0xD8) {
        if (!decode_jpeg_rgb(data, sz, &rgb, &w, &h, &passthrough))
            return false;
        if (passthrough) {
            u8* copy = (u8*)malloc(sz);
            if (!copy) return false;
            memcpy(copy, data, sz);
            *out_jpg = copy;
            *out_sz = sz;
            return true;
        }
    } else if (png_sig_cmp(data, 0, 8) == 0) {
        if (!decode_png_rgb(data, sz, &rgb, &w, &h))
            return false;
    } else {
        return false;
    }

    u8* rgb256 = rgb;
    if (w != 256 || h != 256) {
        rgb256 = resize_rgb_bilinear(rgb, w, h, 256, 256);
        free(rgb);
        if (!rgb256) return false;
    }

    bool ok = encode_baseline_jpeg_256(rgb256, 85, out_jpg, out_sz);
    if (ok && *out_sz > 0x20000) {
        free(*out_jpg); *out_jpg = NULL; *out_sz = 0;
        ok = encode_baseline_jpeg_256(rgb256, 70, out_jpg, out_sz);
    }
    free(rgb256);
    if (!ok || *out_sz > 0x20000) {
        free(*out_jpg); *out_jpg = NULL; *out_sz = 0;
        return false;
    }
    return true;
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
            "/game/control/icon_AmericanEnglish.dat",
            "/icon.jpg", "/icon.jpeg", "/icon.png",
            "/game/icon.jpg", "/game/icon.jpeg", "/game/icon.png",
            "/logo.jpeg", "/logo.jpg", "/logo.png",
            "/game/logo.jpeg", "/game/logo.jpg", "/game/logo.png"
        };
        for (size_t i = 0; i < sizeof(icon_sufs) / sizeof(icon_sufs[0]); i++) {
            char p[FS_MAX_PATH];
            snprintf(p, sizeof(p), "%s%s", entry->path, icon_sufs[i]);
            u8* raw = NULL;
            size_t raw_sz = 0;
            if (!sd_read_file_alloc(sd, p, &raw, &raw_sz, 4 * 1024 * 1024))
                continue;
            // Skip auto-generated fallback icon.jpg so user-added logo.png/logo.jpeg overrides it
            if (raw_sz == sizeof(k_fallback_icon_jpg) &&
                memcmp(raw, k_fallback_icon_jpg, raw_sz) == 0) {
                free(raw);
                continue;
            }
            const bool ok = convert_image_to_switch_icon(raw, raw_sz, out_icon, out_icon_sz);
            free(raw);
            if (ok) {
                nupLogf("[home] icon loaded from %s (%zu bytes)\n", p, *out_icon_sz);
                break;
            }
        }
    }

    if (!*out_nacp) {
        *out_nacp = (u8*)calloc(1, 0x4000);
        if (*out_nacp) {
            *out_nacp_sz = 0x4000;
            homeFwdFinalizeNacp(*out_nacp, entry->title_id, entry->label, "nup-loader");
            // Auto-create missing control.nacp in RAW dump folder for future launches/HBMenu
            if (!entry->is_nup) {
                char p[FS_MAX_PATH];
                snprintf(p, sizeof(p), "%s/control.nacp", entry->path);
                sd_write_file(sd, p, *out_nacp, *out_nacp_sz);
            }
        }
    } else {
        homeFwdFinalizeNacp(*out_nacp, entry->title_id, entry->label, "nup-loader");
    }

    if (!*out_icon) {
        *out_icon = (u8*)malloc(sizeof(k_fallback_icon_jpg));
        if (*out_icon) {
            memcpy(*out_icon, k_fallback_icon_jpg, sizeof(k_fallback_icon_jpg));
            *out_icon_sz = sizeof(k_fallback_icon_jpg);
            if (!entry->is_nup) {
                char p[FS_MAX_PATH];
                snprintf(p, sizeof(p), "%s/icon.jpg", entry->path);
                sd_write_file(sd, p, *out_icon, *out_icon_sz);
            }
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

static void donate_fs_process_to_nupvfs(void) {
    Service ro = {}, hen = {}, vfs = {};
    Handle fs_proc = INVALID_HANDLE;
    if (R_SUCCEEDED(kaihenGetRoSession(&ro)) &&
        R_SUCCEEDED(kaihenOpenHomebrewSession(&ro, &hen))) {
        if (R_SUCCEEDED(serviceDispatch(&hen, HEN_CMD_GET_FS_PROCESS,
                .out_handle_attrs = { SfOutHandleAttr_HipcCopy },
                .out_handles = &fs_proc)) && fs_proc != INVALID_HANDLE) {
            HenPluginName pname = {};
            snprintf(pname.name, sizeof(pname.name), "%s", NUPVFS_PLUGIN_NAME);
            if (R_SUCCEEDED(henOpenPlugin(&hen, &pname, &vfs))) {
                u32 active = 0;
                serviceDispatchOut(&vfs, NupVfsCmd_GiveFsProcess, active,
                    .in_num_handles = 1,
                    .in_handles = { fs_proc });
                serviceClose(&vfs);
            }
            svcCloseHandle(fs_proc);
        }
        serviceClose(&hen);
    }
}

Result homeForwarderInstall(FsFileSystem* sd, const NupEntry* entry,
                            char* out_msg, size_t out_msg_sz) {
    if (!sd || !entry || !entry->title_id || !entry->path[0]) {
        set_msg(out_msg, out_msg_sz, "HOME install: invalid entry");
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    }

    // Ensure nupvfs.nso has FS's process handle so HOME NCA sigpatches activate
    // without nupvfs calling back into RO->HEN (avoids RO<->HEN deadlock).
    donate_fs_process_to_nupvfs();

    u8 header_key[32] = {};
    if (!load_header_key(sd, header_key)) {
        set_msg(out_msg, out_msg_sz, "HOME install: header_key not found in /switch/prod.keys");
        return MAKERESULT(Module_Libnx, LibnxError_NotFound);
    }

    u8* hbl_main = NULL;
    size_t hbl_main_sz = 0;
    bool used_universal = false;
    if (!load_forwarder_main(sd, entry, &hbl_main, &hbl_main_sz, &used_universal)) {
        set_msg(out_msg, out_msg_sz, "HOME install: loader_main and /kaihen/bin/game/main missing");
        return MAKERESULT(Module_Libnx, LibnxError_NotFound);
    }

    // Capture a matching donor's Nintendo-signed main.npdm + CodeVerificationData (0x1a4)
    // and patch only ACI0.program_id so ACID/ACI0 permissions and RSA Sig2 match Loader.
    u8 donor_code_info[0x1a4] = {};
    u8* donor_npdm = NULL;
    size_t donor_npdm_sz = 0;
    if (!capture_matching_donor(sd, entry->title_id, donor_code_info, &donor_npdm, &donor_npdm_sz)) {
        free(hbl_main);
        const bool is_sw2 = ((entry->title_id >> 56) == 0x04u);
        set_msg(out_msg, out_msg_sz,
                is_sw2 ? "HOME install: need Switch 2 (04...) donor (launch hbmenu from a Sw2 title or add SeedSwap host)"
                       : "HOME install: need Switch 1 (01...) donor (launch hbmenu from a Sw1 title or add SeedSwap host)");
        return MAKERESULT(Module_Libnx, LibnxError_NotFound);
    }

    const bool is_sw1 = ((entry->title_id >> 56) == 0x01u);
    const u32 min_sysres = is_sw1 ? 0x4000000u : 0x6000000u;
    u8* npdm = NULL;
    size_t npdm_sz = 0;
    char npdm_err[128] = {};
    const bool npdm_ok = homeFwdPatchDonorNpdm(donor_npdm, donor_npdm_sz,
                                               entry->title_id, min_sysres, 0x100000u,
                                               &npdm, &npdm_sz, npdm_err, sizeof(npdm_err));
    free(donor_npdm);
    if (!npdm_ok) {
        free(hbl_main);
        set_msg(out_msg, out_msg_sz, "HOME install: %s", npdm_err[0] ? npdm_err : "donor NPDM patch failed");
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    }

    u8 *nacp = NULL, *icon = NULL;
    size_t nacp_sz = 0, icon_sz = 0;
    load_or_build_control_assets(sd, entry, &nacp, &nacp_sz, &icon, &icon_sz);

    u8 *prog_pfs0 = NULL, *prog_romfs = NULL, *ctrl_romfs = NULL, *meta_pfs0 = NULL;
    size_t prog_pfs0_sz = 0, prog_romfs_sz = 0, ctrl_romfs_sz = 0, meta_pfs0_sz = 0;
    HomeFwdNcaSection prog_secs[2] = {};
    HomeFwdNcaSection ctrl_sec = {};
    HomeFwdNcaSection meta_sec = {};
    u8 *prog_nca = NULL, *ctrl_nca = NULL, *meta_nca = NULL;
    size_t prog_nca_sz = 0, ctrl_nca_sz = 0, meta_nca_sz = 0;
    u8 prog_sha[32] = {}, ctrl_sha[32] = {}, meta_sha[32] = {}, prog_hdr_hash[32] = {};
    Result rc = MAKERESULT(Module_Libnx, LibnxError_OutOfMemory);

    static const char k_note[] = "nup-loader Switch 2 HOME forwarder\n";
    const HomeFwdPfsFile prog_files[2] = {
        { "main", hbl_main, hbl_main_sz },
        { "main.npdm", npdm, npdm_sz },
    };
    const HomeFwdPfsFile note_files[1] = {
        { "nup_fwd.txt", (const u8*)k_note, sizeof(k_note) - 1u },
    };
    if (!nacp || !icon ||
        !homeFwdBuildPfs0(prog_files, 2, &prog_pfs0, &prog_pfs0_sz) ||
        !homeFwdBuildSmallRomfs(note_files, 1, &prog_romfs, &prog_romfs_sz) ||
        !homeFwdBuildPfsSection(prog_pfs0, prog_pfs0_sz, &prog_secs[0]) ||
        !homeFwdBuildIvfcSection(prog_romfs, prog_romfs_sz, &prog_secs[1]) ||
        !build_encrypted_nca(entry->title_id, 0, prog_secs, 2, header_key, donor_code_info,
                             &prog_nca, &prog_nca_sz, prog_sha, prog_hdr_hash) ||
        !homeFwdBuildControlRomfs(nacp, nacp_sz, icon, icon_sz, &ctrl_romfs, &ctrl_romfs_sz) ||
        !homeFwdBuildIvfcSection(ctrl_romfs, ctrl_romfs_sz, &ctrl_sec) ||
        !build_encrypted_nca(entry->title_id, 2, &ctrl_sec, 1, header_key, NULL,
                             &ctrl_nca, &ctrl_nca_sz, ctrl_sha, NULL)) {
        set_msg(out_msg, out_msg_sz, "HOME install: NCA build failed (OOM)");
        goto cleanup;
    }

    u8 cnmt[0xC0];
    homeFwdBuildCnmt(entry->title_id, prog_sha, prog_nca_sz, ctrl_sha, ctrl_nca_sz, cnmt);
    char cnmt_name[64];
    snprintf(cnmt_name, sizeof(cnmt_name), "Application_%016llx.cnmt", (unsigned long long)entry->title_id);
    const HomeFwdPfsFile meta_files[1] = { { cnmt_name, cnmt, sizeof(cnmt) } };
    if (!homeFwdBuildPfs0(meta_files, 1, &meta_pfs0, &meta_pfs0_sz) ||
        !homeFwdBuildPfsSection(meta_pfs0, meta_pfs0_sz, &meta_sec) ||
        !build_encrypted_nca(entry->title_id, 1, &meta_sec, 1, header_key, NULL,
                             &meta_nca, &meta_nca_sz, meta_sha, NULL)) {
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

    // Install into NCM on SD card only (never fall back to BuiltInUser/NAND)
    rc = ncmInitialize();
    if (R_FAILED(rc)) { set_msg(out_msg, out_msg_sz, "HOME install: ncmInit failed 0x%x", rc); goto cleanup; }
    NcmContentStorage cs = {};
    NcmContentMetaDatabase db = {};
    const NcmStorageId target_storage = NcmStorageId_SdCard;
    bool ncm_opened = false;
    {
        Result rc_cs = ncmOpenContentStorage(&cs, target_storage);
        if (R_FAILED(rc_cs)) {
            (void)ncmActivateContentStorage(target_storage);
            rc_cs = ncmOpenContentStorage(&cs, target_storage);
        }
        if (R_SUCCEEDED(rc_cs)) {
            Result rc_db = ncmOpenContentMetaDatabase(&db, target_storage);
            if (R_FAILED(rc_db)) {
                (void)ncmActivateContentMetaDatabase(target_storage);
                rc_db = ncmOpenContentMetaDatabase(&db, target_storage);
            }
            if (R_SUCCEEDED(rc_db)) {
                ncm_opened = true;
                rc = 0;
            } else {
                ncmContentStorageClose(&cs);
                rc = rc_db;
            }
        } else {
            rc = rc_cs;
        }
    }
    if (!ncm_opened) {
        ncmExit();
        set_msg(out_msg, out_msg_sz, "HOME install: open NCM (SD) failed 0x%x", rc);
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
        u8 dbrec[96];
        homeFwdBuildNcmMetaRecord(entry->title_id,
                                  meta_sha, meta_nca_sz,
                                  prog_sha, prog_nca_sz,
                                  ctrl_sha, ctrl_nca_sz,
                                  dbrec);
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

    Result avm_rc = avmInitialize();
    if (R_SUCCEEDED(avm_rc)) {
        avm_rc = avmPushLaunchVersion(entry->title_id, 0);
        avmExit();
    }

    u8 code_hd = 0xFF;
    const Result code_rc = probe_open_code_fs(entry->title_id, (u8)target_storage, &code_hd);
    nupLogf("[home] install %016llx (%s): ctl=0x%x avm=0x%x code=0x%x hd=%u\n",
            (unsigned long long)entry->title_id,
            target_storage == NcmStorageId_SdCard ? "SD" : "Internal",
            ctl_rc, avm_rc, code_rc, (unsigned)code_hd);

    // Write /kaihen/contents/<base_tid>/code_verification.bin (kaiHEN 20261201.1 / SeedSwap 1.5 format)
    {
        const u64 base_tid = entry->title_id & ~0xfffull;
        char cdir[96], cvpath[128];
        nupRawFsCreateDir(sd, "/kaihen");
        nupRawFsCreateDir(sd, "/kaihen/contents");
        snprintf(cdir, sizeof(cdir), "/kaihen/contents/%016llx", (unsigned long long)base_tid);
        nupRawFsCreateDir(sd, cdir);
        snprintf(cvpath, sizeof(cvpath), "%s/code_verification.bin", cdir);
        u8 cirec[0x20 + 0x1a4] = {};
        memcpy(cirec, prog_hdr_hash, 0x20);
        memcpy(cirec + 0x20, donor_code_info, 0x1a4);
        sd_write_file(sd, cvpath, cirec, sizeof(cirec));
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

    set_msg(out_msg, out_msg_sz, "HOME (%s%s ctl=%x code=%x hd=%u): %s",
            target_storage == NcmStorageId_SdCard ? "SD" : "Int",
            used_universal ? " direct" : "",
            ctl_rc, code_rc, (unsigned)code_hd, entry->label);
    rc = 0;

cleanup:
    free(meta_nca);
    free(ctrl_nca);
    free(prog_nca);
    free(meta_sec.data);
    free(ctrl_sec.data);
    free(prog_secs[1].data);
    free(prog_secs[0].data);
    free(meta_pfs0);
    free(ctrl_romfs);
    free(prog_romfs);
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

    char cvpath[128], cipath[96];
    snprintf(cvpath, sizeof(cvpath), "/kaihen/contents/%016llx/code_verification.bin",
             (unsigned long long)(title_id & ~0xfffull));
    snprintf(cipath, sizeof(cipath), "/kaihen/codeinfo/%016llx.bin", (unsigned long long)title_id);
    nupRawFsDeleteFile(sd, cvpath);
    nupRawFsDeleteFile(sd, cipath);
    nupRawFsDeleteFile(sd, tpath);
    nupRawFsDeleteFile(sd, ipath);
    nupRawFsCommit(sd);

    set_msg(out_msg, out_msg_sz, "Removed from HOME: %016llx (rc=0x%x)", (unsigned long long)title_id, rc);
    return rc;
}

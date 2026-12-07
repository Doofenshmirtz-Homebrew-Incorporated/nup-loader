// SPDX-License-Identifier: MIT
#include "home_forwarder_pkg.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef __SWITCH__
#include <switch/crypto/sha256.h>
static void fwd_sha256(uint8_t out[32], const void* data, size_t sz) {
    sha256CalculateHash(out, data, sz);
}
#else
#include "sha256_host.h"
static void fwd_sha256(uint8_t out[32], const void* data, size_t sz) {
    Sha256 s;
    sha256Init(&s);
    sha256Update(&s, data, sz);
    sha256Final(&s, out);
}
#endif

static uint32_t rd32(const uint8_t* p) {
    uint32_t v;
    memcpy(&v, p, 4);
    return v;
}

static uint64_t rd64(const uint8_t* p) {
    uint64_t v;
    memcpy(&v, p, 8);
    return v;
}

static void wr16(uint8_t* p, uint16_t v) { memcpy(p, &v, 2); }
static void wr32(uint8_t* p, uint32_t v) { memcpy(p, &v, 4); }
static void wr64(uint8_t* p, uint64_t v) { memcpy(p, &v, 8); }

static uint64_t align_up(uint64_t v, uint64_t a) {
    return (v + (a - 1u)) & ~(a - 1u);
}

static void set_err(char* err, size_t cap, const char* fmt, ...) {
    if (!err || !cap) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, cap, fmt, ap);
    va_end(ap);
}

static const uint8_t* find_bytes(const uint8_t* hay, size_t hay_len,
                                 const uint8_t* needle, size_t needle_len) {
    if (!hay || !needle || !needle_len || hay_len < needle_len)
        return NULL;
    const size_t limit = hay_len - needle_len + 1u;
    for (size_t i = 0; i < limit; i++) {
        if (hay[i] == needle[0] && memcmp(hay + i, needle, needle_len) == 0)
            return hay + i;
    }
    return NULL;
}

static bool lz4_decompress_block(const uint8_t* src, size_t src_len,
                                 uint8_t* dst, size_t dst_len) {
    if (dst_len == 0) return true;
    size_t sp = 0, dp = 0;
    while (sp < src_len) {
        const uint8_t tok = src[sp++];
        size_t lit = tok >> 4;
        if (lit == 15u) {
            uint8_t b;
            do {
                if (sp >= src_len) return false;
                b = src[sp++];
                lit += b;
            } while (b == 255u);
        }
        if (lit > src_len - sp || lit > dst_len - dp) return false;
        if (lit) {
            memcpy(dst + dp, src + sp, lit);
            sp += lit;
            dp += lit;
        }
        if (sp >= src_len) break;
        if (src_len - sp < 2u) return false;
        const size_t off = (size_t)src[sp] | ((size_t)src[sp + 1] << 8);
        sp += 2u;
        if (off == 0 || off > dp) return false;
        size_t mlen = (size_t)(tok & 0x0Fu) + 4u;
        if ((tok & 0x0Fu) == 15u) {
            uint8_t b;
            do {
                if (sp >= src_len) return false;
                b = src[sp++];
                mlen += b;
            } while (b == 255u);
        }
        if (mlen > dst_len - dp) return false;
        for (size_t i = 0; i < mlen; i++) {
            dst[dp] = dst[dp - off];
            dp++;
        }
    }
    return dp == dst_len;
}

// --- NPDM inspection & donor-only patching ---

bool homeFwdInspectNpdm(const uint8_t* data, size_t len, HomeFwdNpdmInfo* out) {
    if (!data || len < 0x80u || len > HOME_FWD_MAX_NPDM_SIZE || memcmp(data, "META", 4) != 0)
        return false;

    const uint32_t aci_off  = rd32(data + 0x70);
    const uint32_t aci_sz   = rd32(data + 0x74);
    const uint32_t acid_off = rd32(data + 0x78);
    const uint32_t acid_sz  = rd32(data + 0x7c);

    if (aci_off < 0x80u || acid_off < 0x80u ||
        aci_sz < 0x40u || acid_sz < 0x240u ||
        aci_off > len || aci_sz > len - aci_off ||
        acid_off > len || acid_sz > len - acid_off)
        return false;
    if (memcmp(data + aci_off, "ACI0", 4) != 0)
        return false;

    uint32_t key_bits = 0;
    uint32_t acid_hdr = 0;
    if (acid_sz >= 0x340u && memcmp(data + acid_off + 0x300u, "ACID", 4) == 0) {
        key_bits = 3072u;
        acid_hdr = 0x300u;
    } else if (memcmp(data + acid_off + 0x200u, "ACID", 4) == 0) {
        key_bits = 2048u;
        acid_hdr = 0x200u;
    } else {
        return false;
    }

    if (out) {
        memset(out, 0, sizeof(*out));
        out->size     = len;
        out->key_bits = key_bits;
        out->host_pid = rd64(data + aci_off + 0x10u);
        out->pid_min  = rd64(data + acid_off + acid_hdr + 0x10u);
        out->pid_max  = rd64(data + acid_off + acid_hdr + 0x18u);
        out->aci_off  = aci_off;
        out->aci_size = aci_sz;
        out->acid_off = acid_off;
        out->acid_size = acid_sz;
    }
    return true;
}

bool homeFwdPatchDonorNpdm(const uint8_t* donor_npdm, size_t len,
                           uint64_t title_id, uint32_t min_sysres, uint32_t min_stack,
                           uint8_t** out_buf, size_t* out_len,
                           char* err, size_t err_cap) {
    if (!out_buf || !out_len) return false;
    *out_buf = NULL;
    *out_len = 0;

    HomeFwdNpdmInfo info;
    if (!homeFwdInspectNpdm(donor_npdm, len, &info)) {
        set_err(err, err_cap, "donor main.npdm invalid");
        return false;
    }
    if (title_id == info.host_pid) {
        set_err(err, err_cap, "title_id %016llx collides with donor %016llx",
                (unsigned long long)title_id, (unsigned long long)info.host_pid);
        return false;
    }
    if (title_id < info.pid_min || title_id > info.pid_max) {
        set_err(err, err_cap, "title_id %016llx outside donor ACID [%016llx..%016llx]",
                (unsigned long long)title_id,
                (unsigned long long)info.pid_min,
                (unsigned long long)info.pid_max);
        return false;
    }

    uint8_t* buf = (uint8_t*)malloc(len);
    if (!buf) {
        set_err(err, err_cap, "OOM patching donor main.npdm");
        return false;
    }
    memcpy(buf, donor_npdm, len);
    wr64(buf + info.aci_off + 0x10u, title_id);

    if (min_sysres > 0) {
        const uint32_t cur = rd32(buf + 0x14u);
        if (cur < min_sysres) wr32(buf + 0x14u, min_sysres);
    }
    if (min_stack > 0) {
        const uint32_t cur = rd32(buf + 0x1cu);
        if (cur < min_stack) wr32(buf + 0x1cu, min_stack);
    }

    *out_buf = buf;
    *out_len = len;
    return true;
}

// --- NSO0 SW2FWD01 universal forwarder patching ---

bool homeFwdPatchNso(const uint8_t* nso, size_t len,
                     const char* target_nro_path, const char* target_argv,
                     bool return_to_menu,
                     uint8_t** out_buf, size_t* out_len,
                     bool* out_used_universal) {
    if (!nso || len < 0x100u || memcmp(nso, "NSO0", 4) != 0 || !out_buf || !out_len)
        return false;
    *out_buf = NULL;
    *out_len = 0;
    if (out_used_universal) *out_used_universal = false;

    const uint32_t flags   = rd32(nso + 0x0cu);
    const uint32_t t_foff  = rd32(nso + 0x10u);
    const uint32_t r_foff  = rd32(nso + 0x20u);
    const uint32_t d_foff  = rd32(nso + 0x30u);
    const uint32_t d_size  = rd32(nso + 0x38u);
    const uint32_t t_fsize = rd32(nso + 0x60u);
    const uint32_t r_fsize = rd32(nso + 0x64u);
    const uint32_t d_fsize = rd32(nso + 0x68u);

    if ((t_fsize && (t_foff < 0x100u || t_foff > len || t_fsize > len - t_foff)) ||
        (r_fsize && (r_foff < 0x100u || r_foff > len || r_fsize > len - r_foff)) ||
        (d_fsize && (d_foff < 0x100u || d_foff > len || d_fsize > len - d_foff)))
        return false;

    uint8_t* data_raw = NULL;
    if (d_size > 0 && d_size <= (32u << 20)) {
        data_raw = (uint8_t*)malloc(d_size);
        if (!data_raw) return false;
        bool ok;
        if (flags & 0x04u) {
            ok = lz4_decompress_block(nso + d_foff, d_fsize, data_raw, d_size);
        } else {
            ok = d_fsize >= d_size;
            if (ok) memcpy(data_raw, nso + d_foff, d_size);
        }
        if (!ok) {
            free(data_raw);
            return false;
        }
    }

    const uint8_t* magic = data_raw
        ? find_bytes(data_raw, d_size, (const uint8_t*)HOME_FWD_MAGIC, 8u)
        : NULL;

    if (!magic || (size_t)(magic - data_raw) + HOME_FWD_STRUCT_SIZE > d_size ||
        !target_nro_path || !target_nro_path[0]) {
        free(data_raw);
        uint8_t* copy = (uint8_t*)malloc(len);
        if (!copy) return false;
        memcpy(copy, nso, len);
        *out_buf = copy;
        *out_len = len;
        return true;
    }

    const size_t path_len = strlen(target_nro_path);
    const size_t argv_len = target_argv ? strlen(target_argv) : 0;
    const uint64_t t_end = (uint64_t)t_foff + t_fsize;
    const uint64_t r_end = (uint64_t)r_foff + r_fsize;
    if (path_len >= HOME_FWD_PATH_CAP || argv_len >= HOME_FWD_ARGV_CAP ||
        d_foff < 0x100u || (uint64_t)d_foff < t_end || (uint64_t)d_foff < r_end) {
        free(data_raw);
        return false;
    }

    const size_t idx = (size_t)(magic - data_raw);
    const size_t path_off = idx + 8u;
    const size_t argv_off = path_off + HOME_FWD_PATH_CAP;
    const size_t ret_off  = argv_off + HOME_FWD_ARGV_CAP;
    memset(data_raw + path_off, 0, HOME_FWD_PATH_CAP);
    memcpy(data_raw + path_off, target_nro_path, path_len);
    memset(data_raw + argv_off, 0, HOME_FWD_ARGV_CAP);
    if (argv_len) memcpy(data_raw + argv_off, target_argv, argv_len);
    memset(data_raw + ret_off, 0, 8u);
    data_raw[ret_off] = return_to_menu ? 1u : 0u;

    const size_t out_total = (size_t)d_foff + d_size;
    uint8_t* out = (uint8_t*)calloc(1, out_total);
    if (!out) {
        free(data_raw);
        return false;
    }
    memcpy(out, nso, 0x100u);
    const uint32_t new_flags = flags & ~0x04u; // .data stored uncompressed
    wr32(out + 0x0cu, new_flags);
    wr32(out + 0x68u, d_size);
    if (new_flags & 0x20u)
        fwd_sha256(out + 0xe0u, data_raw, d_size);

    if (t_fsize) memcpy(out + t_foff, nso + t_foff, t_fsize);
    if (r_fsize) memcpy(out + r_foff, nso + r_foff, r_fsize);
    memcpy(out + d_foff, data_raw, d_size);
    free(data_raw);

    *out_buf = out;
    *out_len = out_total;
    if (out_used_universal) *out_used_universal = true;
    return true;
}

// --- PFS0 & RomFS builders ---

static int cmp_pfs_file(const void* a, const void* b) {
    return strcmp(((const HomeFwdPfsFile*)a)->name, ((const HomeFwdPfsFile*)b)->name);
}

bool homeFwdBuildPfs0(const HomeFwdPfsFile* files, uint32_t count,
                      uint8_t** out_buf, size_t* out_sz) {
    if (!files || !count || !out_buf || !out_sz) return false;
    HomeFwdPfsFile* sorted = (HomeFwdPfsFile*)malloc((size_t)count * sizeof(*sorted));
    if (!sorted) return false;
    memcpy(sorted, files, (size_t)count * sizeof(*sorted));
    qsort(sorted, count, sizeof(*sorted), cmp_pfs_file);

    size_t str_sz = 0, data_sz = 0;
    for (uint32_t i = 0; i < count; i++) {
        str_sz += strlen(sorted[i].name) + 1u;
        data_sz += sorted[i].size;
    }
    const size_t hdr_sz = 16u + (size_t)count * 24u + str_sz;
    const size_t total = hdr_sz + data_sz;
    uint8_t* buf = (uint8_t*)calloc(1, total);
    if (!buf) {
        free(sorted);
        return false;
    }

    memcpy(buf, "PFS0", 4);
    wr32(buf + 4, count);
    wr32(buf + 8, (uint32_t)str_sz);

    size_t str_off = 0, data_off = 0;
    uint8_t* ents = buf + 16;
    uint8_t* strs = ents + (size_t)count * 24u;
    uint8_t* body = buf + hdr_sz;
    for (uint32_t i = 0; i < count; i++) {
        wr64(ents + i * 24u + 0, data_off);
        wr64(ents + i * 24u + 8, sorted[i].size);
        wr32(ents + i * 24u + 16, (uint32_t)str_off);
        const size_t nlen = strlen(sorted[i].name) + 1u;
        memcpy(strs + str_off, sorted[i].name, nlen);
        if (sorted[i].size)
            memcpy(body + data_off, sorted[i].data, sorted[i].size);
        str_off += nlen;
        data_off += sorted[i].size;
    }
    free(sorted);
    *out_buf = buf;
    *out_sz = total;
    return true;
}

static uint32_t romfs_hash(uint32_t parent_off, const char* name, uint32_t len) {
    uint32_t h = parent_off ^ 123456789u;
    for (uint32_t i = 0; i < len; i++) {
        h = (h >> 5) | (h << 27);
        h ^= (uint8_t)name[i];
    }
    return h;
}

static uint32_t romfs_hash_count(uint32_t entries) {
    if (entries < 3u) return 3u;
    if (entries < 19u) return entries | 1u;
    uint32_t c = entries;
    while (c % 2u == 0 || c % 3u == 0 || c % 5u == 0 || c % 7u == 0 ||
           c % 11u == 0 || c % 13u == 0 || c % 17u == 0)
        c++;
    return c;
}

bool homeFwdBuildSmallRomfs(const HomeFwdPfsFile* files, uint32_t count,
                            uint8_t** out_buf, size_t* out_sz) {
    if (!out_buf || !out_sz) return false;
    const uint32_t hd = romfs_hash_count(1u);
    const uint32_t hf = romfs_hash_count(count);

    uint64_t fmeta = 0, data_sz = 0;
    for (uint32_t i = 0; i < count; i++) {
        fmeta += align_up(0x20u + strlen(files[i].name), 4u);
        data_sz = align_up(data_sz, 0x10u) + files[i].size;
    }

    const uint64_t dh_at = 0x50u;
    const uint64_t dm_at = dh_at + 4u * hd;
    const uint64_t fh_at = dm_at + 0x18u;
    const uint64_t fm_at = fh_at + 4u * hf;
    const uint64_t data_at = align_up(fm_at + fmeta, 0x10u);
    const uint64_t total = data_at + data_sz;

    uint8_t* img = (uint8_t*)calloc(1, (size_t)total);
    if (!img) return false;

    wr64(img + 0x00, 0x50u);
    wr64(img + 0x08, dh_at);
    wr64(img + 0x10, 4u * hd);
    wr64(img + 0x18, dm_at);
    wr64(img + 0x20, 0x18u);
    wr64(img + 0x28, fh_at);
    wr64(img + 0x30, 4u * hf);
    wr64(img + 0x38, fm_at);
    wr64(img + 0x40, fmeta);
    wr64(img + 0x48, data_at);

    memset(img + dh_at, 0xff, 4u * hd);
    memset(img + fh_at, 0xff, 4u * hf);

    wr32(img + dh_at + 4u * (romfs_hash(0, "", 0) % hd), 0);
    wr32(img + dm_at + 0x00, 0);
    wr32(img + dm_at + 0x04, 0xffffffffu);
    wr32(img + dm_at + 0x08, 0xffffffffu);
    wr32(img + dm_at + 0x0c, count ? 0u : 0xffffffffu);
    wr32(img + dm_at + 0x10, 0xffffffffu);
    wr32(img + dm_at + 0x14, 0);

    uint32_t meta = 0;
    uint64_t off = 0;
    for (uint32_t i = 0; i < count; i++) {
        const uint32_t nl = (uint32_t)strlen(files[i].name);
        const uint32_t next_meta = meta + (uint32_t)align_up(0x20u + nl, 4u);
        off = align_up(off, 0x10u);

        const uint32_t b = romfs_hash(0, files[i].name, nl) % hf;
        const uint32_t prev = rd32(img + fh_at + 4u * b);
        wr32(img + fh_at + 4u * b, meta);

        uint8_t* fe = img + fm_at + meta;
        wr32(fe + 0x00, 0);
        wr32(fe + 0x04, (i + 1u < count) ? next_meta : 0xffffffffu);
        wr64(fe + 0x08, off);
        wr64(fe + 0x10, files[i].size);
        wr32(fe + 0x18, prev);
        wr32(fe + 0x1c, nl);
        memcpy(fe + 0x20, files[i].name, nl);
        if (files[i].size)
            memcpy(img + data_at + off, files[i].data, files[i].size);
        off += files[i].size;
        meta = next_meta;
    }

    *out_buf = img;
    *out_sz = (size_t)total;
    return true;
}

bool homeFwdBuildControlRomfs(const uint8_t* nacp, size_t nacp_sz,
                              const uint8_t* icon, size_t icon_sz,
                              uint8_t** out_buf, size_t* out_sz) {
    static const char* const names[17] = {
        "control.nacp",
        "icon_AmericanEnglish.dat",
        "icon_BritishEnglish.dat",
        "icon_Japanese.dat",
        "icon_French.dat",
        "icon_German.dat",
        "icon_LatinAmericanSpanish.dat",
        "icon_Spanish.dat",
        "icon_Italian.dat",
        "icon_Dutch.dat",
        "icon_CanadianFrench.dat",
        "icon_Portuguese.dat",
        "icon_Russian.dat",
        "icon_Korean.dat",
        "icon_TraditionalChinese.dat",
        "icon_SimplifiedChinese.dat",
        "icon_BrazilianPortuguese.dat",
    };
    const uint32_t kCount = 17u;
    const uint32_t hd = romfs_hash_count(1u);
    const uint32_t hf = romfs_hash_count(kCount);

    uint32_t foffs[17];
    uint64_t fmeta = 0;
    for (uint32_t i = 0; i < kCount; i++) {
        foffs[i] = (uint32_t)fmeta;
        fmeta += align_up(0x20u + strlen(names[i]), 4u);
    }

    const uint64_t dh_at = 0x50u;
    const uint64_t dm_at = dh_at + 4u * hd;
    const uint64_t fh_at = dm_at + 0x18u;
    const uint64_t fm_at = fh_at + 4u * hf;
    const uint64_t data_at = align_up(fm_at + fmeta, 0x10u);
    const uint64_t f0_off = 0;
    const uint64_t f1_off = align_up(nacp_sz, 0x10u);
    const uint64_t total = data_at + f1_off + icon_sz;

    uint8_t* img = (uint8_t*)calloc(1, (size_t)total);
    if (!img) return false;

    wr64(img + 0x00, 0x50u);
    wr64(img + 0x08, dh_at);
    wr64(img + 0x10, 4u * hd);
    wr64(img + 0x18, dm_at);
    wr64(img + 0x20, 0x18u);
    wr64(img + 0x28, fh_at);
    wr64(img + 0x30, 4u * hf);
    wr64(img + 0x38, fm_at);
    wr64(img + 0x40, fmeta);
    wr64(img + 0x48, data_at);

    memset(img + dh_at, 0xff, 4u * hd);
    memset(img + fh_at, 0xff, 4u * hf);

    wr32(img + dh_at + 4u * (romfs_hash(0, "", 0) % hd), 0);
    wr32(img + dm_at + 0x00, 0);
    wr32(img + dm_at + 0x04, 0xffffffffu);
    wr32(img + dm_at + 0x08, 0xffffffffu);
    wr32(img + dm_at + 0x0c, 0);
    wr32(img + dm_at + 0x10, 0xffffffffu);
    wr32(img + dm_at + 0x14, 0);

    memcpy(img + data_at + f0_off, nacp, nacp_sz);
    memcpy(img + data_at + f1_off, icon, icon_sz);

    for (uint32_t i = 0; i < kCount; i++) {
        const uint32_t nl = (uint32_t)strlen(names[i]);
        const uint32_t b = romfs_hash(0, names[i], nl) % hf;
        const uint32_t prev = rd32(img + fh_at + 4u * b);
        wr32(img + fh_at + 4u * b, foffs[i]);

        uint8_t* fe = img + fm_at + foffs[i];
        wr32(fe + 0x00, 0);
        wr32(fe + 0x04, (i + 1u < kCount) ? foffs[i + 1u] : 0xffffffffu);
        wr64(fe + 0x08, (i == 0) ? f0_off : f1_off);
        wr64(fe + 0x10, (i == 0) ? nacp_sz : icon_sz);
        wr32(fe + 0x18, prev);
        wr32(fe + 0x1c, nl);
        memcpy(fe + 0x20, names[i], nl);
    }

    *out_buf = img;
    *out_sz = (size_t)total;
    return true;
}

// --- NCA3 section & container builders ---

bool homeFwdBuildPfsSection(const uint8_t* pfs0, size_t pfs0_sz,
                            HomeFwdNcaSection* out_sec) {
    if (!pfs0 || !pfs0_sz || !out_sec) return false;
    memset(out_sec, 0, sizeof(*out_sec));

    const size_t blocks = (pfs0_sz + HOME_FWD_PFS_BLOCK - 1u) / HOME_FWD_PFS_BLOCK;
    const size_t ht_sz = blocks * 32u;
    const size_t body_at = (size_t)align_up(ht_sz, 0x200u);
    const size_t total = (size_t)align_up(body_at + pfs0_sz, 0x200u);

    uint8_t* data = (uint8_t*)calloc(1, total);
    if (!data) return false;

    memcpy(data + body_at, pfs0, pfs0_sz);
    for (size_t b = 0; b < blocks; b++) {
        const size_t off = b * HOME_FWD_PFS_BLOCK;
        const size_t len = (pfs0_sz - off > HOME_FWD_PFS_BLOCK) ? HOME_FWD_PFS_BLOCK : (pfs0_sz - off);
        fwd_sha256(data + b * 32u, data + body_at + off, len);
    }

    uint8_t* fs = out_sec->fs_hdr;
    wr16(fs + 0x00, 2); // version
    fs[0x02] = 1;       // PFS0
    fs[0x03] = 2;       // HierarchicalSha256
    fs[0x04] = 1;       // plain (None)
    fwd_sha256(fs + 0x08, data, ht_sz);
    wr32(fs + 0x28, HOME_FWD_PFS_BLOCK);
    wr32(fs + 0x2c, 2u);
    wr64(fs + 0x30, 0);
    wr64(fs + 0x38, ht_sz);
    wr64(fs + 0x40, body_at);
    wr64(fs + 0x48, pfs0_sz);

    out_sec->data = data;
    out_sec->size = total;
    return true;
}

bool homeFwdBuildIvfcSection(const uint8_t* romfs, size_t romfs_sz,
                             HomeFwdNcaSection* out_sec) {
    if (!romfs || !romfs_sz || !out_sec) return false;
    memset(out_sec, 0, sizeof(*out_sec));

    const uint64_t blk = HOME_FWD_IVFC_BLOCK;
    uint64_t lsize[HOME_FWD_IVFC_LEVELS];
    lsize[HOME_FWD_IVFC_LEVELS - 1] = romfs_sz;
    for (int i = HOME_FWD_IVFC_LEVELS - 2; i >= 0; i--)
        lsize[i] = 32u * ((lsize[i + 1] + blk - 1u) / blk);

    uint64_t loff[HOME_FWD_IVFC_LEVELS];
    uint64_t at = 0;
    for (int i = 0; i < HOME_FWD_IVFC_LEVELS; i++) {
        loff[i] = at;
        at = align_up(at + lsize[i], blk);
    }

    uint8_t* data = (uint8_t*)calloc(1, (size_t)at);
    if (!data) return false;

    memcpy(data + loff[HOME_FWD_IVFC_LEVELS - 1], romfs, romfs_sz);
    for (int i = HOME_FWD_IVFC_LEVELS - 1; i > 0; i--) {
        for (uint64_t o = 0; o < lsize[i]; o += blk)
            fwd_sha256(data + loff[i - 1] + (o / blk) * 32u, data + loff[i] + o, (size_t)blk);
    }

    uint8_t* fs = out_sec->fs_hdr;
    wr16(fs + 0x00, 2); // version
    fs[0x02] = 0;       // RomFS
    fs[0x03] = 3;       // IVFC
    fs[0x04] = 1;       // plain (None)
    memcpy(fs + 0x08, "IVFC", 4);
    wr32(fs + 0x0c, 0x20000u);
    wr32(fs + 0x10, 0x20u);
    wr32(fs + 0x14, HOME_FWD_IVFC_LEVELS + 1u);
    for (int i = 0; i < HOME_FWD_IVFC_LEVELS; i++) {
        uint8_t* lv = fs + 0x18 + 0x18 * i;
        wr64(lv + 0x00, loff[i]);
        wr64(lv + 0x08, lsize[i]);
        wr32(lv + 0x10, 14u); // log2(0x4000)
    }
    fwd_sha256(fs + 0xc8, data, (size_t)blk);

    out_sec->data = data;
    out_sec->size = (size_t)at;
    return true;
}

void homeFwdStampSeedSwCv(uint8_t hdr[0xC00], const uint8_t donor_code_info[0x1a4]) {
    uint32_t sig_sz = 0x100u;
    for (size_t i = 0x100; i < 0x180; i++) {
        if (donor_code_info[i] != 0) {
            sig_sz = 0x180u;
            break;
        }
    }
    const uint32_t at = 0x200u - sig_sz;
    memcpy(hdr + at, donor_code_info, sig_sz);
    memset(hdr, 0, at);
    memcpy(hdr + 0x00, "SeedSwCV", 8);
    wr32(hdr + 0x08, at);
    wr32(hdr + 0x0c, sig_sz);
    fwd_sha256(hdr + 0x10, hdr + 0x200, 0x200);
    memcpy(hdr + 0x30, donor_code_info + 0x180, 32);
}

bool homeFwdBuildPlainNca(uint64_t title_id, uint8_t content_type,
                          const HomeFwdNcaSection* sections, uint32_t section_count,
                          const uint8_t* donor_code_info,
                          uint8_t** out_nca, size_t* out_sz,
                          uint8_t out_hdr_hash[32]) {
    if (!sections || section_count == 0 || section_count > 4 || !out_nca || !out_sz)
        return false;

    size_t total = 0xC00u;
    for (uint32_t i = 0; i < section_count; i++) {
        if (!sections[i].data || (sections[i].size & 0x1ffu) != 0)
            return false;
        total += sections[i].size;
    }

    uint8_t* nca = (uint8_t*)calloc(1, total);
    if (!nca) return false;

    size_t at = 0xC00u;
    for (uint32_t i = 0; i < section_count; i++) {
        const uint32_t start_blk = (uint32_t)(at / 0x200u);
        memcpy(nca + at, sections[i].data, sections[i].size);
        at += sections[i].size;
        const uint32_t end_blk = (uint32_t)(at / 0x200u);

        wr32(nca + 0x240u + 16u * i, start_blk);
        wr32(nca + 0x244u + 16u * i, end_blk);
        memcpy(nca + 0x400u + 0x200u * i, sections[i].fs_hdr, 0x200u);
        fwd_sha256(nca + 0x280u + 0x20u * i, sections[i].fs_hdr, 0x200u);
    }

    memcpy(nca + 0x200, "NCA3", 4);
    nca[0x204] = 0;            // Download
    nca[0x205] = content_type; // 0=Program, 1=Meta, 2=Control
    nca[0x206] = 1;            // key_generation_old = 1 (matches SeedSwap nupkg.c / sw2-nro-forwarder)
    nca[0x207] = 0;            // Application
    wr64(nca + 0x208, total);
    wr64(nca + 0x210, title_id);
    wr32(nca + 0x218, 0);
    wr32(nca + 0x21c, HOME_FWD_SDK_VERSION);

    if (out_hdr_hash)
        fwd_sha256(out_hdr_hash, nca + 0x200, 0x200);
    if (donor_code_info && donor_code_info[0x1a0] != 0)
        homeFwdStampSeedSwCv(nca, donor_code_info);

    *out_nca = nca;
    *out_sz = total;
    return true;
}

void homeFwdBuildCnmt(uint64_t title_id,
                      const uint8_t prog_sha[32], uint64_t prog_sz,
                      const uint8_t ctrl_sha[32], uint64_t ctrl_sz,
                      uint8_t out_cnmt[0xC0]) {
    memset(out_cnmt, 0, 0xC0);
    wr64(out_cnmt + 0x00, title_id);
    wr32(out_cnmt + 0x08, 0);
    out_cnmt[0x0c] = 0x80; // NcmContentMetaType_Application
    wr16(out_cnmt + 0x0e, 0x10);
    wr16(out_cnmt + 0x10, 2);
    wr16(out_cnmt + 0x12, 0);
    wr64(out_cnmt + 0x20, title_id | 0x800ull);

    // Entry 0: Program (type = 1)
    memcpy(out_cnmt + 0x30, prog_sha, 32);
    memcpy(out_cnmt + 0x50, prog_sha, 16);
    for (int i = 0; i < 6; i++) out_cnmt[0x60 + i] = (uint8_t)((prog_sz >> (8 * i)) & 0xFFu);
    out_cnmt[0x66] = 1;

    // Entry 1: Control (type = 3)
    memcpy(out_cnmt + 0x68, ctrl_sha, 32);
    memcpy(out_cnmt + 0x88, ctrl_sha, 16);
    for (int i = 0; i < 6; i++) out_cnmt[0x98 + i] = (uint8_t)((ctrl_sz >> (8 * i)) & 0xFFu);
    out_cnmt[0x9e] = 3;
}

void homeFwdBuildNcmMetaRecord(uint64_t title_id,
                               const uint8_t meta_id[16], uint64_t meta_sz,
                               const uint8_t prog_id[16], uint64_t prog_sz,
                               const uint8_t ctrl_id[16], uint64_t ctrl_sz,
                               uint8_t out_rec[96]) {
    memset(out_rec, 0, 96);
    const bool is_s2 = ((title_id >> 56) == 0x04u);
    wr16(out_rec + 0, 16); // extended_header_size
    wr16(out_rec + 2, 3);  // content_count (Meta + Program + Control)
    if (is_s2) out_rec[7] = 1; // ContentMetaPlatform = Ounce
    wr64(out_rec + 8, title_id | 0x800ull);

    // Leave info[0x15] (ContentAttributes) = 0: our NCAs are Switch 1-format NCA3s.
    const uint8_t* ids[3] = { meta_id, prog_id, ctrl_id };
    const uint64_t szs[3] = { meta_sz, prog_sz, ctrl_sz };
    const uint8_t types[3] = { 0 /* Meta */, 1 /* Program */, 3 /* Control */ };
    for (int k = 0; k < 3; k++) {
        uint8_t* info = out_rec + 24 + 24 * k;
        memcpy(info, ids[k], 16);
        for (int i = 0; i < 5; i++) info[16 + i] = (uint8_t)((szs[k] >> (8 * i)) & 0xFFu);
        info[21] = 0;
        info[22] = types[k];
    }
}

void homeFwdFinalizeNacp(uint8_t nacp[0x4000], uint64_t title_id,
                         const char* fallback_name, const char* fallback_author) {
    const char* name = (fallback_name && fallback_name[0]) ? fallback_name : "nup-loader";
    const char* author = (fallback_author && fallback_author[0]) ? fallback_author : "nup-loader";

    for (int l = 0; l < 16; l++) {
        uint8_t* e = nacp + l * 0x300;
        if (e[0] == '\0')
            snprintf((char*)e, 0x200, "%s", name);
        if (e[0x200] == '\0')
            snprintf((char*)(e + 0x200), 0x100, "%s", author);
    }

    if (rd32(nacp + 0x302c) == 0)
        wr32(nacp + 0x302c, 0xFFFFu); // SupportedLanguageFlag
    if (nacp[0x3035] == 0)
        nacp[0x3035] = 2;             // VideoCapture = On
    if (rd64(nacp + 0x3038) == 0)
        wr64(nacp + 0x3038, title_id); // PresenceGroupId
    if (nacp[0x3060] == '\0')
        snprintf((char*)(nacp + 0x3060), 0x10, "1.0.0");
    if (rd64(nacp + 0x3070) == 0)
        wr64(nacp + 0x3070, title_id + 0x1000ull); // AddOnContentBaseId
    if (rd64(nacp + 0x3078) == 0)
        wr64(nacp + 0x3078, title_id);             // SaveDataOwnerId

    // Clear BCAT so offline launch never blocks
    wr64(nacp + 0x30a0, 0);
    memset(nacp + 0x3100, 0, 0x41);

    // Ensure valid save/temp allocation (matching SeedSwap / sw2-nro-forwarder)
    if (rd64(nacp + 0x3080) == 0 && rd64(nacp + 0x3088) == 0 &&
        rd64(nacp + 0x3090) == 0 && rd64(nacp + 0x3148) == 0 &&
        rd64(nacp + 0x3170) == 0) {
        nacp[0x3025] = 1; // StartupUserAccount
        wr64(nacp + 0x3080, 0x1000000ull);
        wr64(nacp + 0x3088, 0x1000000ull);
    }
    if (rd64(nacp + 0x3168) == 0)
        wr64(nacp + 0x3168, 0x400000ull); // TemporaryStorageSize

    if (nacp[0x3214] == 0) nacp[0x3214] = 3;
    if (nacp[0x3217] == 0) nacp[0x3217] = 1;
}

// SPDX-License-Identifier: MIT
// Host unit test for home_forwarder_pkg.c (also emits a plain Switch 2 .nsp for verify_nsp.py).
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "home_forwarder_pkg.h"
#include "home_fallback_icon.h"
#include "sha256_host.h"

static void sha256_host(const void* data, size_t sz, uint8_t out[32]) {
    Sha256 s;
    sha256Init(&s);
    sha256Update(&s, data, sz);
    sha256Final(&s, out);
}

static void wr32(uint8_t* p, uint32_t v) { memcpy(p, &v, 4); }
static void wr64(uint8_t* p, uint64_t v) { memcpy(p, &v, 8); }
static uint32_t rd32(const uint8_t* p) { uint32_t v; memcpy(&v, p, 4); return v; }
static uint64_t rd64(const uint8_t* p) { uint64_t v; memcpy(&v, p, 8); return v; }

static void hex16(const uint8_t sha[32], char out[33]) {
    static const char d[] = "0123456789abcdef";
    for (int i = 0; i < 16; i++) {
        out[2 * i]     = d[(sha[i] >> 4) & 0xf];
        out[2 * i + 1] = d[sha[i] & 0xf];
    }
    out[32] = '\0';
}

static uint8_t* make_fake_npdm(bool sw2, uint64_t host_pid, uint64_t pid_min, uint64_t pid_max, size_t* out_sz) {
    const uint32_t acid_off = 0x80u;
    const uint32_t acid_hdr = sw2 ? 0x300u : 0x200u;
    const uint32_t acid_sz  = acid_hdr + 0x40u;
    const uint32_t aci_off  = acid_off + acid_sz;
    const uint32_t aci_sz   = 0x40u;
    const size_t total      = aci_off + aci_sz;

    uint8_t* b = (uint8_t*)calloc(1, total);
    assert(b != NULL);
    memcpy(b, "META", 4);
    wr32(b + 0x14, 0x2000000u);
    wr32(b + 0x1c, 0x80000u);
    wr32(b + 0x70, aci_off);
    wr32(b + 0x74, aci_sz);
    wr32(b + 0x78, acid_off);
    wr32(b + 0x7c, acid_sz);

    memcpy(b + acid_off + acid_hdr, "ACID", 4);
    wr64(b + acid_off + acid_hdr + 0x10, pid_min);
    wr64(b + acid_off + acid_hdr + 0x18, pid_max);

    memcpy(b + aci_off, "ACI0", 4);
    wr64(b + aci_off + 0x10, host_pid);

    *out_sz = total;
    return b;
}

static uint8_t* make_fake_nso(bool with_universal, size_t* out_sz) {
    const uint32_t t_sz = 0x40u;
    const uint32_t r_sz = 0x40u;
    const uint32_t d_sz = with_universal ? (0x20u + HOME_FWD_STRUCT_SIZE) : 0x40u;
    const uint32_t t_off = 0x100u;
    const uint32_t r_off = t_off + t_sz;
    const uint32_t d_off = r_off + r_sz;
    const size_t total = d_off + d_sz;

    uint8_t* b = (uint8_t*)calloc(1, total);
    assert(b != NULL);
    memcpy(b, "NSO0", 4);
    wr32(b + 0x0c, 0x38u); // hash flags for text/ro/data, uncompressed
    wr32(b + 0x10, t_off); wr32(b + 0x18, t_sz); wr32(b + 0x60, t_sz);
    wr32(b + 0x20, r_off); wr32(b + 0x28, r_sz); wr32(b + 0x64, r_sz);
    wr32(b + 0x30, d_off); wr32(b + 0x38, d_sz); wr32(b + 0x68, d_sz);

    memcpy(b + r_off, "sdmc:/hbmenu.nro", 17);
    if (with_universal) {
        memcpy(b + d_off + 0x10, HOME_FWD_MAGIC, 8);
        memcpy(b + d_off + 0x18, "sdmc:/hbmenu.nro", 17);
    }

    sha256_host(b + t_off, t_sz, b + 0xa0);
    sha256_host(b + r_off, r_sz, b + 0xc0);
    sha256_host(b + d_off, d_sz, b + 0xe0);

    *out_sz = total;
    return b;
}

int main(int argc, char** argv) {
    const char* out_nsp_path = (argc > 1) ? argv[1] : NULL;

    // 1. Test Switch 2 (RSA-3072) & Switch 1 (RSA-2048) NPDM inspection and patching
    size_t sw2_sz = 0, sw1_sz = 0;
    uint8_t* sw2_npdm = make_fake_npdm(true, 0x0400111100000000ull, 0x0400000000010000ull, 0x04FFFFFFFFFFF000ull, &sw2_sz);
    uint8_t* sw1_npdm = make_fake_npdm(false, 0x0100111100000000ull, 0x0100000000010000ull, 0x01FFFFFFFFFFF000ull, &sw1_sz);

    HomeFwdNpdmInfo info = {};
    assert(homeFwdInspectNpdm(sw2_npdm, sw2_sz, &info));
    assert(info.key_bits == 3072u);
    assert(info.host_pid == 0x0400111100000000ull);

    assert(homeFwdInspectNpdm(sw1_npdm, sw1_sz, &info));
    assert(info.key_bits == 2048u);
    assert(info.host_pid == 0x0100111100000000ull);

    const uint64_t tid = 0x0400F00012340000ull;
    uint8_t* patched_npdm = NULL;
    size_t patched_npdm_sz = 0;
    char err[128] = {};
    // Collision must fail
    assert(!homeFwdPatchDonorNpdm(sw2_npdm, sw2_sz, 0x0400111100000000ull, 0, 0, &patched_npdm, &patched_npdm_sz, err, sizeof(err)));
    // Out-of-range must fail
    assert(!homeFwdPatchDonorNpdm(sw2_npdm, sw2_sz, 0x0100F00012340000ull, 0, 0, &patched_npdm, &patched_npdm_sz, err, sizeof(err)));
    // Valid patch succeeds and bumps sysres/stack
    assert(homeFwdPatchDonorNpdm(sw2_npdm, sw2_sz, tid, 0x6000000u, 0x100000u, &patched_npdm, &patched_npdm_sz, err, sizeof(err)));
    assert(patched_npdm_sz == sw2_sz);
    assert(rd32(patched_npdm + 0x14) == 0x6000000u);
    assert(rd32(patched_npdm + 0x1c) == 0x100000u);
    assert(homeFwdInspectNpdm(patched_npdm, patched_npdm_sz, &info));
    assert(info.host_pid == tid);

    // 2. Test NSO0 SW2FWD01 patching & stock fallback
    size_t uni_sz = 0, stock_sz = 0;
    uint8_t* uni_nso = make_fake_nso(true, &uni_sz);
    uint8_t* stock_nso = make_fake_nso(false, &stock_sz);

    uint8_t *patched_nso = NULL, *fallback_nso = NULL;
    size_t patched_nso_sz = 0, fallback_nso_sz = 0;
    bool used_uni = false;
    assert(homeFwdPatchNso(uni_nso, uni_sz,
                           "sdmc:/switch/nup-loader/nup-loader.nro",
                           "\"sdmc:/switch/nup-loader/nup-loader.nro\" \"/backups/Test Game\"",
                           false, &patched_nso, &patched_nso_sz, &used_uni));
    assert(used_uni);
    const uint32_t d_off = rd32(patched_nso + 0x30);
    const uint32_t d_sz  = rd32(patched_nso + 0x38);
    assert(strcmp((const char*)(patched_nso + d_off + 0x18), "sdmc:/switch/nup-loader/nup-loader.nro") == 0);
    assert(strcmp((const char*)(patched_nso + d_off + 0x18 + HOME_FWD_PATH_CAP),
                  "\"sdmc:/switch/nup-loader/nup-loader.nro\" \"/backups/Test Game\"") == 0);
    uint8_t d_sha[32];
    sha256_host(patched_nso + d_off, d_sz, d_sha);
    assert(memcmp(d_sha, patched_nso + 0xe0, 32) == 0);

    assert(homeFwdPatchNso(stock_nso, stock_sz,
                           "sdmc:/switch/nup-loader/nup-loader.nro", "arg",
                           false, &fallback_nso, &fallback_nso_sz, &used_uni));
    assert(!used_uni);
    assert(fallback_nso_sz == stock_sz && memcmp(fallback_nso, stock_nso, stock_sz) == 0);

    // 3. Build full 3-NCA Switch 2 forwarder + NCM meta record
    uint8_t nacp[0x4000] = {};
    homeFwdFinalizeNacp(nacp, tid, "Test Game", "nup-loader");
    assert(nacp[0x3035] == 2);
    assert(rd64(nacp + 0x3078) == tid);

    uint8_t *prog_pfs0 = NULL, *prog_romfs = NULL, *ctrl_romfs = NULL, *meta_pfs0 = NULL;
    size_t prog_pfs0_sz = 0, prog_romfs_sz = 0, ctrl_romfs_sz = 0, meta_pfs0_sz = 0;
    HomeFwdNcaSection prog_secs[2] = {}, ctrl_sec = {}, meta_sec = {};
    uint8_t *prog_nca = NULL, *ctrl_nca = NULL, *meta_nca = NULL;
    size_t prog_nca_sz = 0, ctrl_nca_sz = 0, meta_nca_sz = 0;
    uint8_t prog_hdr_hash[32] = {};

    const HomeFwdPfsFile prog_files[2] = {
        { "main.npdm", patched_npdm, patched_npdm_sz }, // intentionally unsorted to test sort
        { "main", patched_nso, patched_nso_sz },
    };
    static const char note[] = "nup-loader Switch 2 HOME forwarder\n";
    const HomeFwdPfsFile note_files[1] = {
        { "nup_fwd.txt", (const uint8_t*)note, sizeof(note) - 1u },
    };
    assert(homeFwdBuildPfs0(prog_files, 2, &prog_pfs0, &prog_pfs0_sz));
    assert(homeFwdBuildSmallRomfs(note_files, 1, &prog_romfs, &prog_romfs_sz));
    assert(homeFwdBuildPfsSection(prog_pfs0, prog_pfs0_sz, &prog_secs[0]));
    assert(homeFwdBuildIvfcSection(prog_romfs, prog_romfs_sz, &prog_secs[1]));
    assert(homeFwdBuildPlainNca(tid, 0, prog_secs, 2, NULL, &prog_nca, &prog_nca_sz, prog_hdr_hash));

    assert(homeFwdBuildControlRomfs(nacp, sizeof(nacp), k_fallback_icon_jpg, sizeof(k_fallback_icon_jpg),
                                    &ctrl_romfs, &ctrl_romfs_sz));
    assert(homeFwdBuildIvfcSection(ctrl_romfs, ctrl_romfs_sz, &ctrl_sec));
    assert(homeFwdBuildPlainNca(tid, 2, &ctrl_sec, 1, NULL, &ctrl_nca, &ctrl_nca_sz, NULL));

    uint8_t prog_sha[32], ctrl_sha[32], meta_sha[32];
    sha256_host(prog_nca, prog_nca_sz, prog_sha);
    sha256_host(ctrl_nca, ctrl_nca_sz, ctrl_sha);

    uint8_t cnmt[0xC0];
    homeFwdBuildCnmt(tid, prog_sha, prog_nca_sz, ctrl_sha, ctrl_nca_sz, cnmt);
    char cnmt_name[64];
    snprintf(cnmt_name, sizeof(cnmt_name), "Application_%016llx.cnmt", (unsigned long long)tid);
    const HomeFwdPfsFile meta_files[1] = { { cnmt_name, cnmt, sizeof(cnmt) } };
    assert(homeFwdBuildPfs0(meta_files, 1, &meta_pfs0, &meta_pfs0_sz));
    assert(homeFwdBuildPfsSection(meta_pfs0, meta_pfs0_sz, &meta_sec));
    assert(homeFwdBuildPlainNca(tid, 1, &meta_sec, 1, NULL, &meta_nca, &meta_nca_sz, NULL));
    sha256_host(meta_nca, meta_nca_sz, meta_sha);

    // 4. Verify NCM DB record: Platform=Ounce (1) and ContentAttributes=0 on all 3 NCAs
    uint8_t dbrec[96];
    homeFwdBuildNcmMetaRecord(tid, meta_sha, meta_nca_sz, prog_sha, prog_nca_sz, ctrl_sha, ctrl_nca_sz, dbrec);
    assert(dbrec[7] == 1);
    assert(dbrec[24 + 21] == 0 && dbrec[24 + 22] == 0);
    assert(dbrec[48 + 21] == 0 && dbrec[48 + 22] == 1);
    assert(dbrec[72 + 21] == 0 && dbrec[72 + 22] == 3);

    // 5. Verify SeedSwCV stamping with RSA-3072 signature (0x180 bytes at +0x80)
    uint8_t fake_ci[0x1a4] = {};
    memset(fake_ci, 0xA5, 0x180);
    memset(fake_ci + 0x180, 0x5A, 32);
    fake_ci[0x1a0] = 1;
    uint8_t hdr_copy[0xC00];
    memcpy(hdr_copy, prog_nca, 0xC00);
    homeFwdStampSeedSwCv(hdr_copy, fake_ci);
    assert(memcmp(hdr_copy, "SeedSwCV", 8) == 0);
    assert(rd32(hdr_copy + 0x08) == 0x80u);
    assert(rd32(hdr_copy + 0x0c) == 0x180u);
    assert(memcmp(hdr_copy + 0x10, prog_hdr_hash, 32) == 0);
    assert(memcmp(hdr_copy + 0x30, fake_ci + 0x180, 32) == 0);
    assert(memcmp(hdr_copy + 0x80, fake_ci, 0x180) == 0);

    // 6. Optionally emit plain NSP for external verification with verify_nsp.py
    if (out_nsp_path) {
        char p_hex[33], c_hex[33], m_hex[33];
        char p_name[48], c_name[48], m_name[48];
        hex16(prog_sha, p_hex);
        hex16(ctrl_sha, c_hex);
        hex16(meta_sha, m_hex);
        snprintf(p_name, sizeof(p_name), "%s.nca", p_hex);
        snprintf(c_name, sizeof(c_name), "%s.nca", c_hex);
        snprintf(m_name, sizeof(m_name), "%s.cnmt.nca", m_hex);
        const HomeFwdPfsFile nsp_files[3] = {
            { p_name, prog_nca, prog_nca_sz },
            { c_name, ctrl_nca, ctrl_nca_sz },
            { m_name, meta_nca, meta_nca_sz },
        };
        uint8_t* nsp = NULL;
        size_t nsp_sz = 0;
        assert(homeFwdBuildPfs0(nsp_files, 3, &nsp, &nsp_sz));
        FILE* f = fopen(out_nsp_path, "wb");
        assert(f != NULL);
        assert(fwrite(nsp, 1, nsp_sz, f) == nsp_sz);
        fclose(f);
        free(nsp);
    }

    free(meta_nca); free(ctrl_nca); free(prog_nca);
    free(meta_sec.data); free(ctrl_sec.data); free(prog_secs[1].data); free(prog_secs[0].data);
    free(meta_pfs0); free(ctrl_romfs); free(prog_romfs); free(prog_pfs0);
    free(fallback_nso); free(patched_nso); free(stock_nso); free(uni_nso);
    free(patched_npdm); free(sw1_npdm); free(sw2_npdm);
    printf("PASS: home_forwarder_pkg_test\n");
    return 0;
}

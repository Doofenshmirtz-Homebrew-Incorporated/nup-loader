// SPDX-License-Identifier: MIT
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define HOME_FWD_SDK_VERSION   0x000C1100u
#define HOME_FWD_PFS_BLOCK     0x10000u
#define HOME_FWD_IVFC_BLOCK    0x4000u
#define HOME_FWD_IVFC_LEVELS   6
#define HOME_FWD_MAX_NPDM_SIZE 0x4000u

#define HOME_FWD_MAGIC         "SW2FWD01"
#define HOME_FWD_PATH_CAP      512u
#define HOME_FWD_ARGV_CAP      2048u
#define HOME_FWD_STRUCT_SIZE   (8u + HOME_FWD_PATH_CAP + HOME_FWD_ARGV_CAP + 8u)

typedef struct {
    const char* name;
    const uint8_t* data;
    size_t size;
} HomeFwdPfsFile;

typedef struct {
    uint8_t fs_hdr[0x200];
    uint8_t* data;
    size_t size;
} HomeFwdNcaSection;

typedef struct {
    size_t size;
    uint32_t key_bits; // 2048 (Switch 1) or 3072 (Switch 2)
    uint64_t host_pid;
    uint64_t pid_min;
    uint64_t pid_max;
    uint32_t aci_off;
    uint32_t aci_size;
    uint32_t acid_off;
    uint32_t acid_size;
} HomeFwdNpdmInfo;

// Inspect a retail main.npdm (supports both Switch 1 RSA-2048 at +0x200 and Switch 2 RSA-3072 at +0x300).
bool homeFwdInspectNpdm(const uint8_t* data, size_t len, HomeFwdNpdmInfo* out);

// Copy a donor main.npdm, verify title_id != host_pid and pid_min <= title_id <= pid_max,
// and patch only ACI0.program_id (keeping the signed ACID and ACLs intact).
// Optionally raises unsigned META sysres (+0x14) and stack (+0x1c) to at least min_sysres / min_stack.
bool homeFwdPatchDonorNpdm(const uint8_t* donor_npdm, size_t len,
                           uint64_t title_id, uint32_t min_sysres, uint32_t min_stack,
                           uint8_t** out_buf, size_t* out_len,
                           char* err, size_t err_cap);

// Patch a SW2FWD01 universal ounce-hbloader NSO0 in .data (decompressing .data if LZ4-compressed
// and updating its SHA-256). If the NSO0 does not contain SW2FWD01 (e.g. stock /kaihen/bin/game/main),
// returns a copy of the original NSO0 and sets *out_used_universal = false.
bool homeFwdPatchNso(const uint8_t* nso, size_t len,
                     const char* target_nro_path, const char* target_argv,
                     bool return_to_menu,
                     uint8_t** out_buf, size_t* out_len,
                     bool* out_used_universal);

// Build a PFS0 archive sorted ASCII-ascending by filename.
bool homeFwdBuildPfs0(const HomeFwdPfsFile* files, uint32_t count,
                      uint8_t** out_buf, size_t* out_sz);

// Build a flat-root RomFS image (for Program placeholder RomFS).
bool homeFwdBuildSmallRomfs(const HomeFwdPfsFile* files, uint32_t count,
                            uint8_t** out_buf, size_t* out_sz);

// Build Control RomFS with control.nacp + all 16 official HOS icon_<Lang>.dat entries
// sharing a single JPEG payload offset.
bool homeFwdBuildControlRomfs(const uint8_t* nacp, size_t nacp_sz,
                              const uint8_t* icon, size_t icon_sz,
                              uint8_t** out_buf, size_t* out_sz);

// Build a plain (encryption_type = 1) PFS0 NCA section + 0x200 FS header.
bool homeFwdBuildPfsSection(const uint8_t* pfs0, size_t pfs0_sz,
                            HomeFwdNcaSection* out_sec);

// Build a plain (encryption_type = 1) 6-level IVFC RomFS NCA section + 0x200 FS header,
// with unaligned hash-table level sizes matching HOS / SeedSwap / sw2-nro-forwarder.
bool homeFwdBuildIvfcSection(const uint8_t* romfs, size_t romfs_sz,
                             HomeFwdNcaSection* out_sec);

// Stamp SeedSwCV code-verification mark into plaintext NCA3 header [0x000..0x1FF].
void homeFwdStampSeedSwCv(uint8_t hdr[0xC00], const uint8_t donor_code_info[0x1a4]);

// Assemble a plaintext NCA3 with 1..4 sections (section_table[i]+8 = 0, key_gen_old = 1).
// Computes out_hdr_hash = SHA-256(hdr[0x200..0x400]) before optional SeedSwCV stamping.
// Header encryption is left to the caller (or omitted for plain NSP export / host verification).
bool homeFwdBuildPlainNca(uint64_t title_id, uint8_t content_type,
                          const HomeFwdNcaSection* sections, uint32_t section_count,
                          const uint8_t* donor_code_info,
                          uint8_t** out_nca, size_t* out_sz,
                          uint8_t out_hdr_hash[32]);

// Build packaged Application_<tid>.cnmt (0xC0 bytes) referencing Program & Control NCAs.
void homeFwdBuildCnmt(uint64_t title_id,
                      const uint8_t prog_sha[32], uint64_t prog_sz,
                      const uint8_t ctrl_sha[32], uint64_t ctrl_sz,
                      uint8_t out_cnmt[0xC0]);

// Build 96-byte NCM ContentMetaDatabase record (Meta + Program + Control).
// Sets ContentMetaPlatform = Ounce (1) for 04... titles while leaving ContentAttributes = 0
// because our NCAs are Switch 1-format NCA3 containers.
void homeFwdBuildNcmMetaRecord(uint64_t title_id,
                               const uint8_t meta_id[16], uint64_t meta_sz,
                               const uint8_t prog_id[16], uint64_t prog_sz,
                               const uint8_t ctrl_id[16], uint64_t ctrl_sz,
                               uint8_t out_rec[96]);

// Normalize/populate control.nacp fields required by HOS & SeedSwap (VideoCapture = 2,
// non-empty publisher, valid save/temp sizes, cleared BCAT, language flags).
void homeFwdFinalizeNacp(uint8_t nacp[0x4000], uint64_t title_id,
                         const char* fallback_name, const char* fallback_author);

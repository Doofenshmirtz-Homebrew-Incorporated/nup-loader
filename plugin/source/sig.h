// SPDX-License-Identifier: GPL-2.0-only
// SeedSwap's signature patches for FS, found and placed by byte patterns (sig.c). The plugin (main.c) applies
// them through kaiHEN RO's FS patch commands (libkaihen's kaihen/patch.h); the PC test (test/sig_test.c)
// applies them to a dump of FS's code.
//
//  SIG_HDR1, SIG_HDR2  FS opens a Switch 1 format NCA whose header fails its fixed-key signature check
//                      (a game installed for HOME with plain keys). Two branches to the error become NOPs.
//  SIG_SAVE            A Switch 2 program's save mounts although its extra data has no signed block, as a
//                      Switch 1 program's already does. One branch becomes a NOP.
//  SIG_CODEINFO        Loader checks a program NCA's header signature with the key in main.npdm, on retail
//                      always. SeedSwap puts a host game's signature in the header it installs and marks the
//                      header (sigcmd.h SIGCMD_CV_*); FS then gives Loader that signature and the host's header
//                      hash. A hook in FS's header summary builder (code in caves, the site a BL to it).
//  SIG_READER          FS's NCA reader: content opened as Switch 2 content that fails is tried again as Switch 1
//                      content and marked as Switch 2 (a Switch 2 game dumped in the Switch 1 format). A wrapper
//                      in caves; the reader's first instruction branches to it.
// Caves are unused 16-byte gaps in FS's code after a function's last instruction.
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum {
    SIG_HDR1 = 1 << 0,
    SIG_HDR2 = 1 << 1,
    SIG_SAVE = 1 << 2,
    SIG_CODEINFO = 1 << 3,
    SIG_READER = 1 << 4,
    SIG_ALL = 0x1f,
    SIG_SITES = 5,
    SIG_MAX_CAVES = 32,
};

// Failures sig.c reports itself, besides the results the callbacks return: module 348 (homebrew), 101 and up.
// Plain numbers, so that the PC test needs no libnx.
#define SIG_RESULT(d) (0x15c | ((d) << 9))
#define SIG_ERR_BAD_INPUT SIG_RESULT(101)   // 2348-0101
#define SIG_ERR_NOT_FOUND SIG_RESULT(102)   // nothing to patch was found
#define SIG_ERR_NO_MEMORY SIG_RESULT(103)
#define SIG_ERR_NO_CAVES SIG_RESULT(104)    // not enough unused gaps near a site

typedef struct {
    void *ctx;
    // Reads FS code at an absolute address.
    int (*read)(void *ctx, uint64_t address, void *out, size_t size);
    // Installs a 4- or 16-byte patch after comparing the bytes there with expected. staging: RO keeps it
    // when its session closes (the programs' caves, which an FS thread may be in). *id is set (>= 0) when RO
    // owns the patch, even if the call failed after the store.
    int (*install)(void *ctx, uint64_t address, const void *expected, const void *replacement, size_t size,
                   bool staging, int *id);
    // Restores the bytes of an installed patch.
    int (*remove)(void *ctx, int id);
} SigOps;

typedef struct {
    uint64_t base, size;              // FS's text
    uint64_t site[SIG_SITES];         // the patched instruction of each feature (0: not found)
    uint32_t original[SIG_SITES];     // its word
    uint64_t caves[SIG_MAX_CAVES];    // the programs' 16-byte caves, each program's together in program order
    int ncaves;
    int first_cave[SIG_SITES];        // a feature's caves in caves[] (count 0: it has no program)
    int cave_count[SIG_SITES];
    uint32_t found;                   // features whose code was found
    uint32_t on;                      // features installed now
    uint32_t staged;                  // features whose program is in its caves (it stays there until FS exits)
    int site_id[SIG_SITES];           // installed patches (-1: none)
    int cave_id[SIG_MAX_CAVES];
    int result;                       // the last failure, 0 if none
    char why[96];                     // and what failed
} Sig;

// Reads FS's text (base, size) and finds what each feature patches. Features whose code is not there exactly
// once, or whose program finds no caves, stay out of found. Returns 0 when at least one was found.
int sig_locate(Sig *s, const SigOps *ops, uint64_t base, uint64_t size);
// Brings the installed features to want (a mask of found ones): installs the missing ones, removes the others.
// The reader's entry goes in last and comes out first; a program's caves stay staged once written.
int sig_set(Sig *s, const SigOps *ops, uint32_t want);
// Feature f's program as it is written into its caves (s->cave_count[f] caves of 16 bytes); -1 if f has none.
int sig_program(const Sig *s, int f, uint8_t out[][16], int max);
// The 4 bytes each site gets.
uint32_t sig_replacement(const Sig *s, int feature_index);

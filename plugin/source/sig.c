// SPDX-License-Identifier: GPL-2.0-only
// SeedSwap's signature patches for FS (sig.h). Everything is found by bytes, not by offsets, and nothing is
// written unless the bytes there are the expected ones (RO compares them again before each store).
// The patterns come from FS's code with the exFAT driver (text size 0x24e000, SHA-256 8dba242c...); the code
// around them is the same in the build without it, as far as that is known.
#include "sig.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    const char *name;
    uint8_t bytes[32];
    size_t len;
    size_t at;            // the patched word's offset in the pattern
} Pattern;

// In feature order (SIG_HDR1 .. SIG_READER).
static const Pattern PATTERNS[SIG_SITES] = {
    // tbz w0, #0 to the error after the first way to check the NCA header's fixed-key signature
    {"NCA header check 1", {0xa0, 0x02, 0x00, 0x36, 0xe8, 0xfb, 0x45, 0xb9, 0x1f, 0x05, 0x00, 0x71, 0x41, 0x25, 0x00,
                            0x54}, 16, 0},
    // tbz w26, #0 to the error after the second way
    {"NCA header check 2", {0xfa, 0x34, 0x00, 0x36, 0xe0, 0x03, 0x11, 0x91, 0x02, 0x25, 0x80, 0x52, 0xe1, 0x03, 0x1f,
                            0x2a}, 16, 0},
    // cbnz that keeps the error for a Switch 2 program's save without a signed block
    {"save extra data check", {0x09, 0xf9, 0xff, 0xb5, 0xe0, 0x03, 0x1f, 0x2a, 0x68, 0x7e, 0x00, 0xa9, 0xc5, 0xff,
                               0xff, 0x17}, 16, 0},
    // The NCA header summary builder (Switch 1 format headers), after it hashed the header's 0x200..0x3ff:
    // add x3, x21, #0x200; mov w2, #0x20; mov w4, #0x200; mov x1, x19; blr x8; cbnz w0, ...; then the patched
    // str xzr, [x20, #0xfc]!. x21 is the decrypted header, x19 the summary's hash (+0xdc), x20 the summary.
    {"code verification data", {0xa3, 0x02, 0x08, 0x91, 0x02, 0x04, 0x80, 0x52, 0x04, 0x40, 0x80, 0x52, 0xe1, 0x03,
                                0x13, 0xaa, 0x00, 0x01, 0x3f, 0xd6, 0x80, 0x00, 0x00, 0x35, 0x9f, 0xce, 0x0f, 0xf8},
     28, 24},
    // the NCA reader: pacibsp, its frame, and the branch on the content attributes in w4
    {"NCA reader", {0x7f, 0x23, 0x03, 0xd5, 0xff, 0x03, 0x01, 0xd1, 0xfd, 0x7b, 0x02, 0xa9, 0xf4, 0x4f, 0x03, 0xa9,
                    0xfd, 0x83, 0x00, 0x91, 0x88, 0x1c, 0x00, 0x12, 0x1f, 0x05, 0x00, 0x71, 0xa0, 0x01, 0x00, 0x54},
     32, 0},
};

enum { FEATURE_CODEINFO = 3, FEATURE_READER = 4 };

#define NOP 0xd503201fu
#define RET 0xd65f03c0u

// ---- the programs in caves
// K_C19: cbz/cbnz/b.cond with an imm19 at bit 5; K_BACK: b to the program's site + 4
enum { K_RAW, K_B, K_BL, K_C19, K_BACK };
typedef struct {
    uint32_t word;
    uint8_t kind, target;
} Op;

// The reader wrapper (SIG_READER). Called in place of the reader (x0 output slot, x1 storage, x2 x3 keys, w4
// attributes). It calls the reader (CONT: pacibsp, then the reader's second instruction); if that fails for
// attributes 1 (Switch 2 content), it calls it again with attributes 0 (Switch 1 content), and if that works
// it marks the reader as Switch 2 (byte 3 of the object in the output slot) and returns 0. Otherwise the
// first result. The reader's first instruction becomes a B to it.
enum { L_OK = 28, L_FAIL = 30, L_DONE = 31, L_CONT = 36 };
static const Op READER[] = {
    {0xa9bc7bfd, K_RAW, 0},       //  0 stp x29, x30, [sp, #-0x40]!
    {0x910003fd, K_RAW, 0},       //  1 mov x29, sp
    {0xa90153f3, K_RAW, 0},       //  2 stp x19, x20, [sp, #0x10]
    {0xa9025bf5, K_RAW, 0},       //  3 stp x21, x22, [sp, #0x20]
    {0xa90363f7, K_RAW, 0},       //  4 stp x23, x24, [sp, #0x30]
    {0xaa0003f3, K_RAW, 0},       //  5 mov x19, x0
    {0xaa0103f4, K_RAW, 0},       //  6 mov x20, x1
    {0xaa0203f5, K_RAW, 0},       //  7 mov x21, x2
    {0xaa0303f6, K_RAW, 0},       //  8 mov x22, x3
    {0x2a0403f7, K_RAW, 0},       //  9 mov w23, w4
    {0x94000000, K_BL, L_CONT},   // 10 bl CONT
    {0x34000000, K_C19, L_DONE},  // 11 cbz w0, DONE
    {0x12001ee8, K_RAW, 0},       // 12 and w8, w23, #0xff
    {0x7100051f, K_RAW, 0},       // 13 cmp w8, #1
    {0x54000001, K_C19, L_DONE},  // 14 b.ne DONE
    {0xb4000013, K_C19, L_DONE},  // 15 cbz x19, DONE
    {0x2a0003f8, K_RAW, 0},       // 16 mov w24, w0
    {0xaa1303e0, K_RAW, 0},       // 17 mov x0, x19
    {0xaa1403e1, K_RAW, 0},       // 18 mov x1, x20
    {0xaa1503e2, K_RAW, 0},       // 19 mov x2, x21
    {0xaa1603e3, K_RAW, 0},       // 20 mov x3, x22
    {0x12185ee4, K_RAW, 0},       // 21 and w4, w23, #0xffffff00
    {0x94000000, K_BL, L_CONT},   // 22 bl CONT
    {0x35000000, K_C19, L_FAIL},  // 23 cbnz w0, FAIL
    {0xf9400268, K_RAW, 0},       // 24 ldr x8, [x19]
    {0xb4000008, K_C19, L_OK},    // 25 cbz x8, OK
    {0x52800029, K_RAW, 0},       // 26 mov w9, #1
    {0x39000d09, K_RAW, 0},       // 27 strb w9, [x8, #3]
    {0x2a1f03e0, K_RAW, 0},       // 28 OK: mov w0, wzr
    {0x14000000, K_B, L_DONE},    // 29 b DONE
    {0x2a1803e0, K_RAW, 0},       // 30 FAIL: mov w0, w24
    {0xa94363f7, K_RAW, 0},       // 31 DONE: ldp x23, x24, [sp, #0x30]
    {0xa9425bf5, K_RAW, 0},       // 32 ldp x21, x22, [sp, #0x20]
    {0xa94153f3, K_RAW, 0},       // 33 ldp x19, x20, [sp, #0x10]
    {0xa8c47bfd, K_RAW, 0},       // 34 ldp x29, x30, [sp], #0x40
    {RET, K_RAW, 0},              // 35 ret
    {0xd503237f, K_RAW, 0},       // 36 CONT: pacibsp
    {0x14000000, K_BACK, 0},      // 37 b reader + 4
};

// The code verification hook (SIG_CODEINFO). FS builds a summary of each NCA header it opens; for a program NCA
// it gives Loader the signature at summary+0xd4 (offset, size in the header) and the hash at +0xdc (of the
// header's 0x200..0x3ff), and Loader checks that signature over that hash with the key in main.npdm. SeedSwap
// installs a game in clear with a host game's signature and hash, and marks the header (sigcmd.h SIGCMD_CV_*):
// the hook then gives Loader those instead. The mark counts only for the header it was written for (the hash FS
// just took matches the one in it), and only for a place inside the header.
// Called with bl from the site; the builder saved x30 and restores it before it returns. Uses x9..x14 and the
// flags, which the builder doesn't use after the site.
enum { L_CV_DONE = 31 };
static const Op CODEINFO[] = {
    {0xf80fce9f, K_RAW, 0},          //  0 str xzr, [x20, #0xfc]!   (the site's own instruction)
    {0xf94002a9, K_RAW, 0},          //  1 ldr x9, [x21]
    {0xd28caa6a, K_RAW, 0},          //  2 movz x10, #0x6553        x10 = "SeedSwCV"
    {0xf2ac8caa, K_RAW, 0},          //  3 movk x10, #0x6465, lsl #16
    {0xf2ceea6a, K_RAW, 0},          //  4 movk x10, #0x7753, lsl #32
    {0xf2eac86a, K_RAW, 0},          //  5 movk x10, #0x5643, lsl #48
    {0xeb0a013f, K_RAW, 0},          //  6 cmp x9, x10
    {0x54000001, K_C19, L_CV_DONE},  //  7 b.ne DONE
    {0xa9412aa9, K_RAW, 0},          //  8 ldp x9, x10, [x21, #0x10]   the hash the mark was written for
    {0xa940326b, K_RAW, 0},          //  9 ldp x11, x12, [x19]         the hash FS took
    {0xca0b0129, K_RAW, 0},          // 10 eor x9, x9, x11
    {0xca0c014a, K_RAW, 0},          // 11 eor x10, x10, x12
    {0xaa0a0129, K_RAW, 0},          // 12 orr x9, x9, x10
    {0xa9422eaa, K_RAW, 0},          // 13 ldp x10, x11, [x21, #0x20]
    {0xa941366c, K_RAW, 0},          // 14 ldp x12, x13, [x19, #0x10]
    {0xca0c014a, K_RAW, 0},          // 15 eor x10, x10, x12
    {0xca0d016b, K_RAW, 0},          // 16 eor x11, x11, x13
    {0xaa0b014a, K_RAW, 0},          // 17 orr x10, x10, x11
    {0xaa0a0129, K_RAW, 0},          // 18 orr x9, x9, x10
    {0xb5000009, K_C19, L_CV_DONE},  // 19 cbnz x9, DONE
    {0x29412aa9, K_RAW, 0},          // 20 ldp w9, w10, [x21, #8]      the signature's offset and size
    {0x7106015f, K_RAW, 0},          // 21 cmp w10, #0x180
    {0x54000008, K_C19, L_CV_DONE},  // 22 b.hi DONE
    {0x8b0a012b, K_RAW, 0},          // 23 add x11, x9, x10
    {0xf130017f, K_RAW, 0},          // 24 cmp x11, #0xc00
    {0x54000008, K_C19, L_CV_DONE},  // 25 b.hi DONE
    {0xa94332ab, K_RAW, 0},          // 26 ldp x11, x12, [x21, #0x30]  the hash for Loader
    {0xa9443aad, K_RAW, 0},          // 27 ldp x13, x14, [x21, #0x40]
    {0xa900326b, K_RAW, 0},          // 28 stp x11, x12, [x19]
    {0xa9013a6d, K_RAW, 0},          // 29 stp x13, x14, [x19, #0x10]
    {0x293f2a69, K_RAW, 0},          // 30 stp w9, w10, [x19, #-8]
    {RET, K_RAW, 0},                 // 31 DONE: ret
};

typedef struct {
    const Op *op;
    int len;
    uint32_t entry;   // what the site becomes: a B or BL to the first cave
} Program;

#define MAX_PROGRAM 40
static const Program PROGRAMS[SIG_SITES] = {
    [FEATURE_CODEINFO] = {CODEINFO, (int)(sizeof(CODEINFO) / sizeof(*CODEINFO)), 0x94000000},
    [FEATURE_READER] = {READER, (int)(sizeof(READER) / sizeof(*READER)), 0x14000000},
};

static bool terminal(const Op *op) {
    return op->kind == K_B || op->kind == K_BACK || op->word == RET;
}

// Where each instruction goes: cave and slot. A cave holds four instructions; one that the next instruction
// falls through to gets a B to the next cave in its last slot. Returns the number of caves.
static int place(const Program *p, int cave[MAX_PROGRAM], int slot[MAX_PROGRAM], bool link[SIG_MAX_CAVES]) {
    int c = 0, k = 0;
    memset(link, 0, sizeof(bool) * SIG_MAX_CAVES);
    for (int i = 0; i < p->len; i++) {
        if (k == 3 && i != p->len - 1 && !terminal(&p->op[i])) {
            if (c < SIG_MAX_CAVES) link[c] = true;
            c++;
            k = 0;
        }
        cave[i] = c;
        slot[i] = k;
        if (++k == 4) {
            c++;
            k = 0;
        }
    }
    return k ? c + 1 : c;
}

static int caves_needed(int f) {
    int cave[MAX_PROGRAM], slot[MAX_PROGRAM];
    bool link[SIG_MAX_CAVES];
    return PROGRAMS[f].op ? place(&PROGRAMS[f], cave, slot, link) : 0;
}

static uint32_t imm26(uint32_t word, uint64_t from, uint64_t to) {
    return word | ((uint32_t)((int64_t)(to - from) >> 2) & 0x3ffffffu);
}

static uint32_t imm19(uint32_t word, uint64_t from, uint64_t to) {
    return word | (((uint32_t)((int64_t)(to - from) >> 2) & 0x7ffffu) << 5);
}

static void put32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static uint32_t get32(const uint8_t *p) {
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

int sig_program(const Sig *s, int f, uint8_t out[][16], int max) {
    if (f < 0 || f >= SIG_SITES || !PROGRAMS[f].op || !s->site[f]) return -1;
    const Program *p = &PROGRAMS[f];
    int cave[MAX_PROGRAM], slot[MAX_PROGRAM];
    bool link[SIG_MAX_CAVES];
    int n = place(p, cave, slot, link);
    if (n > max || n != s->cave_count[f]) return -1;
    const uint64_t *caves = s->caves + s->first_cave[f];
    memset(out, 0, (size_t)n * 16);
    uint64_t at[MAX_PROGRAM];
    for (int i = 0; i < p->len; i++) at[i] = caves[cave[i]] + (uint64_t)slot[i] * 4;
    for (int i = 0; i < p->len; i++) {
        const Op *op = &p->op[i];
        uint32_t w = op->word;
        switch (op->kind) {
        case K_B:
        case K_BL: w = imm26(w, at[i], at[op->target]); break;
        case K_C19: w = imm19(w, at[i], at[op->target]); break;
        case K_BACK: w = imm26(w, at[i], s->site[f] + 4); break;
        default: break;
        }
        put32(out[cave[i]] + slot[i] * 4, w);
    }
    for (int c = 0; c + 1 < n; c++)
        if (link[c]) put32(out[c] + 12, imm26(0x14000000, caves[c] + 12, caves[c + 1]));
    return n;
}

uint32_t sig_replacement(const Sig *s, int f) {
    if (PROGRAMS[f].op) return imm26(PROGRAMS[f].entry, s->site[f], s->caves[s->first_cave[f]]);
    return NOP;
}

// ---- finding
static bool is_terminator(uint32_t w) {
    return w == RET || w == 0xd65f0fff || w == 0xd65f0bff ||   // ret, retab, retaa
           (w & 0xfc000000) == 0x14000000 ||                  // b
           (w & 0xfffffc1f) == 0xd61f0000;                     // br
}

static void fail(Sig *s, int rc, const char *fmt, const char *what) {
    s->result = rc;
    snprintf(s->why, sizeof(s->why), fmt, what);
}

// FS's code is read in windows of CHUNK bytes, each with a little of its neighbours on either side, so that a
// pattern or a cave's preceding word across a window's edge is seen too
enum { CHUNK = 0x40000, BEFORE = 16, AFTER = 64, REACH = 0x80000 };

static uint64_t dist(uint64_t a, uint64_t b) { return a > b ? a - b : b - a; }

// The caves of feature f's program: 16 unused bytes after a function's last instruction, nearest to its site
// (conditional branches between them reach 1 MiB), not in the last page (kaiHEN's LayeredFS stages its code
// there), not one another program has. Returns 0, a read's failure, or SIG_ERR_NO_CAVES.
static int find_caves(Sig *s, const SigOps *ops, uint8_t *buf, int f) {
    int need = caves_needed(f);
    if (s->ncaves + need > SIG_MAX_CAVES) return SIG_ERR_NO_CAVES;
    uint64_t site = s->site[f] - s->base;
    uint64_t best[SIG_MAX_CAVES];
    int got = 0;
    static const uint8_t zero[16];
    uint64_t lo = site > REACH + 0x10000 ? (site - REACH) & ~(uint64_t)15 : 0x10000;
    uint64_t hi = site + REACH < s->size - 0x1000 ? site + REACH : s->size - 0x1000;
    for (uint64_t off = lo; off < hi; off += CHUNK) {
        uint64_t end = off + CHUNK < hi ? off + CHUNK : hi;
        int rc = ops->read(ops->ctx, s->base + off - BEFORE, buf, (size_t)(end - off + BEFORE));
        if (rc) return rc;
        for (uint64_t o = off; o + 16 <= end; o += 16) {
            const uint8_t *at = buf + BEFORE + (o - off);
            if (memcmp(at, zero, 16) || !is_terminator(get32(at - 4))) continue;
            uint64_t d = dist(o, site);
            if (d >= REACH) continue;
            bool taken = false;
            for (int i = 0; i < s->ncaves; i++) taken |= s->caves[i] == s->base + o;
            if (taken) continue;
            if (got < need) best[got++] = o;
            else {   // keep the nearest
                int far = 0;
                for (int i = 1; i < got; i++)
                    if (dist(best[i], site) > dist(best[far], site)) far = i;
                if (d < dist(best[far], site)) best[far] = o;
            }
        }
    }
    if (got < need) return SIG_ERR_NO_CAVES;
    for (int i = 1; i < got; i++)   // in address order
        for (int j = i; j > 0 && best[j - 1] > best[j]; j--) {
            uint64_t t = best[j];
            best[j] = best[j - 1];
            best[j - 1] = t;
        }
    s->first_cave[f] = s->ncaves;
    s->cave_count[f] = got;
    for (int i = 0; i < got; i++) s->caves[s->ncaves++] = s->base + best[i];
    return 0;
}

int sig_locate(Sig *s, const SigOps *ops, uint64_t base, uint64_t size) {
    memset(s, 0, sizeof(*s));
    for (int i = 0; i < SIG_SITES; i++) s->site_id[i] = -1;
    for (int i = 0; i < SIG_MAX_CAVES; i++) s->cave_id[i] = -1;
    if (!ops || !ops->read || !size || size > 0x1000000 || (base & 0xfff) || (size & 0xfff)) {
        fail(s, SIG_ERR_BAD_INPUT, "%s", "no FS code to look at");
        return s->result;
    }
    s->base = base;
    s->size = size;
    uint8_t *buf = malloc(BEFORE + CHUNK + AFTER);
    if (!buf) {
        fail(s, SIG_ERR_NO_MEMORY, "%s", "no memory for FS's code");
        return s->result;
    }
    int count[SIG_SITES] = {0};
    uint64_t hit[SIG_SITES] = {0};
    // not the last page: kaiHEN's LayeredFS may have made it readable, which splits the mapping there, and a
    // read must stay in one
    const uint64_t scan = size - 0x1000;
    for (uint64_t off = 0; off < scan; off += CHUNK) {
        uint64_t end = off + CHUNK < scan ? off + CHUNK : scan;
        uint64_t we = end + AFTER < scan ? end + AFTER : scan;
        int rc = ops->read(ops->ctx, base + off, buf, (size_t)(we - off));
        if (rc) {
            free(buf);
            fail(s, rc, "%s", "reading FS's code failed");
            return rc;
        }
        for (int f = 0; f < SIG_SITES; f++) {
            const Pattern *p = &PATTERNS[f];
            for (uint64_t o = off; o < end && o + p->len <= we; o += 4)
                if (buf[o - off] == p->bytes[0] && !memcmp(buf + (o - off), p->bytes, p->len)) {
                    if (!count[f]++) {
                        hit[f] = o;
                        s->original[f] = get32(buf + (o - off) + p->at);
                    }
                }
        }
    }
    for (int f = 0; f < SIG_SITES; f++) {
        if (count[f] != 1) continue;
        s->site[f] = base + hit[f] + PATTERNS[f].at;
        s->found |= 1u << f;
    }
    for (int f = 0; f < SIG_SITES; f++) {
        if (!PROGRAMS[f].op || !(s->found & (1u << f))) continue;
        int rc = find_caves(s, ops, buf, f);
        if (rc == SIG_ERR_NO_CAVES) {
            s->found &= ~(1u << f);
            fail(s, rc, "not enough unused space near FS's %s", PATTERNS[f].name);
        } else if (rc) {
            free(buf);
            fail(s, rc, "%s", "reading FS's code failed");
            return rc;
        }
    }
    free(buf);
    if (!s->found) {
        if (!s->result) fail(s, SIG_ERR_NOT_FOUND, "%s", "this FS has none of the code the patches change");
        return s->result;
    }
    return 0;
}

// ---- applying
static int install_word(Sig *s, const SigOps *ops, int f) {
    uint8_t exp[4], rep[4];
    put32(exp, s->original[f]);
    put32(rep, sig_replacement(s, f));
    int id = -1;
    int rc = ops->install(ops->ctx, s->site[f], exp, rep, 4, false, &id);
    if (id >= 0) s->site_id[f] = id;
    if (rc) {
        if (s->site_id[f] >= 0 && !ops->remove(ops->ctx, s->site_id[f])) s->site_id[f] = -1;
        fail(s, rc, "patching the %s failed", PATTERNS[f].name);
        return rc;
    }
    s->on |= 1u << f;
    return 0;
}

static int remove_word(Sig *s, const SigOps *ops, int f) {
    if (s->site_id[f] >= 0) {
        int rc = ops->remove(ops->ctx, s->site_id[f]);
        if (rc) {
            fail(s, rc, "restoring the %s failed", PATTERNS[f].name);
            return rc;
        }
        s->site_id[f] = -1;
    }
    s->on &= ~(1u << f);
    return 0;
}

static int stage_program(Sig *s, const SigOps *ops, int f) {
    uint8_t code[SIG_MAX_CAVES][16];
    int n = sig_program(s, f, code, SIG_MAX_CAVES);
    if (n < 0) {
        fail(s, SIG_ERR_NO_CAVES, "the code for the %s doesn't fit", PATTERNS[f].name);
        return s->result;
    }
    static const uint8_t zero[16];
    int first = s->first_cave[f];
    for (int c = 0; c < n; c++) {
        int id = -1;
        int rc = ops->install(ops->ctx, s->caves[first + c], zero, code[c], 16, true, &id);
        if (id >= 0) s->cave_id[first + c] = id;
        if (rc) {
            // nothing branches into the caves yet: what was written can come out again
            for (int k = c; k >= 0; k--)
                if (s->cave_id[first + k] >= 0 && !ops->remove(ops->ctx, s->cave_id[first + k]))
                    s->cave_id[first + k] = -1;
            fail(s, rc, "writing the code for the %s failed", PATTERNS[f].name);
            return rc;
        }
    }
    s->staged |= 1u << f;
    return 0;
}

int sig_set(Sig *s, const SigOps *ops, uint32_t want) {
    s->result = 0;
    s->why[0] = 0;
    want &= s->found;
    int rc = 0;
    // off first, last feature first (the reader's entry comes out before anything else)
    for (int f = SIG_SITES - 1; f >= 0; f--)
        if ((s->on & (1u << f)) && !(want & (1u << f)) && (rc = remove_word(s, ops, f))) return rc;
    // a program goes into its caves before its site branches there
    for (int f = 0; f < SIG_SITES; f++) {
        if (!(want & (1u << f)) || (s->on & (1u << f))) continue;
        if (PROGRAMS[f].op && !(s->staged & (1u << f)) && (rc = stage_program(s, ops, f))) return rc;
        if ((rc = install_word(s, ops, f))) return rc;
    }
    return 0;
}

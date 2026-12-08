// SPDX-License-Identifier: MIT
#include "elf_loader.h"
#include "fixes.h"
#include "compat_alloc.h"
#include "diag.h"
#include "quirks.h"
#include "hooks.h"
#include "log.h"
#include "trace.h"
#include "zbic.h"

#include <kaihen.h>
#include <malloc.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// KaiHEN RO command that rewrites the calling process's own text (the
// installed libkaihen may predate it).
#ifndef KaihenRoCommand_PatchCode
#define KaihenRoCommand_PatchCode 65021
#endif

typedef struct {
    s64 d_tag;
    u64 d_val;
} NupElf64_Dyn;

typedef struct {
    u32 st_name;
    u8 st_info;
    u8 st_other;
    u16 st_shndx;
    u64 st_value;
    u64 st_size;
} NupElf64_Sym;

typedef struct {
    u64 r_offset;
    u64 r_info;
    s64 r_addend;
} NupElf64_Rela;

#ifndef DT_NULL
#define DT_NULL         0
#endif
#ifndef DT_PLTRELSZ
#define DT_PLTRELSZ     2
#endif
#ifndef DT_PLTGOT
#define DT_PLTGOT       3
#endif
#ifndef DT_HASH
#define DT_HASH         4
#endif
#ifndef DT_STRTAB
#define DT_STRTAB       5
#endif
#ifndef DT_SYMTAB
#define DT_SYMTAB       6
#endif
#ifndef DT_RELA
#define DT_RELA         7
#endif
#ifndef DT_RELASZ
#define DT_RELASZ       8
#endif
#ifndef DT_STRSZ
#define DT_STRSZ        10
#endif
#ifndef DT_INIT
#define DT_INIT         12
#endif
#ifndef DT_FINI
#define DT_FINI         13
#endif
#ifndef DT_JMPREL
#define DT_JMPREL       23
#endif
#ifndef DT_INIT_ARRAY
#define DT_INIT_ARRAY   25
#endif
#ifndef DT_INIT_ARRAYSZ
#define DT_INIT_ARRAYSZ 27
#endif
#ifndef DT_RELRSZ
#define DT_RELRSZ       35
#endif
#ifndef DT_RELR
#define DT_RELR         36
#endif
#ifndef DT_GNU_HASH
#define DT_GNU_HASH     0x6ffffef5
#endif
#ifndef DT_RELACOUNT
#define DT_RELACOUNT    0x6ffffff9
#endif

#ifndef R_AARCH64_ABS64
#define R_AARCH64_ABS64     257
#endif
#ifndef R_AARCH64_GLOB_DAT
#define R_AARCH64_GLOB_DAT  1025
#endif
#ifndef R_AARCH64_JUMP_SLOT
#define R_AARCH64_JUMP_SLOT 1026
#endif
#ifndef R_AARCH64_RELATIVE
#define R_AARCH64_RELATIVE  1027
#endif
#ifndef R_AARCH64_TLSDESC
#define R_AARCH64_TLSDESC   1031
#endif

// Per-thread AArch64 TLSDESC resolver: slot[1] holds base of a 64-slot (64 * 64B = 4KB)
// region; selects a private 64-byte slot per thread by mixing bits of tpidr_el0
// (handles 512B, 4KB, or larger thread-block alignments), preserving all regs except x0.
extern void tlsdesc_resolver(void);
__asm__(
    ".text\n"
    ".align 2\n"
    "tlsdesc_resolver:\n"
    "  stp x1, x2, [sp, #-16]!\n"
    "  ldr x0, [x0, #8]\n"
    "  mrs x1, tpidr_el0\n"
    "  eor x2, x1, x1, lsr #12\n"
    "  ubfx x2, x2, #9, #6\n"
    "  add x0, x0, x2, lsl #6\n"
    "  sub x0, x0, x1\n"
    "  ldp x1, x2, [sp], #16\n"
    "  ret\n"
);

static u8 g_tls_fallback[0x20000] __attribute__((aligned(64)));
static u32 g_tls_cursor = 0;

#ifndef ELF64_R_SYM
#define ELF64_R_SYM(i)   ((u32)((i) >> 32))
#endif
#ifndef ELF64_R_TYPE
#define ELF64_R_TYPE(i)  ((u32)((i) & 0xffffffffu))
#endif
#ifndef ELF64_ST_BIND
#define ELF64_ST_BIND(i) ((i) >> 4)
#endif
#ifndef STB_WEAK
#define STB_WEAK 2
#endif

static u64 page_align(u64 v) {
    return (v + 0xfff) & ~(u64)0xfff;
}

static bool lz4_decompress_block(const u8* src, size_t src_len, u8* dst, size_t dst_len) {
    size_t i = 0, o = 0;
    while (i < src_len) {
        const u8 token = src[i++];
        size_t lit = token >> 4;
        if (lit == 15) {
            u8 b;
            do {
                if (i >= src_len) return false;
                b = src[i++];
                lit += b;
            } while (b == 255);
        }
        if (i + lit > src_len || o + lit > dst_len)
            return false;
        if (lit) {
            memcpy(dst + o, src + i, lit);
            i += lit;
            o += lit;
        }
        if (i >= src_len)
            break;
        if (i + 2 > src_len)
            return false;
        const size_t offset = (size_t)src[i] | ((size_t)src[i + 1] << 8);
        i += 2;
        if (offset == 0 || offset > o)
            return false;
        size_t match = (token & 0x0f) + 4;
        if ((token & 0x0f) == 15) {
            u8 b;
            do {
                if (i >= src_len) return false;
                b = src[i++];
                match += b;
            } while (b == 255);
        }
        if (o + match > dst_len)
            return false;
        size_t s = o - offset;
        for (size_t k = 0; k < match; k++)
            dst[o++] = dst[s++];
    }
    return o == dst_len;
}

static unsigned nso_rank(const char* name) {
    if (strcmp(name, "main") == 0) return 0;
    if (strncmp(name, "subsdk", 6) == 0 && name[6] >= '0' && name[6] <= '9') return 1;
    if (strcmp(name, "sdk") == 0) return 2;
    return 99;
}

static bool nso_before(const NupFileInfo* a, const NupFileInfo* b) {
    const unsigned ra = nso_rank(a->name);
    const unsigned rb = nso_rank(b->name);
    if (ra != rb) return ra < rb;
    if (ra == 1)
        return atoi(a->name + 6) < atoi(b->name + 6);
    return strcmp(a->name, b->name) < 0;
}

// [off, off + size) lies inside the module image, without wrapping.
static bool mod_range_ok(const LoadedModule* mod, u64 off, u64 size) {
    return off <= mod->total_size && size <= mod->total_size - off;
}

// off is a 4-byte aligned instruction offset inside .text, which ends at rodata_off.
static bool mod_text_off_ok(const LoadedModule* mod, u64 off) {
    return off != 0 && (off & 3u) == 0 && off < mod->rodata_off && off < mod->total_size;
}

static bool parse_mod0(LoadedModule* mod) {
    const u8* base = (const u8*)(uintptr_t)mod->nso_base;
    u32 mod_off = 0;
    memcpy(&mod_off, base + 4, 4);
    if (mod_off == 0 || (u64)mod_off + 0x1c > mod->total_size)
        return false;
    if (memcmp(base + mod_off, "MOD0", 4) != 0)
        return false;
    s32 dyn_rel = 0, mod_obj_rel = 0;
    memcpy(&dyn_rel, base + mod_off + 4, 4);
    memcpy(&mod_obj_rel, base + mod_off + 0x18, 4);
    mod->mod0_off = mod_off;
    // Compute the dynamic / module-object offsets in 64-bit and bound them against the
    // image, so a negative rel or an out-of-range value cannot point past total_size.
    // Both are accessed through structs of u64 fields, so they must be 8-byte aligned.
    const s64 dyn_rel64 = (s64)mod_off + (s64)dyn_rel;
    if (dyn_rel64 < 0 || (u64)dyn_rel64 > mod->total_size || (dyn_rel64 & 7) != 0)
        return false;
    mod->dynamic_off = (u64)dyn_rel64;
    const s64 mod_obj64 = (s64)mod_off + (s64)mod_obj_rel;
    mod->module_object_off = (mod_obj_rel && mod_obj64 >= 0 && (u64)mod_obj64 <= mod->total_size &&
                              (mod_obj64 & 7) == 0)
                             ? (u64)mod_obj64 : 0;
    const NupElf64_Dyn* dyn = (const NupElf64_Dyn*)(base + mod->dynamic_off);

    bool has_hash = false, has_rela = false, has_jmprel = false, has_relr = false;
    bool has_init = false, has_fini = false, has_init_array = false;
    u64 rela_off = 0, jmprel_off = 0, relr_off = 0, init_off = 0, fini_off = 0, init_array_off = 0;
    u64 symtab_off = 0, strtab_off = 0;
    for (u32 i = 0; i < 128; i++) {
        // Bound each dynamic entry read against the image size before dereferencing dyn[i].
        if ((u64)mod->dynamic_off + (u64)(i + 1) * sizeof(NupElf64_Dyn) > mod->total_size)
            break;
        if (dyn[i].d_tag == DT_NULL)
            break;
        switch (dyn[i].d_tag) {
        case DT_STRTAB:       strtab_off = dyn[i].d_val; break;
        case DT_SYMTAB:       symtab_off = dyn[i].d_val; break;
        case DT_STRSZ:        mod->strsz = dyn[i].d_val; break;
        case DT_HASH:         has_hash = true; mod->sysv_hash_off = dyn[i].d_val; break;
        case DT_GNU_HASH:     mod->gnu_hash_off = dyn[i].d_val; break;
        case DT_PLTGOT:       mod->pltgot_off = dyn[i].d_val; break;
        case DT_RELACOUNT:    mod->relacount = dyn[i].d_val; break;
        case DT_RELA:         has_rela = true; rela_off = dyn[i].d_val; break;
        case DT_RELASZ:       mod->relasz = dyn[i].d_val; break;
        case DT_RELR:         has_relr = true; relr_off = dyn[i].d_val; break;
        case DT_RELRSZ:       mod->relrsz = dyn[i].d_val; break;
        case DT_JMPREL:       has_jmprel = true; jmprel_off = dyn[i].d_val; break;
        case DT_PLTRELSZ:     mod->pltrelsz = dyn[i].d_val; break;
        case DT_INIT:         has_init = true; init_off = dyn[i].d_val; break;
        case DT_FINI:         has_fini = true; fini_off = dyn[i].d_val; break;
        case DT_INIT_ARRAY:   has_init_array = true; init_array_off = dyn[i].d_val; break;
        case DT_INIT_ARRAYSZ: mod->init_arraysz = dyn[i].d_val; break;
        default: break;
        }
    }
    if (!strtab_off || !symtab_off)
        return false;
    // Every table named by the dynamic section must lie inside the image, and DT_INIT /
    // DT_FINI must point into .text: these are read, written or called later on.
    if (!mod_range_ok(mod, strtab_off, mod->strsz) ||
        (mod->strsz && base[strtab_off + mod->strsz - 1] != 0) ||
        (symtab_off & 7u) != 0 ||
        (has_rela && ((rela_off & 7u) != 0 || !mod_range_ok(mod, rela_off, mod->relasz))) ||
        (has_jmprel && ((jmprel_off & 7u) != 0 || !mod_range_ok(mod, jmprel_off, mod->pltrelsz))) ||
        (has_relr && ((relr_off & 7u) != 0 || !mod_range_ok(mod, relr_off, mod->relrsz))) ||
        (has_init_array && ((init_array_off & 7u) != 0 ||
                            !mod_range_ok(mod, init_array_off, mod->init_arraysz))) ||
        (has_init && !mod_text_off_ok(mod, init_off)) ||
        (has_fini && !mod_text_off_ok(mod, fini_off)))
        return false;
    mod->strtab = (const char*)(base + strtab_off);
    if (has_rela)       mod->rela = base + rela_off;
    if (has_jmprel)     mod->jmprel = base + jmprel_off;
    if (has_relr)       mod->relr = (const u64*)(base + relr_off);
    if (has_init_array) mod->init_array = (const u64*)(base + init_array_off);
    if (has_init)       mod->init_fn = mod->nso_base + init_off;
    if (has_fini)       mod->fini_fn = mod->nso_base + fini_off;
    // A hash table that does not fit in the image is dropped (lookups fall back to a
    // linear symtab scan) instead of being walked or handed to rtld.
    if (has_hash) {
        // SysV hash: nbucket, nchain, then nbucket + nchain words.
        bool hash_ok = (mod->sysv_hash_off & 3u) == 0 && mod_range_ok(mod, mod->sysv_hash_off, 2 * sizeof(u32));
        if (hash_ok) {
            const u32* hash = (const u32*)(base + mod->sysv_hash_off);
            hash_ok = mod_range_ok(mod, mod->sysv_hash_off, (2 + (u64)hash[0] + (u64)hash[1]) * sizeof(u32));
            if (hash_ok)
                mod->sym_count = hash[1];
        }
        if (!hash_ok)
            mod->sysv_hash_off = 0;
    }
    if (!mod->sysv_hash_off && strtab_off > symtab_off)
        mod->sym_count = (u32)((strtab_off - symtab_off) / sizeof(NupElf64_Sym));
    if (!mod_range_ok(mod, symtab_off, (u64)mod->sym_count * sizeof(NupElf64_Sym)))
        return false;
    mod->symtab = base + symtab_off;
    if (mod->gnu_hash_off) {
        // GNU hash: 4-word header, bloom words, buckets, then the chain array. The chain
        // array ends at the terminator of the chain that starts at the highest bucket
        // index; walk it inside the image, since rtld walks it too.
        bool gnu_ok = (mod->gnu_hash_off & 7u) == 0 && mod_range_ok(mod, mod->gnu_hash_off, 4 * sizeof(u32));
        if (gnu_ok) {
            const u32* gh = (const u32*)(base + mod->gnu_hash_off);
            const u32 nbuckets = gh[0], symoffset = gh[1];
            const u64 buckets_off = mod->gnu_hash_off + 4 * sizeof(u32) + (u64)gh[2] * sizeof(u64);
            gnu_ok = nbuckets != 0 && gh[2] != 0 && (gh[2] & (gh[2] - 1)) == 0 && gh[3] < 32 &&
                     mod_range_ok(mod, buckets_off, (u64)nbuckets * sizeof(u32));
            u32 max_idx = 0;
            for (u32 b = 0; gnu_ok && b < nbuckets; b++) {
                const u32 idx = ((const u32*)(base + buckets_off))[b];
                if (idx != 0 && idx < symoffset)
                    gnu_ok = false;
                else if (idx > max_idx)
                    max_idx = idx;
            }
            if (gnu_ok && max_idx != 0) {
                const u64 chains_off = buckets_off + (u64)nbuckets * sizeof(u32);
                u64 n = (u64)(max_idx - symoffset);
                for (;;) {
                    if (!mod_range_ok(mod, chains_off + n * sizeof(u32), sizeof(u32))) {
                        gnu_ok = false;
                        break;
                    }
                    if (((const u32*)(base + chains_off))[n] & 1u)
                        break;
                    n++;
                }
                if (gnu_ok)
                    gnu_ok = mod_range_ok(mod, symtab_off, ((u64)symoffset + n + 1) * sizeof(NupElf64_Sym));
            }
        }
        if (!gnu_ok)
            mod->gnu_hash_off = 0;
    }
    return true;
}

extern void nup_svc_entry(void);
static u32 g_sdk_svc29_off = 0;

u32 elfGetSdkSvc29Off(void) {
    return g_sdk_svc29_off;
}

// Patch ONLY the SVCs that nupSvcDispatch actually intercepts.
// Leaving all other SVCs (e.g. svcReturnFromException, svcBreak, svcArbitrateLock,
// svcQueryMemory, svcExitThread, Switch 2 extended SVCs) untouched keeps them
// 100% native with zero thunk overhead and zero risk to exception/thread handling.
static bool should_patch_svc(u32 imm) {
    switch (imm) {
    case 0x01u: // svcSetHeapSize
    case 0x08u: // svcCreateThread (handle noted for the breadcrumb writer, diag.h)
    case 0x15u: // svcCreateTransferMemory (quirk-gated)
        return imm != 0x15u || g_quirks.tmem_reserve_mb > 0;
    case 0x16u: // svcCloseHandle
    case 0x18u: // svcWaitSynchronization
    case 0x1Fu: // svcConnectToNamedPort
    case 0x21u: // svcSendSyncRequest
    case 0x22u: // svcSendSyncRequestWithUserBuffer
    case 0x23u: // svcSendAsyncRequestWithUserBuffer
    case 0x29u: // svcGetInfo
    case 0x2Cu: // svcMapPhysicalMemory
        return true;
    default:
        return false;
    }
}

#define NSO_SVC_THUNK_PAD 0x1000u

static u32 count_nso_svcs(const u8* text, u32 text_sz) {
    u32 count = 0;
    for (u32 off = 0; off + 4 <= text_sz; off += 4) {
        u32 w = 0;
        memcpy(&w, text + off, 4);
        if ((w & 0xFFE0001Fu) == 0xD4000001u && should_patch_svc((w >> 5) & 0xFFFFu))
            count++;
    }
    return count;
}

static u64 nso_svc_thunk_need(u32 count) {
    return (u64)count * 24ull + 8ull;
}

// Start of the trailing executable slack of .text (before ro_off) that holds `need`
// bytes of thunks, or 0 when it is too small. `shift` is the module's offset in buf.
static u64 nso_svc_trailing_base(const u8* buf, u64 shift, u32 text_sz, u32 ro_off, u64 need) {
    u64 thunk_base = (shift + (u64)text_sz + 7ull) & ~7ull;
    if (thunk_base + need > shift + (u64)ro_off) {
        // text_sz was page-aligned to ro_off: scan backwards for trailing zero padding
        u64 code_end = shift + (u64)ro_off;
        while (code_end > shift + 0x80ull) {
            u32 prev = 0;
            memcpy(&prev, buf + code_end - 4, 4);
            if (prev != 0)
                break;
            code_end -= 4;
        }
        thunk_base = (code_end + 16ull + 7ull) & ~7ull;
    }
    return thunk_base + need <= shift + (u64)ro_off ? thunk_base : 0;
}

// `shift` is where the module starts in buf. ldr:ro maps NRO page 0 ([0..0x1000)) as
// R-- and [0x1000..shift+ro_off) as R-X. When shift > 0x1000 the loader inserted an
// executable pad page [0x1000..shift) for the thunks, because .text had too little
// trailing slack; otherwise the thunks + entry literal go in that slack.
static bool patch_nso_svcs(u8* buf, u64 shift, u32 text_sz, u32 ro_off, const char* name) {
    const u32 count = count_nso_svcs(buf + shift, text_sz);
    if (count == 0)
        return true;

    const u64 need = nso_svc_thunk_need(count);
    const u64 thunk_base = shift > 0x1000ull
        ? (need <= shift - 0x1000ull ? 0x1000ull : 0ull)
        : nso_svc_trailing_base(buf, shift, text_sz, ro_off, need);
    if (!thunk_base) {
        nupLogf("[svc-patch] %s: %u SVC(s) need %lluB, no room for thunks (ts=0x%x rm=0x%x pad=0x%llx)\n",
                name, count, (unsigned long long)need, text_sz, ro_off,
                (unsigned long long)(shift - 0x1000ull));
        return false;
    }
    const u64 lit = thunk_base + (u64)count * 24ull;
    // The first thunk's `ldr x30, literal` is the farthest from the literal and its
    // imm19 only reaches below +1 MiB; past that the offset would spill into other bits.
    if (lit - (thunk_base + 8ull) >= 0x100000ull) {
        nupLogf("[svc-patch] %s: %u SVC(s) too many for the thunk literal range\n", name, count);
        return false;
    }

    u32 idx = 0;
    char sites_log[256] = {};
    size_t spos = 0;
    for (u32 off = 0; off + 4 <= text_sz; off += 4) {
        u32 w = 0;
        memcpy(&w, buf + shift + off, 4);
        if ((w & 0xFFE0001Fu) != 0xD4000001u)
            continue;
        const u32 imm = (w >> 5) & 0xFFFFu;
        if (!should_patch_svc(imm))
            continue;

        const u64 site = shift + off;
        const u64 here = thunk_base + (u64)idx++ * 24ull;
        const s64 dist = (s64)here - (s64)site;
        const s64 back = (s64)(site + 4) - (s64)(here + 20);
        if (dist >= 0x8000000ll || dist < -0x8000000ll ||
            back >= 0x8000000ll || back < -0x8000000ll) {
            nupLogf("[svc-patch] %s: SVC #0x%x at +0x%x out of branch range\n", name, imm, off);
            return false;
        }

        u32 t[6];
        t[0] = 0xA9BF7BF0u;                                                        // stp x16, x30, [sp, #-16]!
        t[1] = 0x52800010u | (imm << 5);                                           // mov w16, #imm
        t[2] = 0x5800001Eu | (u32)((((s64)lit - (s64)(here + 8)) / 4) << 5);       // ldr x30, literal
        t[3] = 0xD63F03C0u;                                                        // blr x30
        t[4] = 0xA8C17BF0u;                                                        // ldp x16, x30, [sp], #16
        t[5] = 0x14000000u | (u32)((back / 4) & 0x3FFFFFFu);                         // b site+4
        memcpy(buf + here, t, sizeof(t));

        const u32 b_insn = 0x14000000u | (u32)((dist / 4) & 0x3FFFFFFu);
        memcpy(buf + site, &b_insn, 4);
        if (imm == 0x29u && strcmp(name, "sdk") == 0)
            g_sdk_svc29_off = off;

        if (spos + 20 < sizeof(sites_log)) {
            int n = snprintf(sites_log + spos, sizeof(sites_log) - spos, " 0x%02x@+0x%x", imm, off);
            if (n > 0) spos += (size_t)n;
        }
    }

    const u64 entry_addr = (u64)(uintptr_t)nup_svc_entry;
    memcpy(buf + lit, &entry_addr, 8);

    nupLogf("[svc-patch] %s: patched %u SVC site(s) (thunks=nro+0x%llx entry=%p):%s\n",
            name, count, (unsigned long long)thunk_base, (void*)(uintptr_t)entry_addr, sites_log);
    return true;
}

u32 elfPatchNroSvcs(u8* nro_buf, u64 nro_size, const char* tag) {
    if (!nro_buf || nro_size < 0x80 || memcmp(nro_buf + 0x10, "NRO0", 4) != 0)
        return 0;
    u32 text_off = 0, text_sz = 0, ro_off = 0;
    memcpy(&text_off, nro_buf + 0x20, 4);
    memcpy(&text_sz,  nro_buf + 0x24, 4);
    memcpy(&ro_off,   nro_buf + 0x28, 4);
    const u64 text_end = (u64)text_off + text_sz;
    if (text_sz == 0 || text_end > nro_size || ro_off < text_end || ro_off > nro_size)
        return 0;

    // Scan for intercepted svc #n instructions after the 0x80-byte NRO header
    const u32 scan_start = (text_off == 0 && text_sz > 0x80u) ? 0x80u : 0u;
    u32 count = 0;
    for (u64 off = scan_start; off + 4ull <= (u64)text_sz; off += 4) {
        u32 w = 0;
        memcpy(&w, nro_buf + text_off + off, 4);
        if ((w & 0xFFE0001Fu) != 0xD4000001u)
            continue;
        const u32 imm = (w >> 5) & 0xFFFFu;
        if (!should_patch_svc(imm))
            continue;
        count++;
    }
    if (count == 0)
        return 0;

    // Find trailing zero-padding at the end of .text before ro_off
    u64 code_end = (u64)text_off + text_sz;
    while (code_end > text_off + 0x80u) {
        u32 prev = 0;
        memcpy(&prev, nro_buf + code_end - 4, 4);
        if (prev != 0)
            break;
        code_end -= 4;
    }
    const u64 thunk_base = (code_end + 7ull) & ~7ull;
    const u64 lit_off = thunk_base + (u64)count * 24ull;
    if (lit_off + 8ull > (u64)ro_off || lit_off + 8ull > nro_size) {
        const u64 slack = (u64)ro_off > thunk_base ? (u64)ro_off - thunk_base : 0;
        nupLogf("[svc-patch] dynamic NRO '%s': %u SVC(s) found but only %lluB slack in .text\n",
                tag ? tag : "nro", count, (unsigned long long)slack);
        return ELF_NRO_PATCH_FAILED;
    }
    // Every site and thunk lies in [text_off + scan_start, lit_off): if that span fits in
    // the +/-128 MiB branch range, all forward and return branches do, so nothing is
    // written to the image unless every site can be patched.
    // The first thunk's `ldr x30, literal` is the farthest from it; its range is +1 MiB.
    if (lit_off - ((u64)text_off + scan_start) >= 0x8000000ull ||
        lit_off - (thunk_base + 8ull) >= 0x100000ull) {
        nupLogf("[svc-patch] dynamic NRO '%s': .text too large for branch thunks\n",
                tag ? tag : "nro");
        return ELF_NRO_PATCH_FAILED;
    }

    u32 idx = 0;
    for (u64 off = scan_start; off + 4ull <= (u64)text_sz && idx < count; off += 4) {
        u32 w = 0;
        memcpy(&w, nro_buf + text_off + off, 4);
        if ((w & 0xFFE0001Fu) != 0xD4000001u)
            continue;
        const u32 imm = (w >> 5) & 0xFFFFu;
        if (!should_patch_svc(imm))
            continue;

        const u64 site = (u64)text_off + off;
        const u64 here = thunk_base + (u64)idx++ * 24ull;
        const s64 dist = (s64)here - (s64)site;
        if (dist >= 0x8000000ll || dist < -0x8000000ll)
            return ELF_NRO_PATCH_FAILED;

        u32 t[6];
        t[0] = 0xA9BF7BF0u;                                                        // stp x16, x30, [sp, #-16]!
        t[1] = 0x52800010u | (imm << 5);                                           // mov w16, #imm
        t[2] = 0x5800001Eu | (u32)((((s64)lit_off - (s64)(here + 8)) / 4) << 5);   // ldr x30, literal
        t[3] = 0xD63F03C0u;                                                        // blr x30
        t[4] = 0xA8C17BF0u;                                                        // ldp x16, x30, [sp], #16
        t[5] = 0x14000000u | (u32)((((s64)(site + 4) - (s64)(here + 20)) / 4) & 0x3FFFFFFu);
        memcpy(nro_buf + here, t, sizeof(t));

        const u32 b_insn = 0x14000000u | (u32)((dist / 4) & 0x3FFFFFFu);
        memcpy(nro_buf + site, &b_insn, 4);
    }

    const u64 entry_addr = (u64)(uintptr_t)nup_svc_entry;
    memcpy(nro_buf + lit_off, &entry_addr, 8);
    nupLogf("[svc-patch] dynamic NRO '%s': patched %u SVC site(s) in .text slack\n",
            tag ? tag : "nro", idx);
    return idx;
}

static FsFileSystem* g_mod_sd = NULL;
static u64 g_mod_tid = 0;
static bool g_mod_enabled = false;
static bool g_mod_scan_logged = false;

void elfSetModContext(FsFileSystem* sd, u64 title_id, bool mods_enabled) {
    g_mod_sd = sd;
    g_mod_tid = title_id;
    g_mod_enabled = mods_enabled;
    g_mod_scan_logged = false;
}

static bool mod_file_exists(FsFileSystem* sd, const char* path) {
    u32 et = 0;
    return sd && path && path[0] &&
           R_SUCCEEDED(nupRawFsGetEntryType(sd, path, &et)) &&
           et == FsDirEntryType_File;
}

static bool mod_dir_exists(FsFileSystem* sd, const char* path) {
    u32 et = 0;
    return sd && path && path[0] &&
           R_SUCCEEDED(nupRawFsGetEntryType(sd, path, &et)) &&
           et == FsDirEntryType_Dir;
}

static int cmp_pack_name(const void* a, const void* b) {
    return strcmp((const char*)a, (const char*)b);
}

static u32 collect_enabled_pack_roots(FsFileSystem* sd, u64 tid,
                                      char out_roots[][0x200], u32 max_roots) {
    if (!sd || !tid || !max_roots) return 0;
    char packs_dir[0x100];
    snprintf(packs_dir, sizeof(packs_dir), "/kaihen/mods/%016llx/packs", (unsigned long long)tid);
    FsDir dir = {};
    if (R_FAILED(nupRawFsOpenDir(sd, packs_dir, FsDirOpenMode_ReadDirs, &dir))) {
        if (!g_mod_scan_logged) {
            nupLogf("[mods] pack root missing or unreadable: '%s'\n", packs_dir);
            g_mod_scan_logged = true;
        }
        return 0;
    }
    char names[16][64];
    u32 ncnt = 0;
    FsDirectoryEntry ents[16];
    s64 got = 0;
    while (ncnt < 16 && R_SUCCEEDED(nupRawDirRead(&dir, &got, ents, 16)) && got > 0) {
        for (s64 i = 0; i < got && ncnt < 16; i++) {
            const char* nm = ents[i].name;
            if (!nm[0] || nm[0] == '.' || nm[0] == '_')
                continue;
            char dis[0x240];
            snprintf(dis, sizeof(dis), "%s/%s/.disabled", packs_dir, nm);
            if (mod_file_exists(sd, dis)) {
                if (!g_mod_scan_logged)
                    nupLogf("[mods] pack disabled by .disabled: '%s/%s'\n", packs_dir, nm);
                continue;
            }
            snprintf(names[ncnt++], sizeof(names[0]), "%.63s", nm);
        }
    }
    serviceClose(&dir.s);
    if (ncnt > 1)
        qsort(names, ncnt, sizeof(names[0]), cmp_pack_name);
    u32 out = 0;
    for (u32 i = 0; i < ncnt && out < max_roots; i++) {
        snprintf(out_roots[out++], 0x200, "%s/%s", packs_dir, names[i]);
    }
    if (!g_mod_scan_logged) {
        nupLogf("[mods] enabled pack count=%u root='%s'\n", out, packs_dir);
        for (u32 i = 0; i < out; i++)
            nupLogf("[mods] pack active: '%s'\n", out_roots[i]);
        g_mod_scan_logged = true;
    }
    return out;
}

static bool find_exefs_override(const char* mod_name, char* out_path, size_t out_sz) {
    if (!g_mod_enabled || !g_mod_sd || !g_mod_tid || !mod_name || !mod_name[0])
        return false;
    // Highest priority: flat /kaihen/mods/<tid>/exefs/<name>
    snprintf(out_path, out_sz, "/kaihen/mods/%016llx/exefs/%s", (unsigned long long)g_mod_tid, mod_name);
    if (mod_file_exists(g_mod_sd, out_path))
        return true;
    // Named packs (last alphabetically wins)
    char packs[12][0x200];
    const u32 pcnt = collect_enabled_pack_roots(g_mod_sd, g_mod_tid, packs, 12);
    for (s32 i = (s32)pcnt - 1; i >= 0; i--) {
        snprintf(out_path, out_sz, "%s/exefs/%s", packs[i], mod_name);
        if (mod_file_exists(g_mod_sd, out_path))
            return true;
    }
    nupLogf("[exefs-mod] no override for '%s'\n", mod_name);
    return false;
}

// --- Cross-module references of pack-supplied ExeFS modules ----------------
// A LayeredFS pack may ship extra modules (for example a total conversion's
// subsdk1) that the title's own ExeFS does not have. Those modules are linked
// as if the pack module sat at one fixed delta from the title's main module:
// their branch displacements and pointer slots address main's image at that
// assumed delta. This loader maps every module wherever ldr:ro places it, so
// such references land off target - usually past the end of main - and fault
// inside the module's constructors. Each reference is recorded here (branch
// targets from IPS patches, plus the pack module's own out-of-module branches)
// and rebased once all modules are loaded.
#define NUP_XREF_MAX 1600

typedef struct {
    u32 mod;      // module index the reference lives in
    u32 off;      // module-relative offset of the branch instruction
    u64 target;   // encoded target as a signed module-relative offset
} NupXref;

static NupXref g_xrefs[NUP_XREF_MAX];
static u32 g_xref_count;

// Record every patched word that is a BL/B whose target leaves the module.
// Base titles have no such branch (verified: unpatched BDSP main has none);
// only a mod's cross-module patch reaches outside.
static void record_xref_words(u32 module_index, const u8* img, u64 img_sz,
                              u64 off, u32 len) {
    for (u32 k = 0; k + 4 <= len; k += 4) {
        const u64 at = off + k;
        u32 w;
        memcpy(&w, img + at, 4);
        const u32 op = w >> 26;
        if (op != 0x25u && op != 0x05u) // BL, B
            continue;
        const s64 disp = ((s64)(s32)(w << 6)) >> 6;
        const s64 target = (s64)at + disp * 4;
        if (target >= 0 && (u64)target < img_sz)
            continue;
        if (g_xref_count >= NUP_XREF_MAX)
            return;
        g_xrefs[g_xref_count].mod = module_index;
        g_xrefs[g_xref_count].off = (u32)at;
        g_xrefs[g_xref_count].target = (u64)target;
        g_xref_count++;
    }
}

static bool apply_ips_file(FsFileSystem* sd, const char* ips_path,
                           u8* nso_mem, u64 nso_mem_sz, const char* mod_name,
                           u32 module_index) {
    FsFile f = {};
    if (R_FAILED(nupRawFsOpenFile(sd, ips_path, FsOpenMode_Read, &f)))
        return false;
    s64 fsz = 0;
    if (R_FAILED(nupRawFileGetSize(&f, &fsz)) || fsz < 8 || fsz > (8 << 20)) {
        serviceClose(&f.s);
        return false;
    }
    u8* data = (u8*)malloc((size_t)fsz);
    if (!data) {
        serviceClose(&f.s);
        return false;
    }
    u64 got = 0;
    Result rc = nupRawFileRead(&f, 0, data, (u64)fsz, &got);
    serviceClose(&f.s);
    if (R_FAILED(rc) || got != (u64)fsz) {
        free(data);
        return false;
    }

    const bool is_ips32 = (memcmp(data, "IPS32", 5) == 0);
    const bool is_ips   = (!is_ips32 && memcmp(data, "PATCH", 5) == 0);
    if (!is_ips && !is_ips32) {
        free(data);
        return false;
    }

    size_t pos = 5;
    u32 hunks = 0;
    u64 patched_bytes = 0;
    while (pos < (size_t)fsz) {
        if (is_ips32) {
            if (pos + 4 <= (size_t)fsz && memcmp(data + pos, "EEOF", 4) == 0)
                break;
            if (pos + 6 > (size_t)fsz) break;
        } else {
            if (pos + 3 <= (size_t)fsz && memcmp(data + pos, "EOF", 3) == 0)
                break;
            if (pos + 5 > (size_t)fsz) break;
        }
        u32 off = 0;
        if (is_ips32) {
            off = ((u32)data[pos] << 24) | ((u32)data[pos + 1] << 16) |
                  ((u32)data[pos + 2] << 8) | (u32)data[pos + 3];
            pos += 4;
        } else {
            off = ((u32)data[pos] << 16) | ((u32)data[pos + 1] << 8) | (u32)data[pos + 2];
            pos += 3;
        }
        u32 sz = ((u32)data[pos] << 8) | (u32)data[pos + 1];
        pos += 2;

        // Switch IPS offsets include the 0x100 NSO header
        if (sz == 0) {
            if (pos + 3 > (size_t)fsz) break;
            const u32 rle_len = ((u32)data[pos] << 8) | (u32)data[pos + 1];
            const u8 rle_val = data[pos + 2];
            pos += 3;
            if (off >= 0x100u && (u64)(off - 0x100u) + rle_len <= nso_mem_sz) {
                memset(nso_mem + (off - 0x100u), rle_val, rle_len);
                record_xref_words(module_index, nso_mem, nso_mem_sz,
                                  off - 0x100u, rle_len);
                hunks++;
                patched_bytes += rle_len;
            }
        } else {
            if (pos + sz > (size_t)fsz) break;
            if (off >= 0x100u && (u64)(off - 0x100u) + sz <= nso_mem_sz) {
                memcpy(nso_mem + (off - 0x100u), data + pos, sz);
                record_xref_words(module_index, nso_mem, nso_mem_sz,
                                  off - 0x100u, sz);
                hunks++;
                patched_bytes += sz;
            }
            pos += sz;
        }
    }
    free(data);
    if (hunks > 0) {
        nupLogf("[ips] applied %s (%u hunk(s), %llu byte(s)) -> %s\n",
                ips_path, hunks, (unsigned long long)patched_bytes, mod_name);
        return true;
    }
    return false;
}

static bool scan_ips_dir_for_build_id(FsFileSystem* sd, const char* dir_path,
                                      const char* bid_trim_up, const char* bid_trim_lo,
                                      const char* bid_full_up, const char* bid_full_lo,
                                      u8* nso_mem, u64 nso_mem_sz, const char* mod_name,
                                      u32 module_index) {
    if (!mod_dir_exists(sd, dir_path))
        return false;
    const char* const cands[4] = { bid_trim_up, bid_trim_lo, bid_full_up, bid_full_lo };
    char p[0x300];
    for (int i = 0; i < 4; i++) {
        if (!cands[i] || !cands[i][0]) continue;
        if (i > 0 && strcmp(cands[i], cands[i - 1]) == 0) continue;
        snprintf(p, sizeof(p), "%s/%s.ips", dir_path, cands[i]);
        if (mod_file_exists(sd, p))
            return apply_ips_file(sd, p, nso_mem, nso_mem_sz, mod_name, module_index);
    }
    return false;
}

static void apply_ips_patches_for_nso(const u8 build_id[32], u8* nso_mem, u64 nso_mem_sz,
                                      const char* mod_name, u32 module_index) {
    if (!g_mod_enabled || !g_mod_sd || !g_mod_tid)
        return;
    // Format full 64-hex and trimmed (Atmosphere standard) Build ID
    int trim_len = 32;
    while (trim_len > 1 && build_id[trim_len - 1] == 0)
        trim_len--;
    char full_up[65], full_lo[65], trim_up[65], trim_lo[65];
    static const char hx_up[] = "0123456789ABCDEF";
    static const char hx_lo[] = "0123456789abcdef";
    for (int i = 0; i < 32; i++) {
        full_up[i * 2] = hx_up[build_id[i] >> 4];
        full_up[i * 2 + 1] = hx_up[build_id[i] & 0xf];
        full_lo[i * 2] = hx_lo[build_id[i] >> 4];
        full_lo[i * 2 + 1] = hx_lo[build_id[i] & 0xf];
    }
    full_up[64] = full_lo[64] = '\0';
    memcpy(trim_up, full_up, (size_t)trim_len * 2); trim_up[trim_len * 2] = '\0';
    memcpy(trim_lo, full_lo, (size_t)trim_len * 2); trim_lo[trim_len * 2] = '\0';
    nupLogf("[ips] module '%s' buildid=%s\n", mod_name, trim_up);

    // 1. Global patch roots: /kaihen/exefs_patches/<mod>/ and /atmosphere/exefs_patches/<mod>/
    static const char* const global_roots[] = {
        "/kaihen/exefs_patches",
        "/atmosphere/exefs_patches",
    };
    bool any_patched = false;
    for (size_t r = 0; r < 2; r++) {
        FsDir d = {};
        if (R_FAILED(nupRawFsOpenDir(g_mod_sd, global_roots[r], FsDirOpenMode_ReadDirs, &d)))
            continue;
        FsDirectoryEntry ents[16];
        s64 got = 0;
        while (R_SUCCEEDED(nupRawDirRead(&d, &got, ents, 16)) && got > 0) {
            for (s64 i = 0; i < got; i++) {
                const char* nm = ents[i].name;
                if (!nm[0] || nm[0] == '.' || nm[0] == '_') continue;
                char sub[0x240];
                snprintf(sub, sizeof(sub), "%s/%s", global_roots[r], nm);
                if (scan_ips_dir_for_build_id(g_mod_sd, sub, trim_up, trim_lo, full_up, full_lo,
                                              nso_mem, nso_mem_sz, mod_name, module_index))
                    any_patched = true;
            }
        }
        serviceClose(&d.s);
    }

    // 2. Named packs: support both the explicit exefs_patches layout and the
    // official Luminescent layout where the Build-ID IPS ships inside exefs/.
    char packs[12][0x200];
    const u32 pcnt = collect_enabled_pack_roots(g_mod_sd, g_mod_tid, packs, 12);
    for (u32 i = 0; i < pcnt; i++) {
        char sub[0x240];
        snprintf(sub, sizeof(sub), "%s/exefs_patches", packs[i]);
        const bool pack_patched = scan_ips_dir_for_build_id(
            g_mod_sd, sub, trim_up, trim_lo, full_up, full_lo, nso_mem, nso_mem_sz,
            mod_name, module_index);
        if (pack_patched) {
            any_patched = true;
        } else {
            snprintf(sub, sizeof(sub), "%s/exefs", packs[i]);
            if (scan_ips_dir_for_build_id(g_mod_sd, sub, trim_up, trim_lo, full_up, full_lo,
                                          nso_mem, nso_mem_sz, mod_name, module_index))
                any_patched = true;
        }
    }

    // 3. Flat title patches: /kaihen/mods/<tid>/exefs_patches/ or exefs/.
    char flat[0x180];
    snprintf(flat, sizeof(flat), "/kaihen/mods/%016llx/exefs_patches", (unsigned long long)g_mod_tid);
    if (scan_ips_dir_for_build_id(g_mod_sd, flat, trim_up, trim_lo, full_up, full_lo,
                                  nso_mem, nso_mem_sz, mod_name, module_index)) {
        any_patched = true;
    } else {
        snprintf(flat, sizeof(flat), "/kaihen/mods/%016llx/exefs", (unsigned long long)g_mod_tid);
        if (scan_ips_dir_for_build_id(g_mod_sd, flat, trim_up, trim_lo, full_up, full_lo,
                                      nso_mem, nso_mem_sz, mod_name, module_index))
            any_patched = true;
    }
    if (!any_patched)
        nupLogf("[ips] no matching patch for '%s' (buildid=%s)\n", mod_name, trim_up);
}

static Result read_nso_source(NupArchive* nup, const NupFileInfo* fi,
                              FsFile* ov_file, bool has_ov,
                              u64 off, void* dst, u64 sz) {
    if (has_ov) {
        u64 got = 0;
        Result rc = nupRawFileRead(ov_file, off, dst, sz, &got);
        if (R_FAILED(rc)) return rc;
        return (got == sz) ? 0 : MAKERESULT(Module_Libnx, LibnxError_IoError);
    }
    return nupReadExefs(nup, fi, off, dst, sz);
}

static Result load_one_nso_ex(NupArchive* nup, const NupFileInfo* fi, u32 index,
                              LoadedModule* out, bool map_executable) {
    memset(out, 0, sizeof(*out));
    snprintf(out->name, sizeof(out->name), "%.31s", fi->name);
    out->extra = fi->extra;

    FsFile ov_file = {};
    bool has_ov = false;
    char ov_path[0x260] = {};
    if (find_exefs_override(fi->name, ov_path, sizeof(ov_path))) {
        nupLogf("[exefs-mod] selected '%s' -> '%s'\n", fi->name, ov_path);
        const Result ov_rc = nupRawFsOpenFile(g_mod_sd, ov_path, FsOpenMode_Read, &ov_file);
        if (R_SUCCEEDED(ov_rc)) {
            has_ov = true;
        } else {
            nupLogf("[exefs-mod] override open failed rc=0x%x; using base '%s'\n", ov_rc, fi->name);
        }
    }

    u8 hdr[0x100];
    Result rc = read_nso_source(nup, fi, &ov_file, has_ov, 0, hdr, sizeof(hdr));
    if (R_FAILED(rc)) {
        if (has_ov) serviceClose(&ov_file.s);
        return rc;
    }
    if (memcmp(hdr, "NSO0", 4) != 0) {
        if (has_ov) serviceClose(&ov_file.s);
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    }

    u32 flags = 0;
    u32 tf, tm, ts, rf, rm, rs, df, dm, ds, bss;
    u32 tc, rc_sz, dc;
    memcpy(&flags, hdr + 0x0c, 4);
    memcpy(&tf, hdr + 0x10, 4); memcpy(&tm, hdr + 0x14, 4); memcpy(&ts, hdr + 0x18, 4);
    memcpy(&rf, hdr + 0x20, 4); memcpy(&rm, hdr + 0x24, 4); memcpy(&rs, hdr + 0x28, 4);
    memcpy(&df, hdr + 0x30, 4); memcpy(&dm, hdr + 0x34, 4); memcpy(&ds, hdr + 0x38, 4);
    memcpy(&bss, hdr + 0x3c, 4);
    memcpy(&tc, hdr + 0x60, 4); memcpy(&rc_sz, hdr + 0x64, 4); memcpy(&dc, hdr + 0x68, 4);

    if (tm != 0 || rm == 0 || dm <= rm || (rm & 0xfff) || (dm & 0xfff)) {
        if (has_ov) serviceClose(&ov_file.s);
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    }

    const u64 text_seg_sz = rm;
    const u64 ro_seg_sz = dm - rm;
    const u64 data_seg_sz = page_align(ds);
    const u64 bss_seg_sz = page_align(bss);
    // Module image at +0x1000 behind the NRO header page. One spare page is allocated
    // so the SVC thunks can get their own executable page in front of the module
    // when .text has too little trailing slack (see patch_nso_svcs).
    u64 nro_img_sz = 0x1000 + text_seg_sz + ro_seg_sz + data_seg_sz;
    const u64 buf_sz = nro_img_sz + NSO_SVC_THUNK_PAD;

    u8* buf = (u8*)memalign(0x1000, (size_t)buf_sz);
    if (!buf) {
        if (has_ov) serviceClose(&ov_file.s);
        return MAKERESULT(Module_Libnx, LibnxError_OutOfMemory);
    }
    memset(buf, 0, (size_t)buf_sz);

    const bool is_zbic = (flags & 0x80u) != 0;
    const u32 foffs[3] = {tf, rf, df};
    const u32 moffs[3] = {tm, rm, dm};
    const u32 dsizes[3] = {ts, rs, ds};
    const u32 csizes[3] = {tc, rc_sz, dc};

    for (int s = 0; s < 3; s++) {
        if (dsizes[s] == 0)
            continue;
        // Bound this segment's decoded size against its slot in buf, so a malformed
        // NSO header (or an override NSO) cannot write past the allocated image.
        const u64 slot_end = (s == 0) ? (u64)rm
                            : (s == 1) ? (u64)dm
                            : (u64)dm + data_seg_sz;
        if ((u64)moffs[s] + dsizes[s] > slot_end) {
            if (has_ov)
                serviceClose(&ov_file.s);
            free(buf);
            return MAKERESULT(Module_Libnx, LibnxError_BadInput);
        }
        u8* dst = buf + 0x1000 + moffs[s];
        if (flags & (1u << s)) {
            u8* tmp = (u8*)malloc(csizes[s]);
            if (!tmp) {
                free(buf);
                return MAKERESULT(Module_Libnx, LibnxError_OutOfMemory);
            }
            rc = read_nso_source(nup, fi, &ov_file, has_ov, foffs[s], tmp, csizes[s]);
            if (R_SUCCEEDED(rc)) {
                const bool dec_ok = is_zbic
                    ? zbicDecompress(dst, dsizes[s], tmp, csizes[s])
                    : lz4_decompress_block(tmp, csizes[s], dst, dsizes[s]);
                if (!dec_ok) {
                    printf("  [!] %s seg[%d] %s decompress failed\n",
                           fi->name, s, is_zbic ? "ZBIC" : "LZ4");
                    consoleUpdate(NULL);
                    rc = MAKERESULT(Module_Libnx, LibnxError_BadInput);
                }
            }
            free(tmp);
            if (R_FAILED(rc)) {
                if (has_ov) serviceClose(&ov_file.s);
                free(buf);
                return rc;
            }
        } else {
            rc = read_nso_source(nup, fi, &ov_file, has_ov, foffs[s], dst, dsizes[s]);
            if (R_FAILED(rc)) {
                if (has_ov) serviceClose(&ov_file.s);
                free(buf);
                return rc;
            }
        }
    }
    if (has_ov)
        serviceClose(&ov_file.s);

    // Apply IPS / IPS32 patches matched by NSO Build ID (hdr + 0x40) BEFORE SVC patching
    apply_ips_patches_for_nso(hdr + 0x40, buf + 0x1000, nro_img_sz - 0x1000, fi->name, index);
    nupFixesApply(g_mod_tid ? g_mod_tid : nup->title_id, fi->name, hdr + 0x40,
                  buf + 0x1000, nro_img_sz - 0x1000, (u32)text_seg_sz);

    // Not enough trailing .text slack for the SVC thunks: move the module up one page
    // so the thunks get an executable page between the header page and the module.
    // The module's own layout (text/ro/data offsets) is unchanged.
    u64 mod_off = 0x1000;
    if (map_executable) {
        const u32 svc_count = count_nso_svcs(buf + mod_off, ts);
        const u64 need = nso_svc_thunk_need(svc_count);
        if (svc_count && need <= NSO_SVC_THUNK_PAD &&
            !nso_svc_trailing_base(buf, mod_off, ts, rm, need)) {
            memmove(buf + mod_off + NSO_SVC_THUNK_PAD, buf + mod_off, (size_t)(nro_img_sz - mod_off));
            memset(buf + mod_off, 0, NSO_SVC_THUNK_PAD);
            mod_off += NSO_SVC_THUNK_PAD;
            nro_img_sz += NSO_SVC_THUNK_PAD;
            nupLogf("[svc-patch] %s: .text slack too small for %u SVC thunk(s); using a pad page before the module\n",
                    fi->name, svc_count);
        }
    }

    memcpy(buf + 0x10, "NRO0", 4);
    const u32 nro_size_u32 = (u32)nro_img_sz;
    const u32 nro_flags_u32 = 1;
    const u32 nro_text_off = 0;
    const u32 nro_text_sz = (u32)(mod_off + text_seg_sz);
    const u32 nro_ro_off = nro_text_sz;
    const u32 nro_ro_sz = (u32)ro_seg_sz;
    const u32 nro_data_off = nro_ro_off + nro_ro_sz;
    const u32 nro_data_sz = (u32)data_seg_sz;
    const u32 nro_bss_sz = (u32)bss_seg_sz;
    memcpy(buf + 0x18, &nro_size_u32, 4);
    memcpy(buf + 0x1c, &nro_flags_u32, 4);
    memcpy(buf + 0x20, &nro_text_off, 4);
    memcpy(buf + 0x24, &nro_text_sz, 4);
    memcpy(buf + 0x28, &nro_ro_off, 4);
    memcpy(buf + 0x2c, &nro_ro_sz, 4);
    memcpy(buf + 0x30, &nro_data_off, 4);
    memcpy(buf + 0x34, &nro_data_sz, 4);
    memcpy(buf + 0x38, &nro_bss_sz, 4);
    memcpy(buf + 0x40, hdr + 0x40, 32);
    buf[0x5f] ^= (u8)(index + 0xa5);

    // Forward the module's header pointers into page 0 of the NRO wrapper so
    // Switch 2 SDK code-segment scans (starting at nro_base) find MOD0 + header2.
    {
        u32* w = (u32*)buf;
        const u32* first = (const u32*)(buf + mod_off);
        w[0] = first[0];
        w[1] = first[1] ? ((u32)mod_off + first[1]) : 0;
        w[2] = first[2] ? ((u32)mod_off + first[2]) : 0;
    }

    if (map_executable) {
        if (!patch_nso_svcs(buf, mod_off, ts, rm, fi->name)) {
            free(buf);
            return MAKERESULT(Module_Libnx, LibnxError_BadInput);
        }

        u8* bss_buf = NULL;
        if (bss_seg_sz) {
            bss_buf = (u8*)memalign(0x1000, (size_t)bss_seg_sz);
            if (!bss_buf) {
                free(buf);
                return MAKERESULT(Module_Libnx, LibnxError_OutOfMemory);
            }
            memset(bss_buf, 0, (size_t)bss_seg_sz);
        }

        u64 nro_base = 0;
        rc = ldrRoLoadNro(&nro_base, (u64)(uintptr_t)buf, nro_img_sz,
                          (u64)(uintptr_t)bss_buf, bss_seg_sz);
        if (R_FAILED(rc)) {
            free(buf);
            free(bss_buf);
            return rc;
        }

        out->nro_base = nro_base;
        out->nso_base = nro_base + mod_off;
        out->src_buf = buf;
        out->src_size = buf_sz;
        out->bss_buf = bss_buf;
        out->bss_size = bss_buf ? bss_seg_sz : 0;
    } else {
        out->nro_base = 0;
        out->nso_base = (u64)(uintptr_t)(buf + 0x1000);
        out->src_buf = buf;
        out->src_size = buf_sz;
        out->bss_buf = NULL;
        out->bss_size = 0;
    }
    out->rodata_off = rm;
    out->rodata_size = ro_seg_sz;
    out->data_mem_off = dm;
    // total_size must not exceed the actually-allocated region. In audit mode
    // (bss_buf == NULL) the bss segment is NOT backed by memory, so counting it
    // here would let parse_mod0() read up to bss_seg_sz bytes past the end of
    // buf. apply_rela_table()/init_module_object() run only after a mapped load
    // with a non-empty BSS, where the full size stays valid.
    out->total_size = dm + data_seg_sz + (out->bss_buf ? bss_seg_sz : 0);

    if (!parse_mod0(out)) {
        if (!map_executable) {
            free(buf);
            out->src_buf = NULL;
        }
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    }
    return 0;
}

static bool mod_nso_exists(FsFileSystem* sd, const char* path) {
    FsFile f = {};
    if (R_FAILED(nupRawFsOpenFile(sd, path, FsOpenMode_Read, &f)))
        return false;
    u8 magic[4] = {};
    u64 got = 0;
    const bool ok = R_SUCCEEDED(nupRawFileRead(&f, 0, magic, sizeof(magic), &got)) &&
                    got == sizeof(magic) && memcmp(magic, "NSO0", 4) == 0;
    serviceClose(&f.s);
    return ok;
}

static void collect_extra_mod_nsos(NupFileInfo* files, u32* count) {
    if (!g_mod_enabled || !g_mod_sd || !g_mod_tid || !files || !count)
        return;

    const char* roots[13] = {};
    u32 root_count = 0;
    char flat[0x180];
    snprintf(flat, sizeof(flat), "/kaihen/mods/%016llx/exefs", (unsigned long long)g_mod_tid);
    roots[root_count++] = flat;

    // A named pack keeps every module it ships under <pack>/exefs, the same
    // layout find_exefs_override() reads single overrides from. Scanning the
    // pack root instead only sees the exefs/romfs directories, so a pack that
    // adds modules the base ExeFS does not have (subsdk1, subsdk9, ...) would
    // silently load none of them.
    char packs[12][0x200];
    char pack_exefs[12][0x220];
    const u32 pcnt = collect_enabled_pack_roots(g_mod_sd, g_mod_tid, packs, 12);
    for (s32 i = (s32)pcnt - 1; i >= 0 && root_count < 13; i--) {
        snprintf(pack_exefs[i], sizeof(pack_exefs[i]), "%s/exefs", packs[i]);
        roots[root_count++] = pack_exefs[i];
    }

    for (u32 r = 0; r < root_count; r++) {
        FsDir dir = {};
        if (R_FAILED(nupRawFsOpenDir(g_mod_sd, roots[r], FsDirOpenMode_ReadFiles, &dir)))
            continue;
        FsDirectoryEntry ents[16];
        s64 got = 0;
        while (R_SUCCEEDED(nupRawDirRead(&dir, &got, ents, 16)) && got > 0) {
            for (s64 i = 0; i < got; i++) {
                const char* name = ents[i].name;
                if (nso_rank(name) >= 99)
                    continue;
                bool present = false;
                for (u32 j = 0; j < *count; j++) {
                    if (strcmp(files[j].name, name) == 0) {
                        present = true;
                        break;
                    }
                }
                if (present)
                    continue;
                char path[0x300];
                snprintf(path, sizeof(path), "%s/%s", roots[r], name);
                if (!mod_nso_exists(g_mod_sd, path))
                    continue;
                if (*count >= MAX_LOADED_MODULES) {
                    nupLogf("[exefs-mod] extra module '%s' ignored: module table full\n", name);
                    continue;
                }
                snprintf(files[*count].name, sizeof(files[*count].name), "%s", name);
                files[*count].size = (u64)ents[i].file_size;
                files[*count].extra = true; // shipped by the pack, not by the title
                nupLogf("[exefs-mod] discovered extra module '%s' from '%s'\n", name, path);
                (*count)++;
            }
        }
        serviceClose(&dir.s);
    }
}

static Result load_nup_modules_ex(ModuleSet* set, NupArchive* nup,
                                  const NupFileInfo* exefs, u32 exefs_count,
                                  bool map_executable) {
    memset(set, 0, sizeof(*set));
    g_xref_count = 0; // references recorded while loading this module set

    NupFileInfo sorted[MAX_LOADED_MODULES];
    u32 n = 0;
    for (u32 i = 0; i < exefs_count; i++) {
        if (nso_rank(exefs[i].name) >= 99)
            continue;
        if (n >= MAX_LOADED_MODULES)
            return MAKERESULT(Module_Libnx, LibnxError_OutOfMemory);
        sorted[n] = exefs[i];
        sorted[n].extra = false; // a module the title itself provides
        n++;
    }
    collect_extra_mod_nsos(sorted, &n);
    if (n == 0)
        return MAKERESULT(Module_Libnx, LibnxError_NotFound);

    for (u32 i = 1; i < n; i++) {
        NupFileInfo key = sorted[i];
        u32 j = i;
        while (j > 0 && nso_before(&key, &sorted[j - 1])) {
            sorted[j] = sorted[j - 1];
            j--;
        }
        sorted[j] = key;
    }

    for (u32 i = 0; i < n; i++) {
        printf("  %s %-8s (%llu KB)...\n",
               map_executable ? "Mapping" : "Reading",
               sorted[i].name, (unsigned long long)(sorted[i].size / 1024));
        consoleUpdate(NULL);
        Result rc = load_one_nso_ex(nup, &sorted[i], i, &set->mods[i], map_executable);
        if (R_FAILED(rc)) {
            if (!map_executable)
                elfUnloadAuditModules(set);
            return rc;
        }
        set->count = i + 1;
    }
    return 0;
}

Result elfLoadNupModules(ModuleSet* set, NupArchive* nup,
                         const NupFileInfo* exefs, u32 exefs_count) {
    return load_nup_modules_ex(set, nup, exefs, exefs_count, true);
}

Result elfLoadNupModulesForAudit(ModuleSet* set, NupArchive* nup,
                                 const NupFileInfo* exefs, u32 exefs_count) {
    return load_nup_modules_ex(set, nup, exefs, exefs_count, false);
}

void elfUnloadAuditModules(ModuleSet* set) {
    if (!set)
        return;
    for (u32 m = 0; m < set->count; m++) {
        LoadedModule* mod = &set->mods[m];
        if (!mod->is_compat) {
            free(mod->src_buf);
            free(mod->bss_buf);
        }
    }
    memset(set, 0, sizeof(*set));
}

static u32 gnu_elf_hash(const char* name) {
    u32 h = 5381u;
    for (const unsigned char* p = (const unsigned char*)name; *p; p++)
        h = (h << 5) + h + *p;
    return h;
}

static u32 sysv_elf_hash(const char* name) {
    u32 h = 0;
    for (const unsigned char* p = (const unsigned char*)name; *p; p++) {
        h = (h << 4) + *p;
        const u32 g = h & 0xf0000000u;
        if (g) h ^= g >> 24;
        h &= ~g;
    }
    return h;
}

static u64 lookup_in_module(const LoadedModule* mod, const char* name, bool* out_weak) {
    if (!mod || !mod->symtab || !mod->strtab || !name || !name[0])
        return 0;
    const NupElf64_Sym* syms = (const NupElf64_Sym*)mod->symtab;
    if (mod->gnu_hash_off && (mod->gnu_hash_off & 7u) == 0 &&
        mod->gnu_hash_off + 16u <= mod->total_size) {
        const u32* gh = (const u32*)((const u8*)(uintptr_t)mod->nso_base + mod->gnu_hash_off);
        const u32 nbuckets = gh[0];
        const u32 symoffset = gh[1];
        const u32 bloom_size = gh[2];
        const u32 bloom_shift = gh[3];
        if (nbuckets > 0 && bloom_size > 0 && symoffset <= mod->sym_count) {
            const u64* bloom = (const u64*)(gh + 4);
            const u32* buckets = (const u32*)(bloom + bloom_size);
            const u32* chains = buckets + nbuckets;
            const u32 hv = gnu_elf_hash(name);
            const u64 word = bloom[(hv / 64u) % bloom_size];
            const u64 mask = (1ULL << (hv & 63u)) | (1ULL << ((hv >> bloom_shift) & 63u));
            if ((word & mask) != mask)
                return 0;
            u32 idx = buckets[hv % nbuckets];
            if (idx < symoffset)
                return 0;
            const u64 chains_off = mod->gnu_hash_off + 4 * sizeof(u32) +
                                   (u64)bloom_size * sizeof(u64) + (u64)nbuckets * sizeof(u32);
            for (; idx < mod->sym_count; idx++) {
                if (!mod_range_ok(mod, chains_off + (u64)(idx - symoffset) * sizeof(u32), sizeof(u32)))
                    break;
                const u32 ch = chains[idx - symoffset];
                if (((ch ^ hv) & ~1u) == 0) {
                    if (syms[idx].st_shndx != 0 && syms[idx].st_value != 0 &&
                        syms[idx].st_name < mod->strsz &&
                        ELF64_ST_BIND(syms[idx].st_info) != 0 &&
                        (syms[idx].st_other & 3) != 1 && (syms[idx].st_other & 3) != 2 &&
                        strcmp(mod->strtab + syms[idx].st_name, name) == 0) {
                        if (out_weak) *out_weak = (ELF64_ST_BIND(syms[idx].st_info) == STB_WEAK);
                        return mod->nso_base + syms[idx].st_value;
                    }
                }
                if (ch & 1u)
                    break;
            }
            return 0;
        }
    }
    if (mod->sysv_hash_off) {
        const u32* ht = (const u32*)((const u8*)(uintptr_t)mod->nso_base + mod->sysv_hash_off);
        const u32 nbucket = ht[0];
        const u32 nchain = ht[1];
        if (nbucket > 0 && nchain <= mod->sym_count + 1) {
            const u32* buckets = ht + 2;
            const u32* chains = buckets + nbucket;
            const u32 hv = sysv_elf_hash(name);
            // A chain longer than nchain entries revisits an index, i.e. it is a cycle in a
            // forged table: stop after nchain steps instead of looping forever.
            u32 i = buckets[hv % nbucket];
            for (u32 steps = 0; i != 0 && i < nchain && i < mod->sym_count && steps < nchain; i = chains[i], steps++) {
                if (syms[i].st_shndx == 0 || syms[i].st_value == 0 || syms[i].st_name >= mod->strsz)
                    continue;
                if (ELF64_ST_BIND(syms[i].st_info) == 0 || (syms[i].st_other & 3) == 1 || (syms[i].st_other & 3) == 2)
                    continue;
                if (strcmp(mod->strtab + syms[i].st_name, name) == 0) {
                    if (out_weak) *out_weak = (ELF64_ST_BIND(syms[i].st_info) == STB_WEAK);
                    return mod->nso_base + syms[i].st_value;
                }
            }
            return 0;
        }
    }
    for (u32 i = 1; i < mod->sym_count; i++) {
        if (syms[i].st_shndx == 0 || syms[i].st_value == 0 || syms[i].st_name >= mod->strsz)
            continue;
        if (ELF64_ST_BIND(syms[i].st_info) == 0 || (syms[i].st_other & 3) == 1 || (syms[i].st_other & 3) == 2)
            continue;
        if (strcmp(mod->strtab + syms[i].st_name, name) == 0) {
            if (out_weak) *out_weak = (ELF64_ST_BIND(syms[i].st_info) == STB_WEAK);
            return mod->nso_base + syms[i].st_value;
        }
    }
    return 0;
}

static u64 find_symbol_impl(const ModuleSet* set, const char* name, bool skip_compat1) {
    if (!set || !name || !name[0])
        return 0;
    u64 weak_addr = 0;
    for (u32 m = 0; m < set->count; m++) {
        const LoadedModule* mod = &set->mods[m];
        if (skip_compat1 && mod->is_compat && strcmp(mod->name, "compat1") == 0)
            continue;
        bool is_weak = false;
        const u64 addr = lookup_in_module(mod, name, &is_weak);
        if (addr) {
            if (is_weak) {
                if (!weak_addr) weak_addr = addr;
            } else {
                return addr;
            }
        }
    }
    return weak_addr;
}

u64 elfFindSymbol(const ModuleSet* set, const char* name) {
    return find_symbol_impl(set, name, false);
}

u64 elfFindSymbolSkipCompat1(const ModuleSet* set, const char* name) {
    return find_symbol_impl(set, name, true);
}

u64 elfFindSymbolAfterAddr(const ModuleSet* set, u64 caller_addr, const char* name,
                           const char** out_caller_mod, const char** out_found_mod) {
    if (out_caller_mod) *out_caller_mod = "?";
    if (out_found_mod) *out_found_mod = "?";
    if (!set || !name || !name[0])
        return 0;
    const u64 clean_caller = caller_addr & ((1ULL << 39) - 1);
    s32 caller_idx = -1;
    for (u32 m = 0; m < set->count; m++) {
        const LoadedModule* mod = &set->mods[m];
        if (clean_caller >= mod->nso_base && clean_caller < mod->nso_base + mod->total_size) {
            caller_idx = (s32)m;
            if (out_caller_mod) *out_caller_mod = mod->name;
            break;
        }
    }
    u64 weak_addr = 0;
    const char* weak_mod = "?";
    for (u32 m = 0; m < set->count; m++) {
        const LoadedModule* mod = &set->mods[m];
        if (caller_idx >= 0) {
            if ((s32)m <= caller_idx)
                continue;
        } else {
            // Caller not inside a tracked module: skip all compat modules so we never loop back
            if (mod->is_compat)
                continue;
        }
        bool is_weak = false;
        const u64 addr = lookup_in_module(mod, name, &is_weak);
        if (addr) {
            if (is_weak) {
                if (!weak_addr) {
                    weak_addr = addr;
                    weak_mod = mod->name;
                }
            } else {
                if (out_found_mod) *out_found_mod = mod->name;
                return addr;
            }
        }
    }
    if (weak_addr && out_found_mod)
        *out_found_mod = weak_mod;
    return weak_addr;
}

typedef struct {
    struct {
        const void* ptr;
        s32 size;
        u32 pad;
    } regions[11];
    s32 region_count;
    u32 pad_b4;
    u64 graphics_ctl;
    u64 movie_ctl;
    u64 audio_ctl;
    u64 misc_ctl;
} NupCompatParam;

_Static_assert(sizeof(NupCompatParam) == 0xd8, "NupCompatParam size");

static alignas(16) NupCompatParam g_compat_param;
static const NupCompatParam* g_kernel_compat_param = NULL;
static bool g_compat_params_inited = false;
static bool g_compat_ctors_ran = false;
static alignas(16) u8 g_dummy_runtime_obj[64];

static void stub_protect_relro(const void* a, const void* b, const void* c, const void* d, const void* e) {
    (void)a; (void)b; (void)c; (void)d; (void)e;
}

static bool stub_false(void) {
    return false;
}

static void unresolved_plt_stub(void) {
    const u64 caller = (u64)(uintptr_t)__builtin_return_address(0);
    nupLogf("!!! CALLED UNRESOLVED PLT STUB from caller=0x%016llx\n", (unsigned long long)caller);
    svcBreak(BreakReason_Panic, caller, 0);
}

// Writes a host compat module's text+rodata (where its dynsym/dynstr live) to the SD card,
// so its code can be disassembled off the console. Copied through a heap buffer: the
// fs service is not handed the code mapping directly.
static void dump_compat_image(const LoadedModule* mod) {
    if (!g_mod_sd || !mod->data_mem_off)
        return;
    char path[64];
    snprintf(path, sizeof(path), "/kaihen/traces/%s.bin", mod->name);
    fsFsCreateDirectory(g_mod_sd, "/kaihen/traces");
    fsFsDeleteFile(g_mod_sd, path);
    const u64 size = mod->data_mem_off;
    FsFile f = {};
    u8* chunk = (u8*)malloc(0x40000);
    Result rc = chunk ? fsFsCreateFile(g_mod_sd, path, 0, 0) : MAKERESULT(Module_Libnx, LibnxError_OutOfMemory);
    if (R_SUCCEEDED(rc))
        rc = nupRawFsOpenFile(g_mod_sd, path, FsOpenMode_Write | FsOpenMode_Append, &f);
    u64 done = 0;
    while (R_SUCCEEDED(rc) && done < size) {
        const u64 n = size - done < 0x40000 ? size - done : 0x40000;
        memcpy(chunk, (const void*)(uintptr_t)(mod->nso_base + done), (size_t)n);
        rc = nupRawFileWrite(&f, (s64)done, chunk, n, FsWriteOption_None);
        done += n;
    }
    if (f.s.session) {
        nupRawFileFlush(&f);
        serviceClose(&f.s);
    }
    nupRawFsCommit(g_mod_sd);
    free(chunk);
    nupLogf("[compat] dump %s -> %s: %llu/%llu bytes rc=0x%x (base=%016llx rodata_off=0x%llx mod0_off=0x%llx)\n",
            mod->name, path, (unsigned long long)done, (unsigned long long)size, rc,
            (unsigned long long)mod->nso_base, (unsigned long long)mod->rodata_off, (unsigned long long)mod->mod0_off);
}

bool elfAttachSwitch1Compat(ModuleSet* set, u64 target_tid, bool target_is_switch1) {
    if (!set || !target_is_switch1)
        return false;
    u64 host_pid = 0;
    svcGetInfo(&host_pid, InfoType_ProgramId, CUR_PROCESS_HANDLE, 0);
    if ((host_pid >> 56) != 0x01) {
        nupLogf("[compat] target=%016llx is Switch 1, but host=%016llx is Switch 2 (no CompatibilityPack mapped)\n",
                (unsigned long long)target_tid, (unsigned long long)host_pid);
        return false;
    }

    g_kernel_compat_param = NULL;
    g_compat_params_inited = false;
    g_compat_ctors_ran = false;
    LoadedModule compat1 = {}, compat2 = {};
    bool got_c1 = false, got_c2 = false;
    const u64 self_pc = (u64)(uintptr_t)&elfAttachSwitch1Compat;

    u64 addr = 0;
    for (int iter = 0; iter < 512; iter++) {
        MemoryInfo mi = {};
        u32 pi = 0;
        if (R_FAILED(svcQueryMemory(&mi, &pi, addr)) || mi.size == 0)
            break;
        const u64 next = mi.addr + mi.size;
        if (next <= addr)
            break;
        addr = next;

        // Check standalone CodeStatic RO pages for kernel's CompatibilityParameter record
        if (mi.type == 3 && mi.perm == 1 && mi.size <= 0x10000) {
            const u64 cand_ptr = *(const u64*)(uintptr_t)(mi.addr + 8);
            if (cand_ptr >= mi.addr && cand_ptr + sizeof(NupCompatParam) <= mi.addr + mi.size) {
                const NupCompatParam* cp = (const NupCompatParam*)(uintptr_t)cand_ptr;
                if (cp->region_count >= 0 && cp->region_count <= 11) {
                    g_kernel_compat_param = cp;
                    nupLogf("[compat] found kernel CompatParam @ 0x%llx (regions=%d gfx=0x%llx mov=0x%llx aud=0x%llx misc=0x%llx)\n",
                            (unsigned long long)cand_ptr, cp->region_count,
                            (unsigned long long)cp->graphics_ctl, (unsigned long long)cp->movie_ctl,
                            (unsigned long long)cp->audio_ctl, (unsigned long long)cp->misc_ctl);
                }
            }
            continue;
        }

        if (mi.type != 3 || mi.perm != 5 || mi.size < 0x1000)
            continue;
        if (self_pc >= mi.addr && self_pc < mi.addr + mi.size)
            continue;
        bool already_loaded = false;
        for (u32 m = 0; m < set->count; m++) {
            if (set->mods[m].nro_base &&
                mi.addr >= set->mods[m].nro_base &&
                mi.addr < set->mods[m].nso_base + set->mods[m].total_size) {
                already_loaded = true;
                break;
            }
        }
        if (already_loaded)
            continue;

        MemoryInfo mi_ro = {}, mi_rw = {};
        u32 pi2 = 0;
        if (R_FAILED(svcQueryMemory(&mi_ro, &pi2, mi.addr + mi.size)) ||
            mi_ro.type != 3 || mi_ro.perm != 1)
            continue;
        if (R_FAILED(svcQueryMemory(&mi_rw, &pi2, mi_ro.addr + mi_ro.size)) ||
            mi_rw.type != 4 || (mi_rw.perm & 3) != 3)
            continue;

        // Check if another CodeMutable region immediately follows (.data + .bss split)
        u64 rw_end = mi_rw.addr + mi_rw.size;
        MemoryInfo mi_rw2 = {};
        if (R_SUCCEEDED(svcQueryMemory(&mi_rw2, &pi2, rw_end)) &&
            mi_rw2.addr == rw_end && mi_rw2.type == 4 && (mi_rw2.perm & 3) == 3) {
            rw_end += mi_rw2.size;
        }

        LoadedModule cand = {};
        cand.is_compat = true;
        cand.nro_base = mi.addr;
        cand.nso_base = mi.addr;
        cand.rodata_off = mi_ro.addr - mi.addr;
        cand.rodata_size = mi_ro.size;
        cand.data_mem_off = mi_rw.addr - mi.addr;
        cand.total_size = rw_end - mi.addr;
        if (!parse_mod0(&cand))
            continue;

        bool dummy_weak = false;
        if (lookup_in_module(&cand, "_ZN2nn6compat6detail25SetCompatibilityParameterEPNS0_22CompatibilityParameterE", &dummy_weak)) {
            snprintf(cand.name, sizeof(cand.name), "compat1");
            compat1 = cand;
            got_c1 = true;
            nupLogf("[compat] discovered compat1 (nnCompatThin) @ %016llx size=0x%llx syms=%u\n",
                    (unsigned long long)cand.nso_base, (unsigned long long)cand.total_size, cand.sym_count);
            addr = rw_end;
        } else if (lookup_in_module(&cand, "_ZN2nn2ro25LookupNextSymbolForCompatEPmPKc", &dummy_weak)) {
            snprintf(cand.name, sizeof(cand.name), "compat2");
            compat2 = cand;
            got_c2 = true;
            nupLogf("[compat] discovered compat2 (nnCompat) @ %016llx size=0x%llx syms=%u\n",
                    (unsigned long long)cand.nso_base, (unsigned long long)cand.total_size, cand.sym_count);
            addr = rw_end;
        } else {
            nupLogf("[compat] skipping host CodeStatic NSO @ %016llx size=0x%llx syms=%u\n",
                    (unsigned long long)cand.nso_base, (unsigned long long)cand.total_size, cand.sym_count);
            addr = rw_end;
        }
    }

    if (g_quirks.dump_compat) {
        if (got_c1) dump_compat_image(&compat1);
        if (got_c2) dump_compat_image(&compat2);
    }
    if (!got_c1 || !got_c2 || set->count + 2 > MAX_LOADED_MODULES) {
        nupLogf("[compat] attach incomplete: got_c1=%d got_c2=%d count=%u\n",
                got_c1 ? 1 : 0, got_c2 ? 1 : 0, set->count);
        return false;
    }

    // Insert [compat1, compat2] right after main, so symbol lookup order is
    // main -> compat1 -> compat2 -> subsdk* -> sdk. compat2 re-implements whole Switch 1
    // libraries under their own names (EGL/GL: 2834 of YouTube's subsdk1 symbols, the
    // movie library in subsdk0); behind the game's subsdks those copies were never used
    // and games ran their Switch 1 GL drivers directly (YouTube: Data Abort in subsdk1
    // under eglMakeCurrent). main stays first: it shares only per-module linker names
    // (end, _init, _fini) with compat1/compat2. compat ctors run separately, so the
    // reverse-order DT_INIT pass (which skips compat modules) is unaffected.
    u32 ins = (set->count > 0 && strcmp(set->mods[0].name, "main") == 0) ? 1u : 0u;
    for (u32 m = set->count; m > ins; m--)
        set->mods[m + 1] = set->mods[m - 1];
    set->mods[ins] = compat1;
    set->mods[ins + 1] = compat2;
    set->count += 2;
    set->has_compat = true;
    return true;
}

static u32 apply_relr(const LoadedModule* mod) {
    if (!mod->relr || !mod->relrsz)
        return 0;
    const u64 count = mod->relrsz / sizeof(u64);
    // Track the target as a module offset so every write can be checked
    // against the mapped image [0, total_size).
    u64 where = 0;
    bool have_where = false;
    u32 applied = 0;
    for (u64 i = 0; i < count; i++) {
        const u64 entry = mod->relr[i];
        if ((entry & 1) == 0) {
            if (entry > mod->total_size || mod->total_size - entry < sizeof(u64)) {
                nupLogf("  WARN RELR target +0x%llx out of range in %s\n",
                        (unsigned long long)entry, mod->name);
                have_where = false;
                continue;
            }
            *(u64*)(uintptr_t)(mod->nso_base + entry) += mod->nso_base;
            where = entry + sizeof(u64);
            have_where = true;
            applied++;
        } else if (have_where) {
            u64 bitmap = entry >> 1;
            for (u64 bit = 0; bitmap != 0; bit++, bitmap >>= 1) {
                if (!(bitmap & 1))
                    continue;
                const u64 off = where + bit * sizeof(u64);
                if (off > mod->total_size || mod->total_size - off < sizeof(u64)) {
                    nupLogf("  WARN RELR target +0x%llx out of range in %s\n",
                            (unsigned long long)off, mod->name);
                    continue;
                }
                *(u64*)(uintptr_t)(mod->nso_base + off) += mod->nso_base;
                applied++;
            }
            where += 63 * sizeof(u64);
        }
    }
    return applied;
}

static bool stub_sdk_mutex_is_locked(const u32* mutex) {
    if (!mutex) return false;
    u64 tls = 0;
    __asm__ volatile("mrs %0, tpidrro_el0" : "=r"(tls));
    if (!tls) return false;
    const u8* tt = *(const u8* const*)(uintptr_t)(tls + 0x1f8);
    if (!tt) return false;
    const u32 cur_handle = *(const u32*)(tt + 0x1b8);
    return cur_handle != 0 && ((*mutex & 0xbfffffffu) == cur_handle);
}

static void apply_rela_table(const ModuleSet* set, const LoadedModule* mod,
                             const NupElf64_Rela* table, u64 bytes,
                             SymbolHookFn hook_fn, u32* unresolved, u32* logged_unres) {
    if (!mod || !table || bytes == 0 || !mod->nso_base ||
        mod->total_size > UINT64_MAX - mod->nso_base)
        return;
    const NupElf64_Sym* syms = (const NupElf64_Sym*)mod->symtab;
    const u64 count = bytes / sizeof(NupElf64_Rela);
    for (u64 i = 0; i < count; i++) {
        const u32 type = ELF64_R_TYPE(table[i].r_info);
        const u32 sym_idx = ELF64_R_SYM(table[i].r_info);
        const u64 off = table[i].r_offset;
        if (off < mod->data_mem_off || off > mod->total_size ||
            mod->total_size - off < sizeof(u64))
            continue;
        u64* slot = (u64*)(uintptr_t)(mod->nso_base + off);

        if (type == R_AARCH64_RELATIVE) {
            *slot = mod->nso_base + (u64)table[i].r_addend;
            continue;
        }
        if (type == R_AARCH64_TLSDESC) {
            if (mod->total_size - off >= 2 * sizeof(u64)) {
                u64 tls_addr = 0;
                if (g_tls_cursor + 0x1000 <= sizeof(g_tls_fallback)) {
                    tls_addr = (u64)(uintptr_t)&g_tls_fallback[g_tls_cursor];
                    g_tls_cursor += 0x1000;
                } else {
                    tls_addr = (u64)(uintptr_t)&g_tls_fallback[0];
                }
                slot[0] = (u64)(uintptr_t)tlsdesc_resolver;
                slot[1] = tls_addr + (u64)table[i].r_addend;
                nupLogf("  reloc TLSDESC in %s @ +0x%llx -> buf=%016llx\n",
                        mod->name, (unsigned long long)off, (unsigned long long)slot[1]);
            }
            continue;
        }
        if (type != R_AARCH64_ABS64 && type != R_AARCH64_GLOB_DAT &&
            type != R_AARCH64_JUMP_SLOT) {
            nupLogf("  WARN unhandled reloc type=%u in %s @ +0x%llx\n",
                    type, mod->name, (unsigned long long)off);
            continue;
        }

        if (sym_idx >= mod->sym_count)
            continue;
        const NupElf64_Sym* sym = &syms[sym_idx];
        const char* name = (sym->st_name < mod->strsz) ? (mod->strtab + sym->st_name) : "";
        u64 addr = 0;
        bool was_hooked = false;
        if (name[0]) {
            const bool is_local_or_hidden = (sym->st_shndx != 0) &&
                (ELF64_ST_BIND(sym->st_info) == 0 || (sym->st_other & 3) != 0);
            const bool is_c1_undef = mod->is_compat && strcmp(mod->name, "compat1") == 0 && sym->st_shndx == 0;
            if (strcmp(name, "_ZN2nn2ro25LookupNextSymbolForCompatEPmPKc") == 0) {
                addr = (u64)(uintptr_t)hooksLookupNextForCompat;
                was_hooked = true;
            } else if (strcmp(name, "_ZN2nn2ro12ProtectRelroEPKvS2_S2_S2_S2_") == 0) {
                addr = (u64)(uintptr_t)stub_protect_relro;
                was_hooked = true;
            } else if (is_local_or_hidden) {
                addr = mod->nso_base + sym->st_value;
            } else {
                addr = is_c1_undef ? elfFindSymbolSkipCompat1(set, name) : elfFindSymbol(set, name);
                if ((mod->is_compat || strcmp(mod->name, "sdk") == 0) && sym->st_shndx == 0) {
                    // Early allocations go to the loader heap until the game's allocator
                    // is up (compat_alloc.h). The sdk's own malloc imports count too:
                    // compat reaches the game's malloc through them (newlocale).
                    const u64 shim = nupCompatAllocBind(name, addr);
                    if (shim) {
                        addr = shim;
                        was_hooked = true;
                    }
                }
                if (!addr && sym->st_shndx != 0)
                    addr = mod->nso_base + sym->st_value;
                if (!addr) {
                    if (strcmp(name, "_ZN2nn2os18SdkAllocateTlsSlotEPNS0_7TlsSlotEPFvmE") == 0)
                        addr = elfFindSymbolSkipCompat1(set, "_ZN2nn2os15AllocateTlsSlotEPNS0_7TlsSlotEPFvmE");
                    else if (strcmp(name, "nnosLockMutex") == 0)
                        addr = elfFindSymbolSkipCompat1(set, "_ZN2nn2os9LockMutexEPNS0_9MutexTypeE");
                    else if (strcmp(name, "nnosUnlockMutex") == 0)
                        addr = elfFindSymbolSkipCompat1(set, "_ZN2nn2os11UnlockMutexEPNS0_9MutexTypeE");
                    else if (strcmp(name, "nnosInitializeMutex") == 0)
                        addr = elfFindSymbolSkipCompat1(set, "_ZN2nn2os15InitializeMutexEPNS0_9MutexTypeEbi");
                    else if (strcmp(name, "_ZN2nn2os12SdkMutexType4LockEv") == 0)
                        addr = elfFindSymbolSkipCompat1(set, "_ZN2nn2os6detail36InternalCriticalSectionImplByHorizon5EnterEv");
                    else if (strcmp(name, "_ZN2nn2os12SdkMutexType6UnlockEv") == 0)
                        addr = elfFindSymbolSkipCompat1(set, "_ZN2nn2os6detail36InternalCriticalSectionImplByHorizon5LeaveEv");
                    else if (strcmp(name, "_ZNK2nn2os12SdkMutexType23IsLockedByCurrentThreadEv") == 0)
                        addr = (u64)(uintptr_t)stub_sdk_mutex_is_locked;
                    else if (strcmp(name, "__nnDetailNintendoSdkRuntimeObjectFile") == 0 ||
                             strcmp(name, "_ZN2nn5album14g_LibraryStateE") == 0)
                        addr = (u64)(uintptr_t)g_dummy_runtime_obj;
                    else if (strcmp(name, "_ZN2nn6socket13IsInitializedEv") == 0)
                        addr = (u64)(uintptr_t)stub_false;
                }
                if (hook_fn) {
                    const u64 real_for_hook = set->has_compat ? elfFindSymbolSkipCompat1(set, name) : addr;
                    const u64 hooked = hook_fn(name, real_for_hook ? real_for_hook : addr);
                    if (hooked) {
                        addr = hooked;
                        was_hooked = true;
                    }
                }
                const bool is_func_reloc = (type == R_AARCH64_JUMP_SLOT) ||
                    (type == R_AARCH64_GLOB_DAT && (sym->st_info & 0xf) == 2 /* STT_FUNC */);
                // A compat module's import (malloc/operator new overrides, stdin, ...) bound
                // to a game module runs before that game's ctors have initialised it.
                if (mod->is_compat && !was_hooked && addr && sym->st_shndx == 0) {
                    for (u32 m = 0; m < set->count; m++) {
                        const LoadedModule* d = &set->mods[m];
                        if (d->is_compat || strcmp(d->name, "sdk") == 0 ||
                            addr < d->nso_base || addr >= d->nso_base + d->total_size)
                            continue;
                        nupLogf("[compat] %s %s import '%s' bound to game module %s+0x%llx\n",
                                mod->name, is_func_reloc ? "func" : "data", name, d->name, (unsigned long long)(addr - d->nso_base));
                        break;
                    }
                }
                if (is_func_reloc && !was_hooked && addr &&
                    nupTraceIsEnabled() && strcmp(mod->name, "sdk") != 0) {
                    const u64 tramp = nupTraceWrapPlt(mod->name, name, addr);
                    if (tramp)
                        addr = tramp;
                }
            }
        } else if (sym->st_shndx != 0) {
            addr = mod->nso_base + sym->st_value;
        }

        if (!addr && ELF64_ST_BIND(sym->st_info) != STB_WEAK) {
            if (unresolved)
                (*unresolved)++;
            if (logged_unres && *logged_unres < 20) {
                (*logged_unres)++;
                nupLogf("  unresolved[%u] in %s: %s\n", *logged_unres, mod->name, name);
            }
            if (type == R_AARCH64_JUMP_SLOT)
                *slot = (u64)(uintptr_t)unresolved_plt_stub;
            continue;
        }
        if (type == R_AARCH64_ABS64)
            *slot = addr + (u64)table[i].r_addend;
        else
            *slot = addr;
    }
}

// rtld ModuleObject layouts (Switch 1 oss-rtld & Switch 2 SDK 20+)
typedef struct NupModObj {
    struct NupModObj* next;
    struct NupModObj* prev;
    void* rela_or_rel_plt;
    void* rela_or_rel;
    u8* module_base;
    void* dynamic;
    u64 is_rela;
    u64 rela_or_rel_plt_size;
    void (*dt_init)(void);
    void (*dt_fini)(void);
    u32* hash_bucket;
    u32* hash_chain;
    char* dynstr;
    void* dynsym;
    u64 dynstr_size;
    void** got;
    u64 rela_dyn_size, rel_dyn_size, rel_count, rela_count, hash_nchain, hash_nbucket;
    void* got_stub_ptr;
} NupModObj;

typedef struct {
    NupModObj* next;
    NupModObj* prev;
    void* rela_plt;
    void* rela;
    void* rel;
    u8* module_base;
    void* dynamic;
    u64 rela_plt_size;
    void (*dt_init)(void);
    void (*dt_fini)(void);
    void* hash_bucket;
    u64 hash_chain;
    char* dynstr;
    void* dynsym;
    u64 dynstr_size;
    void** got;
    u64 rela_dyn_size, rel_dyn_size, rel_count, rela_count;
    u64 hash_nchain;
    u64 hash_nbucket;
    u64 soname;
    u64 size;
    u8 sdk, pad[2], flags;
    u32 pad2;
    u64 stub;
} NupModObj20;

static struct { NupModObj* next; NupModObj* prev; } g_auto_load_list;
static struct { void* next; void* prev; } g_manual_load_list;
static void* g_manual_lookup = NULL;
static u8 g_ro_debug_flag = 0;
static const ModuleSet* g_active_set = NULL;

// DT_RELACOUNT is a raw dynamic-section value handed to the SDK runtime as rela_count,
// which walks that many RELA entries starting at the DT_RELA pointer. Clamp it to both
// the declared DT_RELASZ and the bytes actually present in the module image so a bogus
// count can never drive the runtime past the relocation table.
static u64 modobj_rela_count(const LoadedModule* mod) {
    const u64 entsz = sizeof(NupElf64_Rela);
    if (!mod->rela || mod->relasz < entsz)
        return 0;
    const u64 table = (u64)(uintptr_t)mod->rela;
    if (table < mod->nso_base || table - mod->nso_base > mod->total_size)
        return 0;
    const u64 avail = (mod->total_size - (table - mod->nso_base)) / entsz;
    const u64 declared = mod->relasz / entsz;
    u64 count = mod->relacount;
    if (count > declared)
        count = declared;
    if (count > avail)
        count = avail;
    if (count != mod->relacount)
        nupLogf("  WARN DT_RELACOUNT %llu beyond the .rela table in %s\n",
                (unsigned long long)mod->relacount, mod->name);
    return count;
}

static u64 rtld_auto_lookup(const char* name) {
    if (!g_active_set || !name) return 0;
    return elfFindSymbol(g_active_set, name);
}

// The module object is handed to the SDK/oss runtime, which keeps its GOT pointer. DT_PLTGOT
// comes straight from the untrusted dynamic section and was the only module-object pointer
// copied without a bound: refuse a GOT that leaves the writable data image, so the runtime
// is never given a writable table outside the module.
static void** modobj_got(const LoadedModule* mod) {
    if (!mod->pltgot_off)
        return NULL;
    if (mod->pltgot_off < mod->data_mem_off || mod->pltgot_off > mod->total_size ||
        mod->total_size - mod->pltgot_off < sizeof(void*)) {
        nupLogf("  WARN DT_PLTGOT +0x%llx out of data image in %s\n",
                (unsigned long long)mod->pltgot_off, mod->name);
        return NULL;
    }
    return (void**)(uintptr_t)(mod->nso_base + mod->pltgot_off);
}

static void init_module_object(const LoadedModule* mod) {
    if (!mod->module_object_off || mod->module_object_off < mod->data_mem_off)
        return;
    const u8* base = (const u8*)(uintptr_t)mod->nso_base;
    const u32 first_word = *(const u32*)base;
    void** const got = modobj_got(mod);
    if (first_word == 1 && mod->module_object_off + sizeof(NupModObj20) <= mod->total_size) {
        NupModObj20* o = (NupModObj20*)(uintptr_t)(mod->nso_base + mod->module_object_off);
        memset(o, 0, sizeof(*o));
        o->module_base = (u8*)(uintptr_t)mod->nso_base;
        o->dynamic = (void*)(uintptr_t)(mod->nso_base + mod->dynamic_off);
        o->rela = (void*)mod->rela;
        o->rela_dyn_size = mod->relasz;
        o->rela_count = modobj_rela_count(mod);
        o->rela_plt = (void*)mod->jmprel;
        o->rela_plt_size = mod->pltrelsz;
        o->dt_init = (void (*)(void))(uintptr_t)mod->init_fn;
        o->dt_fini = (void (*)(void))(uintptr_t)mod->fini_fn;
        o->sdk = 20;
        o->flags = 2 | 4;
        if (mod->gnu_hash_off) {
            const u32* h = (const u32*)(base + mod->gnu_hash_off);
            o->hash_bucket = (void*)(h + 4);
            o->hash_chain = h[2];
            o->hash_nchain = h[3];
            o->hash_nbucket = (u64)(uintptr_t)h;
            o->flags |= 16;
        } else if (mod->sysv_hash_off) {
            const u32* h = (const u32*)(base + mod->sysv_hash_off);
            o->hash_nbucket = h[0];
            o->hash_nchain = h[1];
            o->hash_bucket = (void*)(h + 2);
            o->hash_chain = (u64)(uintptr_t)(h + 2 + h[0]);
        }
        o->dynstr = (char*)mod->strtab;
        o->dynstr_size = mod->strsz;
        o->dynsym = (void*)mod->symtab;
        o->got = got;
        o->prev = g_auto_load_list.prev;
        o->next = (NupModObj*)&g_auto_load_list;
        g_auto_load_list.prev->next = (NupModObj*)o;
        g_auto_load_list.prev = (NupModObj*)o;
    } else if (mod->module_object_off + sizeof(NupModObj) <= mod->total_size) {
        NupModObj* o = (NupModObj*)(uintptr_t)(mod->nso_base + mod->module_object_off);
        memset(o, 0, sizeof(*o));
        o->module_base = (u8*)(uintptr_t)mod->nso_base;
        o->dynamic = (void*)(uintptr_t)(mod->nso_base + mod->dynamic_off);
        o->is_rela = 1;
        o->rela_or_rel = (void*)mod->rela;
        o->rela_dyn_size = mod->relasz;
        o->rela_count = modobj_rela_count(mod);
        o->rela_or_rel_plt = (void*)mod->jmprel;
        o->rela_or_rel_plt_size = mod->pltrelsz;
        o->dt_init = (void (*)(void))(uintptr_t)mod->init_fn;
        o->dt_fini = (void (*)(void))(uintptr_t)mod->fini_fn;
        if (mod->sysv_hash_off) {
            const u32* h = (const u32*)(base + mod->sysv_hash_off);
            o->hash_nbucket = h[0];
            o->hash_nchain = h[1];
            o->hash_bucket = (u32*)(h + 2);
            o->hash_chain = (u32*)(h + 2 + h[0]);
        }
        o->dynstr = (char*)mod->strtab;
        o->dynstr_size = mod->strsz;
        o->dynsym = (void*)mod->symtab;
        o->got = got;
        o->prev = g_auto_load_list.prev;
        o->next = (NupModObj*)&g_auto_load_list;
        g_auto_load_list.prev->next = o;
        g_auto_load_list.prev = o;
    }
}

// Collect the pack module's own out-of-module branches (calls back into main),
// then rebase every recorded cross-module reference onto the delta this loader
// actually produced. Without this a pack module's constructors call into
// unmapped memory the moment they run.
static void collect_extra_xrefs(ModuleSet* set) {
    for (u32 m = 0; m < set->count && g_xref_count < NUP_XREF_MAX; m++) {
        const LoadedModule* mod = &set->mods[m];
        if (!mod->extra || !mod->nso_base)
            continue;
        const u8* base = (const u8*)(uintptr_t)mod->nso_base;
        const u64 text = mod->rodata_off ? mod->rodata_off : mod->total_size;
        for (u64 off = 0; off + 4 <= text && g_xref_count < NUP_XREF_MAX; off += 4) {
            u32 w;
            memcpy(&w, base + off, 4);
            const u32 op = w >> 26;
            if (op != 0x25u && op != 0x05u) // BL, B
                continue;
            const s64 disp = ((s64)(s32)(w << 6)) >> 6;
            const s64 target = (s64)off + disp * 4;
            if (target >= 0 && (u64)target < mod->total_size)
                continue;
            g_xrefs[g_xref_count].mod = m;
            g_xrefs[g_xref_count].off = (u32)off;
            g_xrefs[g_xref_count].target = (u64)target;
            g_xref_count++;
        }
        if (g_xref_count >= NUP_XREF_MAX)
            nupLogf("[xref] '%s' has more cross-module branches than %u; "
                    "the rest stay unrebased\n", mod->name, NUP_XREF_MAX);
    }
}

// The assumed delta is recoverable: every cross-module branch lands on one of
// the pack module's exported functions, so (target - symbol value) repeats for
// most references and the mode is the delta the module was linked against.
static u64 vote_assumed_delta(const ModuleSet* set) {
    u64 cand[64];
    u32 votes[64];
    u32 ncand = 0;
    for (u32 r = 0; r < g_xref_count; r++) {
        const s64 target = (s64)g_xrefs[r].target;
        for (u32 d = 0; d < set->count; d++) {
            const LoadedModule* dst = &set->mods[d];
            if (d == g_xrefs[r].mod || !dst->extra)
                continue;
            const NupElf64_Sym* syms = (const NupElf64_Sym*)dst->symtab;
            if (!syms || !dst->sym_count)
                continue;
            for (u32 i = 1; i < dst->sym_count; i++) {
                if (syms[i].st_shndx == 0 || syms[i].st_value == 0 ||
                    syms[i].st_value >= dst->total_size)
                    continue;
                if (ELF64_ST_BIND(syms[i].st_info) == 0 ||
                    (syms[i].st_other & 3) == 1 || (syms[i].st_other & 3) == 2)
                    continue;
                const s64 delta = target - (s64)syms[i].st_value;
                if (delta <= 0 || delta >= ((s64)1 << 40))
                    continue;
                u32 k = 0;
                for (; k < ncand; k++) {
                    if (cand[k] == (u64)delta) break;
                }
                if (k == ncand) {
                    if (ncand >= 64) continue;
                    cand[ncand] = (u64)delta;
                    votes[ncand] = 0;
                    ncand++;
                }
                votes[k]++;
            }
        }
    }
    u64 best = 0;
    u32 best_votes = 0;
    for (u32 k = 0; k < ncand; k++) {
        if (votes[k] > best_votes) {
            best_votes = votes[k];
            best = cand[k];
        }
    }
    return best_votes >= 4 ? best : 0;
}

// Rewrites one aligned word of this process's executable text through RO,
// which makes the covering pages writable, verifies the expected bytes, writes
// and maps them executable again. The instruction cache is ours to clean.
static Result roPatchClientText(u64 address, const void* expected,
                                const void* replacement, u32 size) {
    Service ro;
    Result rc = kaihenGetRoSession(&ro);
    if (R_FAILED(rc))
        return rc;
    const struct {
        u64 pid_placeholder;
        u64 address;
        u64 size;
    } in = {0, address, (u64)size};
    rc = serviceDispatchIn(&ro, KaihenRoCommand_PatchCode, in,
                           .buffer_attrs = {SfBufferAttr_HipcMapAlias | SfBufferAttr_In,
                                            SfBufferAttr_HipcMapAlias | SfBufferAttr_In},
                           .buffers = {{expected, size}, {replacement, size}},
                           .in_send_pid = true);
    if (R_SUCCEEDED(rc))
        armICacheInvalidate((void*)(uintptr_t)address, size);
    return rc;
}

static void rebase_cross_module_refs(ModuleSet* set) {
    if (!set || set->count == 0)
        return;
    collect_extra_xrefs(set); // appends to the IPS-recorded references
    if (g_xref_count < 2)
        return;
    bool any_extra = false;
    for (u32 m = 0; m < set->count; m++)
        any_extra = any_extra || set->mods[m].extra;
    if (!any_extra)
        return;
    const u64 assumed = vote_assumed_delta(set);
    if (!assumed)
        return;

    const LoadedModule* main_mod = &set->mods[0]; // rank 0 is always main
    u32 branches = 0, slots = 0, pending = 0;
    bool can_patch_text = true;
    for (u32 r = 0; r < g_xref_count; r++) {
        const NupXref* x = &g_xrefs[r];
        const LoadedModule* src = &set->mods[x->mod];
        const s64 target = (s64)x->target;
        // Offset inside the destination module, from the assumed placement.
        const s64 dest_off = src->extra ? (s64)assumed + target : target - (s64)assumed;
        if (dest_off < 0)
            continue;
        const LoadedModule* dst = NULL;
        if (src->extra) {
            // A pack module's call back into the title lands in main, whose
            // image is much larger than any module that might sort before it.
            if ((u64)dest_off < main_mod->total_size)
                dst = main_mod;
        } else {
            for (u32 d = 0; d < set->count; d++) {
                const LoadedModule* c = &set->mods[d];
                if (c->extra && c->nso_base && (u64)dest_off < c->total_size) {
                    dst = c;
                    break;
                }
            }
        }
        if (!dst || dst == src)
            continue;
        const s64 new_target = dest_off + (s64)dst->nso_base - (s64)src->nso_base;
        const s64 new_disp = new_target - (s64)x->off;
        if (new_disp % 4 != 0)
            continue;
        const s64 imm = new_disp / 4;
        if (imm < -(s64)(1 << 25) || imm >= (s64)(1 << 25))
            continue;
        u32 old_w;
        memcpy(&old_w, (const void*)(uintptr_t)(src->nso_base + x->off), 4);
        const u32 new_w = (old_w & 0xFC000000u) | ((u32)imm & 0x03FFFFFFu);
        if (!can_patch_text) {
            pending++;
            continue;
        }
        const Result prc = roPatchClientText(src->nso_base + x->off, &old_w, &new_w, 4);
        if (R_FAILED(prc)) {
            if (can_patch_text) {
                nupLogf("[xref] text patch rejected at %016llx (rc=0x%x); "
                        "RO has no writable-text command\n",
                        (unsigned long long)(src->nso_base + x->off), prc);
                can_patch_text = false;
            }
            pending++;
            continue;
        }
        branches++;
    }

    // Pointer slots of the pack module: a relative relocation that resolves
    // outside the module is a pointer into main at the assumed placement.
    for (u32 m = 0; m < set->count; m++) {
        const LoadedModule* mod = &set->mods[m];
        if (!mod->extra || !mod->rela || !mod->nso_base)
            continue;
        const NupElf64_Rela* rela = (const NupElf64_Rela*)mod->rela;
        const u32 n = (u32)(mod->relasz / sizeof(NupElf64_Rela));
        for (u32 i = 0; i < n; i++) {
            if ((u32)(rela[i].r_info & 0xffffffffu) != 1027u) // R_AARCH64_RELATIVE
                continue;
            const u64 off = (u64)rela[i].r_offset;
            if (off + 8 > mod->total_size)
                continue;
            u64* slot = (u64*)(uintptr_t)(mod->nso_base + off);
            if (*slot >= mod->nso_base && *slot < mod->nso_base + mod->total_size)
                continue; // stays inside the module
            const s64 m_off = (s64)assumed + (s64)(*slot - mod->nso_base);
            if (m_off < 0 || (u64)m_off >= main_mod->total_size)
                continue;
            *slot = main_mod->nso_base + (u64)m_off;
            slots++;
        }
    }
    u64 extra_base = 0;
    for (u32 m = 0; m < set->count; m++) {
        if (set->mods[m].extra && set->mods[m].nso_base) {
            extra_base = set->mods[m].nso_base;
            break;
        }
    }
    if (pending)
        nupLogf("[xref] %u cross-module branch(es) left unpatched "
                "(RO refused or the text is not writable)\n", pending);
    nupLogf("[xref] pack placement: assumed delta=0x%llx actual=0x%llx; "
            "rebased %u branch(es), %u pointer(s)\n",
            (unsigned long long)assumed,
            (unsigned long long)(extra_base ? extra_base - set->mods[0].nso_base : 0),
            branches, slots);
}

Result elfRelocateAll(ModuleSet* set, SymbolHookFn hook_fn, u32* out_unresolved) {
    u32 unresolved = 0;
    u32 logged_unres = 0;
    g_active_set = set;
    g_auto_load_list.next = g_auto_load_list.prev = (NupModObj*)&g_auto_load_list;
    g_manual_load_list.next = g_manual_load_list.prev = &g_manual_load_list;
    g_manual_lookup = NULL;
    g_ro_debug_flag = 0;
    for (u32 m = 0; m < set->count; m++) {
        const LoadedModule* mod = &set->mods[m];
        const u32 relr_n = apply_relr(mod);
        nupLogf("reloc %s: base=%016llx syms=%u relr=%u rela=%llu jmprel=%llu init=%016llx init_arr=%llu\n",
                mod->name, (unsigned long long)mod->nso_base, mod->sym_count, relr_n,
                (unsigned long long)(mod->relasz / sizeof(NupElf64_Rela)),
                (unsigned long long)(mod->pltrelsz / sizeof(NupElf64_Rela)),
                (unsigned long long)mod->init_fn,
                (unsigned long long)(mod->init_arraysz / sizeof(u64)));
        apply_rela_table(set, mod, (const NupElf64_Rela*)mod->rela, mod->relasz,
                         hook_fn, &unresolved, &logged_unres);
        apply_rela_table(set, mod, (const NupElf64_Rela*)mod->jmprel, mod->pltrelsz,
                         hook_fn, &unresolved, &logged_unres);
        init_module_object(mod);
    }
    rebase_cross_module_refs(set);
    // Wire up rtld's nn::ro::detail globals so nn::ro / unwinder never dereference NULL
    void** p;
    if ((p = (void**)(uintptr_t)elfFindSymbol(set, "_ZN2nn2ro6detail15g_pAutoLoadListE"))) *p = &g_auto_load_list;
    if ((p = (void**)(uintptr_t)elfFindSymbol(set, "_ZN2nn2ro6detail17g_pManualLoadListE"))) *p = &g_manual_load_list;
    if ((p = (void**)(uintptr_t)elfFindSymbol(set, "_ZN2nn2ro6detail34g_pLookupGlobalAutoFunctionPointerE"))) *p = (void*)rtld_auto_lookup;
    if ((p = (void**)(uintptr_t)elfFindSymbol(set, "_ZN2nn2ro6detail36g_pLookupGlobalManualFunctionPointerE"))) *p = &g_manual_lookup;
    if ((p = (void**)(uintptr_t)elfFindSymbol(set, "_ZN2nn2ro6detail14g_pRoDebugFlagE"))) *p = &g_ro_debug_flag;
    if (nupTraceIsEnabled()) {
        nupTraceSetModules(set);
        const u32 used = nupTraceSlotCount();
        const u32 ovf = nupTraceOverflowCount();
        nupLogf("[trace] PLT/GLOB_DAT tracer armed: %u / %u trampoline slots used (overflow=%u)%s\n",
                used, NUP_TRACE_MAX_SLOTS, ovf,
                ovf ? " [WARNING: CAPACITY EXCEEDED]" : "");
    }
    if (out_unresolved)
        *out_unresolved = unresolved;
    return 0;
}

static bool audit_is_fs_aoc(const char* name) {
    return (strncmp(name, "_ZN2nn2fs", 9) == 0 ||
            strncmp(name, "_ZNK2nn2fs", 10) == 0 ||
            strncmp(name, "_ZN2nn3aoc", 10) == 0 ||
            strncmp(name, "_ZNK2nn3aoc", 11) == 0);
}

static u64 audit_resolve_sym(const ModuleSet* set, const LoadedModule* mod,
                             const NupElf64_Sym* sym, const char* name) {
    if (!name || !name[0])
        return sym->st_shndx ? (mod->nso_base + sym->st_value) : 0;
    if (strcmp(name, "_ZN2nn2ro25LookupNextSymbolForCompatEPmPKc") == 0 ||
        strcmp(name, "_ZN2nn2ro12ProtectRelroEPKvS2_S2_S2_S2_") == 0 ||
        strcmp(name, "__nnDetailNintendoSdkRuntimeObjectFile") == 0 ||
        strcmp(name, "_ZN2nn5album14g_LibraryStateE") == 0 ||
        strcmp(name, "_ZN2nn6socket13IsInitializedEv") == 0)
        return 1;
    const bool is_c1_undef = mod->is_compat && strcmp(mod->name, "compat1") == 0 && sym->st_shndx == 0;
    u64 addr = is_c1_undef ? elfFindSymbolSkipCompat1(set, name) : elfFindSymbol(set, name);
    if (!addr) {
        if (strcmp(name, "_ZN2nn2os18SdkAllocateTlsSlotEPNS0_7TlsSlotEPFvmE") == 0)
            addr = elfFindSymbolSkipCompat1(set, "_ZN2nn2os15AllocateTlsSlotEPNS0_7TlsSlotEPFvmE");
        else if (strcmp(name, "nnosLockMutex") == 0)
            addr = elfFindSymbolSkipCompat1(set, "_ZN2nn2os9LockMutexEPNS0_9MutexTypeE");
        else if (strcmp(name, "nnosUnlockMutex") == 0)
            addr = elfFindSymbolSkipCompat1(set, "_ZN2nn2os11UnlockMutexEPNS0_9MutexTypeE");
        else if (strcmp(name, "nnosInitializeMutex") == 0)
            addr = elfFindSymbolSkipCompat1(set, "_ZN2nn2os15InitializeMutexEPNS0_9MutexTypeEbi");
        else if (strcmp(name, "_ZN2nn2os12SdkMutexType4LockEv") == 0)
            addr = elfFindSymbolSkipCompat1(set, "_ZN2nn2os6detail36InternalCriticalSectionImplByHorizon5EnterEv");
        else if (strcmp(name, "_ZN2nn2os12SdkMutexType6UnlockEv") == 0)
            addr = elfFindSymbolSkipCompat1(set, "_ZN2nn2os6detail36InternalCriticalSectionImplByHorizon5LeaveEv");
        else if (strcmp(name, "_ZNK2nn2os12SdkMutexType23IsLockedByCurrentThreadEv") == 0)
            addr = (u64)(uintptr_t)stub_sdk_mutex_is_locked;
    }
    return addr;
}

static void audit_collect_table(const ModuleSet* set, const LoadedModule* mod,
                                const NupElf64_Rela* table, u64 bytes,
                                u8* seen_bits, int pass, ElfAuditSummary* sum) {
    if (!table || bytes == 0 || !mod->symtab || !mod->strtab)
        return;
    const bool is_sdk = (strcmp(mod->name, "sdk") == 0);
    if (pass > 0 && is_sdk)
        return;
    const NupElf64_Sym* syms = (const NupElf64_Sym*)mod->symtab;
    const u64 count = bytes / sizeof(NupElf64_Rela);
    for (u64 i = 0; i < count; i++) {
        const u32 type = ELF64_R_TYPE(table[i].r_info);
        if (type != R_AARCH64_ABS64 && type != R_AARCH64_GLOB_DAT &&
            type != R_AARCH64_JUMP_SLOT)
            continue;
        const u32 sidx = ELF64_R_SYM(table[i].r_info);
        if (sidx >= mod->sym_count)
            continue;
        if (seen_bits && (seen_bits[sidx >> 3] & (1u << (sidx & 7))))
            continue;
        if (seen_bits)
            seen_bits[sidx >> 3] |= (u8)(1u << (sidx & 7));

        const NupElf64_Sym* sym = &syms[sidx];
        const char* name = (sym->st_name < mod->strsz) ? (mod->strtab + sym->st_name) : "";
        if (!name[0])
            continue;

        if (pass == 0) {
            if (sym->st_shndx != 0 || ELF64_ST_BIND(sym->st_info) == STB_WEAK)
                continue;
            if (hooksQueryProvider(name, NULL) != HOOK_PROV_NONE)
                continue;
            if (!audit_resolve_sym(set, mod, sym, name)) {
                sum->unresolved_count++;
                nupLogBufferedf("  [UNRESOLVED] %-8s %s\n", mod->name, name);
            }
        } else if (pass == 1) {
            if (!audit_is_fs_aoc(name))
                continue;
            if (hooksQueryProvider(name, NULL) != HOOK_PROV_NONE)
                continue;
            sum->unhooked_fs_aoc++;
        } else if (pass == 2) {
            const HookProviderKind prov = hooksQueryProvider(name, NULL);
            if (prov != HOOK_PROV_NONE) {
                sum->hooked_count++;
                nupLogBufferedf("  [HOOKED:%-5s] %-8s %s\n",
                                hooksProviderName(prov), mod->name, name);
            }
        } else if (pass == 3) {
            if (hooksQueryProvider(name, NULL) != HOOK_PROV_NONE)
                continue;
            if (!audit_resolve_sym(set, mod, sym, name))
                continue;
            const bool is_fn = (type == R_AARCH64_JUMP_SLOT) ||
                (type == R_AARCH64_GLOB_DAT && (sym->st_info & 0xf) == 2);
            if (is_fn && nupTraceShouldWrap(mod->name, name)) {
                sum->traced_count++;
            } else {
                sum->native_count++;
            }
        }
    }
}

void elfRunStaticAudit(const ModuleSet* set, const NupRuntimeCapabilities* caps,
                       SymbolHookFn hook_fn, ElfAuditSummary* out_summary) {
    (void)hook_fn;
    ElfAuditSummary sum;
    memset(&sum, 0, sizeof(sum));
    if (!set)
        return;

    sum.module_count = set->count;
    sum.has_compat = set->has_compat;

    nupLogBufferedf("\n--- MODULES (%u, compat=%d) ---\n", set->count, set->has_compat ? 1 : 0);
    for (u32 m = 0; m < set->count; m++) {
        const LoadedModule* mod = &set->mods[m];
        const u32 first_word = mod->nso_base ? *(const u32*)(uintptr_t)mod->nso_base : 0;
        const bool is_m20 = (first_word == 1 && mod->module_object_off);
        if (is_m20) sum.has_modobj20 = true;
        sum.total_jmprel += (u32)(mod->pltrelsz / sizeof(NupElf64_Rela));
        u32 mod_gdat = 0, mod_tls = 0;
        if (mod->rela && mod->relasz) {
            const NupElf64_Rela* r = (const NupElf64_Rela*)mod->rela;
            const u64 rc = mod->relasz / sizeof(NupElf64_Rela);
            for (u64 i = 0; i < rc; i++) {
                const u32 rt = ELF64_R_TYPE(r[i].r_info);
                if (rt == R_AARCH64_GLOB_DAT) mod_gdat++;
                else if (rt == R_AARCH64_TLSDESC) mod_tls++;
            }
        }
        sum.total_glob_dat += mod_gdat;
        sum.total_tlsdesc += mod_tls;
        nupLogBufferedf("  %-8s size=0x%llx syms=%u rela=%llu gdat=%u tls=%u jmprel=%llu init_arr=%llu modobj=%s%s\n",
                        mod->name, (unsigned long long)mod->total_size, mod->sym_count,
                        (unsigned long long)(mod->relasz / sizeof(NupElf64_Rela)),
                        mod_gdat, mod_tls,
                        (unsigned long long)(mod->pltrelsz / sizeof(NupElf64_Rela)),
                        (unsigned long long)(mod->init_arraysz / sizeof(u64)),
                        is_m20 ? "ModObj20" : (mod->module_object_off ? "oss-rtld" : "none"),
                        mod->is_compat ? " [COMPAT]" : "");
    }

    const u64 start5 = elfFindSymbolSkipCompat1(set, "_ZN2nn4init5StartEmmPFvvES2_S2_");
    const u64 start4 = elfFindSymbolSkipCompat1(set, "_ZN2nn4init5StartEmmPFvvES2_");
    const u64 startup = elfFindSymbol(set, "nninitStartup");
    const u64 main_sym = elfFindSymbol(set, "nnMain");
    const u64 init_sdk = elfFindSymbolSkipCompat1(set, "nninitInitializeSdkModule");
    const u64 os_init = elfFindSymbolSkipCompat1(set, "nnosInitialize");
    const u64 set_ex = elfFindSymbol(set, "_ZN2nn2os23SetUserExceptionHandlerEPFvPNS0_17UserExceptionInfoEEPvmS2_");
    const u64 reg_obs = elfFindSymbol(set, "_ZN2nn4diag21RegisterAbortObserverEPNS0_19AbortObserverHolderE");
    const u64 std_alloc2 = elfFindSymbol(set, "_ZN2nn3mem17StandardAllocator10InitializeEPvm");
    const u64 std_alloc3 = elfFindSymbol(set, "_ZN2nn3mem17StandardAllocator10InitializeEPvmb");
    const u64 std_ctor2 = elfFindSymbol(set, "_ZN2nn3mem17StandardAllocatorC1EPvm");
    const u64 rtld_auto = elfFindSymbol(set, "_ZN2nn2ro6detail15g_pAutoLoadListE");
    const u64 nvn_boot = elfFindSymbol(set, "nvnBootstrapLoader");
    const u64 ro_lookup = elfFindSymbol(set, "_ZN2nn2ro12LookupSymbolEPmPKc");
    const u64 ro_mod_lookup = elfFindSymbol(set, "_ZN2nn2ro18LookupModuleSymbolEPmPKNS0_6ModuleEPKc");
    snprintf(sum.entry_kind, sizeof(sum.entry_kind), "%s",
             start5 ? "5arg" : (start4 ? "4arg" : "manual"));

    nupLogBufferedf("\n--- ENTRY, ALLOCATOR & DYNAMIC LOOKUP COVERAGE (entry=%s, ModObj20=%d, TLSDESC=%u) ---\n",
                    sum.entry_kind, sum.has_modobj20 ? 1 : 0, sum.total_tlsdesc);
    nupLogBufferedf("  nn::init::Start(5arg)=%d  (4arg)=%d  nninitStartup=%d  nnMain=%d\n",
                    start5 ? 1 : 0, start4 ? 1 : 0, startup ? 1 : 0, main_sym ? 1 : 0);
    nupLogBufferedf("  nninitInitializeSdkModule=%d  nnosInitialize=%d  SetUserExceptionHandler=%d  AbortObserver=%d\n",
                    init_sdk ? 1 : 0, os_init ? 1 : 0, set_ex ? 1 : 0, reg_obs ? 1 : 0);
    nupLogBufferedf("  StandardAllocator: Init(2arg)=%d  Init(3arg)=%d  Ctor(2arg)=%d  rtld_AutoLoadList=%d\n",
                    std_alloc2 ? 1 : 0, std_alloc3 ? 1 : 0, std_ctor2 ? 1 : 0, rtld_auto ? 1 : 0);
    nupLogBufferedf("  Dynamic lookup providers: nvnBootstrapLoader=%d(proxy)  ro::LookupSymbol=%d(hooked)  ro::LookupModuleSymbol=%d(hooked)\n",
                    nvn_boot ? 1 : 0, ro_lookup ? 1 : 0, ro_mod_lookup ? 1 : 0);

    // Compute exact PLT/GLOB_DAT trace capacity using the exact shared nupTraceShouldWrap predicate
    {
        u32 sel_total = 0, sel_hooked = 0, sel_need = 0;
        for (u32 m = 0; m < set->count; m++) {
            const LoadedModule* mod = &set->mods[m];
            if (strcmp(mod->name, "sdk") == 0 || !mod->symtab || !mod->strtab)
                continue;
            const size_t bits_sz = ((size_t)mod->sym_count + 7u) / 8u;
            u8* seen = bits_sz ? (u8*)calloc(1, bits_sz) : NULL;
            const NupElf64_Sym* syms = (const NupElf64_Sym*)mod->symtab;
            const NupElf64_Rela* tables[2] = { (const NupElf64_Rela*)mod->jmprel, (const NupElf64_Rela*)mod->rela };
            const u64 sizes[2] = { mod->pltrelsz, mod->relasz };
            for (int t = 0; t < 2; t++) {
                if (!tables[t] || !sizes[t]) continue;
                const u64 cnt = sizes[t] / sizeof(NupElf64_Rela);
                for (u64 i = 0; i < cnt; i++) {
                    const u32 rt = ELF64_R_TYPE(tables[t][i].r_info);
                    const u32 sidx = ELF64_R_SYM(tables[t][i].r_info);
                    if (sidx >= mod->sym_count) continue;
                    const NupElf64_Sym* sym = &syms[sidx];
                    const bool is_fn = (rt == R_AARCH64_JUMP_SLOT) ||
                        (rt == R_AARCH64_GLOB_DAT && (sym->st_info & 0xf) == 2);
                    if (!is_fn) continue;
                    if (seen && (seen[sidx >> 3] & (1u << (sidx & 7)))) continue;
                    if (seen) seen[sidx >> 3] |= (u8)(1u << (sidx & 7));
                    const char* name = (sym->st_name < mod->strsz) ? (mod->strtab + sym->st_name) : "";
                    if (!nupTraceShouldWrap(mod->name, name)) continue;
                    sel_total++;
                    if (hooksQueryProvider(name, NULL) != HOOK_PROV_NONE) sel_hooked++;
                    else if (audit_resolve_sym(set, mod, sym, name) != 0) sel_need++;
                }
            }
            free(seen);
        }
        sum.trace_selected = sel_total;
        sum.trace_need_tramp = sel_need;
        nupLogBufferedf("\n--- PLT TRACE CAPACITY ---\n");
        nupLogBufferedf("  Total JUMP_SLOT relocations:   %u (GLOB_DAT: %u)\n",
                        sum.total_jmprel, sum.total_glob_dat);
        nupLogBufferedf("  Selected trace imports:        %u\n", sel_total);
        nupLogBufferedf("  Already hooked (in selected):  %u\n", sel_hooked);
        nupLogBufferedf("  Need trampolines (upper bnd):  %u\n", sel_need);
        nupLogBufferedf("  Available trampolines:         %u\n", NUP_TRACE_MAX_SLOTS);
        if (sel_need <= NUP_TRACE_MAX_SLOTS)
            nupLogBufferedf("  Capacity:                      OK\n");
        else
            nupLogBufferedf("  Capacity:                      EXCEEDED by %u (dedup may reduce)\n",
                            sel_need - NUP_TRACE_MAX_SLOTS);
        nupLogBufferedf("  Coverage: JUMP_SLOT=Yes | GLOB_DAT(func)=Yes | nvnDeviceGetProcAddress/ro::Lookup=Proxy | intra-module/SVC=No\n");
    }

    {
        bool has_c1 = false, has_c2 = false;
        for (u32 m = 0; m < set->count; m++) {
            if (strcmp(set->mods[m].name, "compat1") == 0) has_c1 = true;
            if (strcmp(set->mods[m].name, "compat2") == 0) has_c2 = true;
        }
        const bool needs_compat = caps ? caps->target_is_switch1 : false;
        const char* compat_state = (has_c1 && has_c2) ? "COMPLETE"
                                 : ((has_c1 || has_c2) ? "PARTIAL"
                                 : (needs_compat ? "MISSING" : "NOT_NEEDED"));
        nupLogBufferedf("\n--- MODULE COVERAGE & AUDIT COMPLETENESS ---\n");
        for (u32 m = 0; m < set->count; m++) {
            const LoadedModule* mod = &set->mods[m];
            nupLogBufferedf("  %-8s [%s] discovered=YES syms=%u jmprel=%llu traceable=%s\n",
                            mod->name, mod->is_compat ? "COMPAT" : "TARGET",
                            mod->sym_count,
                            (unsigned long long)(mod->pltrelsz / sizeof(NupElf64_Rela)),
                            strcmp(mod->name, "sdk") == 0 ? "NO(callee)" : "YES");
        }
        if (needs_compat && !has_c1) nupLogBufferedf("  compat1  [COMPAT] discovered=NO\n");
        if (needs_compat && !has_c2) nupLogBufferedf("  compat2  [COMPAT] discovered=NO\n");
        const char* stack_state = (!caps) ? "UNKNOWN"
                                : (caps->platform_stack_match ? "MATCH" : "MISMATCH");
        const char* vam_state = (!caps) ? "UNKNOWN"
                              : (caps->target_declares_vam && !caps->vam_capable) ? "BLOCKER"
                              : (caps->vam_capable ? "PASS" : "OFF");
        nupLogBufferedf("  AUDIT COMPLETENESS: TARGET=COMPLETE | COMPAT=%s | STACK=%s | VAM=%s | SYSRES=RUNTIME-BOUNDED | TRACE_POOL=%s\n",
                        compat_state, stack_state, vam_state,
                        sum.trace_need_tramp <= NUP_TRACE_MAX_SLOTS ? "OK" : "EXCEEDED");
    }

    static const char* const pass_titles[4] = {
        "UNRESOLVED NON-WEAK SYMBOLS (ALL)",
        "NATIVE nn::fs / nn::aoc IMPORTS (unhooked storage/DLC candidates)",
        "HOOKED IMPORTS (by compatibility provider)",
        "TRACED IMPORTS (native SDK retained, recorded in Y Trace Launch)"
    };
    for (int pass = 0; pass < 4; pass++) {
        if (pass == 0 || pass == 2)
            nupLogBufferedf("\n--- %s ---\n", pass_titles[pass]);
        for (u32 m = 0; m < set->count; m++) {
            const LoadedModule* mod = &set->mods[m];
            const size_t bits_sz = ((size_t)mod->sym_count + 7u) / 8u;
            u8* seen = bits_sz ? (u8*)calloc(1, bits_sz) : NULL;
            audit_collect_table(set, mod, (const NupElf64_Rela*)mod->jmprel, mod->pltrelsz,
                                seen, pass, &sum);
            audit_collect_table(set, mod, (const NupElf64_Rela*)mod->rela, mod->relasz,
                                seen, pass, &sum);
            free(seen);
        }
    }

    nupLogBufferedf("\n--- AUDIT SUMMARY (4-WAY CLASSIFICATION) ---\n");
    nupLogBufferedf("  modules=%u compat=%d entry=%s | HOOKED=%u TRACED=%u NATIVE=%u UNRESOLVED=%u (fs_aoc_native=%u)\n",
                    sum.module_count, sum.has_compat ? 1 : 0, sum.entry_kind,
                    sum.hooked_count, sum.traced_count, sum.native_count,
                    sum.unresolved_count, sum.unhooked_fs_aoc);
    nupLogFlush();

    if (out_summary)
        *out_summary = sum;
}

const char* elfAddrToSymbol(const ModuleSet* set, u64 addr, u64* out_off) {
    if (!set)
        return NULL;
    const char* exact = NULL;
    u64 exact_v = 0;
    const char* near = NULL;
    u64 near_v = 0;
    for (u32 m = 0; m < set->count; m++) {
        const LoadedModule* mod = &set->mods[m];
        if (!mod->symtab || !mod->strtab)
            continue;
        if (addr < mod->nso_base || addr >= mod->nso_base + mod->total_size)
            continue;
        const NupElf64_Sym* s = (const NupElf64_Sym*)mod->symtab;
        for (u32 i = 1; i < mod->sym_count; i++) {
            if (!s[i].st_shndx || !s[i].st_value || s[i].st_name >= mod->strsz)
                continue;
            const u8 stype = (u8)(s[i].st_info & 0xf);
            if (stype != 2 /* STT_FUNC */ &&
                !(stype == 0 /* STT_NOTYPE */ && s[i].st_value < mod->rodata_off))
                continue;
            const u64 a = mod->nso_base + s[i].st_value;
            if (a > addr)
                continue;
            if ((!s[i].st_size || addr < a + s[i].st_size) && a >= exact_v) {
                exact_v = a;
                exact = mod->strtab + s[i].st_name;
            }
            if (a >= near_v && (addr - a) < 0x1000ULL) {
                near_v = a;
                near = mod->strtab + s[i].st_name;
            }
        }
    }
    if (exact) {
        if (out_off) *out_off = addr - exact_v;
        return exact;
    }
    if (near) {
        if (out_off) *out_off = addr - near_v;
        return near;
    }
    return NULL;
}

void elfLogMatchingSymbols(const ModuleSet* set, const char* substr) {
    if (!set || !substr || !substr[0])
        return;
    u32 hits = 0;
    nupLogf("[symscan] searching for '%s':\n", substr);
    for (u32 m = 0; m < set->count; m++) {
        const LoadedModule* mod = &set->mods[m];
        if (!mod->symtab || !mod->strtab)
            continue;
        const NupElf64_Sym* syms = (const NupElf64_Sym*)mod->symtab;
        for (u32 i = 0; i < mod->sym_count; i++) {
            if (syms[i].st_shndx == 0 || syms[i].st_name >= mod->strsz)
                continue;
            const char* name = mod->strtab + syms[i].st_name;
            if (strstr(name, substr)) {
                if (hits < 16) {
                    nupLogf("  [%s] %s @ %016llx\n", mod->name, name,
                            (unsigned long long)(mod->nso_base + syms[i].st_value));
                }
                hits++;
            }
        }
    }
    nupLogf("[symscan] '%s' total=%u\n", substr, hits);
}

void elfInitSwitch1CompatParams(const ModuleSet* set) {
    if (!set || !set->has_compat || g_compat_params_inited)
        return;
    g_compat_params_inited = true;
    memset(&g_compat_param, 0, sizeof(g_compat_param));
    if (g_kernel_compat_param) {
        g_compat_param.graphics_ctl = g_kernel_compat_param->graphics_ctl;
        g_compat_param.movie_ctl = g_kernel_compat_param->movie_ctl;
        g_compat_param.audio_ctl = g_kernel_compat_param->audio_ctl;
        g_compat_param.misc_ctl = g_kernel_compat_param->misc_ctl;
    }
    s32 rcnt = 0;
    for (u32 m = 0; m < set->count && rcnt < 11; m++) {
        const LoadedModule* mod = &set->mods[m];
        if (mod->is_compat || !mod->rodata_size)
            continue;
        g_compat_param.regions[rcnt].ptr = (const void*)(uintptr_t)(mod->nso_base + mod->rodata_off);
        g_compat_param.regions[rcnt].size = (mod->rodata_size > 0x7fffffffULL) ? 0x7fffffff : (s32)mod->rodata_size;
        rcnt++;
    }
    g_compat_param.region_count = rcnt;

    const u64 get_param_fn = elfFindSymbol(set, "_ZN2nn6compat6detail25GetCompatibilityParameterEv");
    if (get_param_fn) {
        const NupCompatParam* existing = ((const NupCompatParam* (*)(void))(uintptr_t)get_param_fn)();
        if (existing) {
            nupLogf("[compat] pre-existing CompatParam @ %p (regions=%d ctl=[0x%llx,0x%llx,0x%llx,0x%llx])\n",
                    (const void*)existing, existing->region_count,
                    (unsigned long long)existing->graphics_ctl,
                    (unsigned long long)existing->movie_ctl,
                    (unsigned long long)existing->audio_ctl,
                    (unsigned long long)existing->misc_ctl);
            if (!g_kernel_compat_param) {
                g_compat_param.graphics_ctl = existing->graphics_ctl;
                g_compat_param.movie_ctl = existing->movie_ctl;
                g_compat_param.audio_ctl = existing->audio_ctl;
                g_compat_param.misc_ctl = existing->misc_ctl;
            }
        }
    }
    const u64 set_param_fn = elfFindSymbol(set, "_ZN2nn6compat6detail25SetCompatibilityParameterEPNS0_22CompatibilityParameterE");
    const u64 extract_ver_fn = elfFindSymbol(set, "_ZN2nn6compat6detail26ExtractSdkVersionForCompatEv");
    const u64 set_ver_fn = elfFindSymbol(set, "_ZN2nn6compat6detail22SetSdkVersionForCompatERKNS0_10SdkVersionE");
    if (set_param_fn) {
        ((void (*)(NupCompatParam*))(uintptr_t)set_param_fn)(&g_compat_param);
    }
    if (extract_ver_fn && set_ver_fn) {
        typedef struct { u32 major, minor, patch, extra; } CompatSdkVer;
        const CompatSdkVer ver = ((CompatSdkVer (*)(void))(uintptr_t)extract_ver_fn)();
        ((void (*)(const CompatSdkVer*))(uintptr_t)set_ver_fn)(&ver);
        nupLogf("[compat] SetCompatibilityParameter(regions=%d) SdkVersion=%u.%u.%u (%u) ctl=[0x%llx,0x%llx,0x%llx,0x%llx]\n",
                rcnt, ver.major, ver.minor, ver.patch, ver.extra,
                (unsigned long long)g_compat_param.graphics_ctl,
                (unsigned long long)g_compat_param.movie_ctl,
                (unsigned long long)g_compat_param.audio_ctl,
                (unsigned long long)g_compat_param.misc_ctl);
    }
}

// DT_INIT_ARRAY entries are absolute addresses of this module's constructors, written by
// the relocations applied above. Validate the array against the image before reading it and
// each entry against the module's executable text before branching: an entry outside .text
// would jump into arbitrary memory of the loader process.
static u64 init_array_count(const LoadedModule* mod) {
    if (!mod->init_array || mod->init_arraysz < sizeof(u64) ||
        (mod->init_arraysz & (sizeof(u64) - 1)) != 0)
        return 0;
    const u64 arr = (u64)(uintptr_t)mod->init_array;
    // The array is read as u64 entries: it must be aligned and lie inside the image.
    if ((arr & (sizeof(u64) - 1)) != 0 || arr < mod->nso_base ||
        arr - mod->nso_base > mod->total_size ||
        mod->init_arraysz > mod->total_size - (arr - mod->nso_base))
        return 0;
    return mod->init_arraysz / sizeof(u64);
}

static bool init_array_entry_ok(const LoadedModule* mod, u64 addr) {
    // .text spans [nso_base, nso_base + rodata_off) and is mapped executable by ldr:ro.
    // Reject an inconsistent geometry rather than fall back to the whole image.
    if (!mod->rodata_off || mod->rodata_off > mod->total_size || addr < mod->nso_base)
        return false;
    addr -= mod->nso_base;
    return (addr & 3u) == 0 && addr < mod->rodata_off;
}

void elfRunCompatInitArrays(ModuleSet* set) {
    if (!set || !set->has_compat || g_compat_ctors_ran)
        return;
    g_compat_ctors_ran = true;
    // Run compat2 then compat1 DT_INIT_ARRAY before nninitInitializeSdkModule invokes
    // compat2's nn::oe::InitializeApplet (which uses compat2's static MemoryResource vtable
    // and mutexes initialized by compat2's DT_INIT_ARRAY, e.g. 0x1438a0 / 0x147968).
    for (s32 m = (s32)set->count - 1; m >= 0; m--) {
        const LoadedModule* mod = &set->mods[m];
        if (!mod->is_compat)
            continue;
        const u64 count = init_array_count(mod);
        if (count) {
            nupLogf("[compat] init %s DT_INIT_ARRAY (%llu entries, first=%016llx)\n",
                    mod->name, (unsigned long long)count,
                    (unsigned long long)mod->init_array[0]);
            for (u64 i = 0; i < count; i++) {
                const u64 fn_addr = mod->init_array[i];
                if (!fn_addr || fn_addr == ~(u64)0)
                    continue;
                if (!init_array_entry_ok(mod, fn_addr)) {
                    nupLogf("[compat] %s DT_INIT_ARRAY[%llu] = %016llx outside .text, skipped\n",
                            mod->name, (unsigned long long)i, (unsigned long long)fn_addr);
                    continue;
                }
                // Name the constructor before running it, as elfRunInitArrays does.
                nupLogf("  %s ctor[%llu]=%s+0x%llx\n", mod->name, (unsigned long long)i,
                        mod->name, (unsigned long long)(fn_addr - mod->nso_base));
                if (g_quirks.core_ctor_set && g_quirks.core_ctor == i && strcmp(mod->name, "compat2") == 0)
                    nupDiagCoreSnapshot(g_mod_sd, "/kaihen/traces/core.bin", fn_addr);
                ((void (*)(void))(uintptr_t)fn_addr)();
            }
            u64 used_now = 0;
            svcGetInfo(&used_now, InfoType_UsedMemorySize, CUR_PROCESS_HANDLE, 0);
            nupLogf("[compat] init %s done (used=0x%llx)\n", mod->name, (unsigned long long)used_now);
        }
    }
}

void elfRunInitArrays(const ModuleSet* set, void (*after_sdk_cb)(void)) {
    for (s32 m = (s32)set->count - 1; m >= 0; m--) {
        const LoadedModule* mod = &set->mods[m];
        if (mod->is_compat && g_compat_ctors_ran)
            continue;
        if (mod->init_fn && !mod->is_compat) {
            // A module's DT_INIT (SDK CRT) already executes its DT_INIT_ARRAY via
            // __nnmusl_init_dso; running DT_INIT_ARRAY again invokes every constructor twice!
            // For Switch 2 compat1/compat2 modules inside a Switch 1 process, skip DT_INIT
            // (avoids Switch 2 9-arg __nnmusl_init_dso ABI mismatch + ProtectRelro) and run DT_INIT_ARRAY directly.
            nupLogf("init %s DT_INIT @ %016llx (handles %llu init_arr entries)\n",
                    mod->name, (unsigned long long)mod->init_fn,
                    (unsigned long long)(mod->init_arraysz / sizeof(u64)));
            ((void (*)(void))(uintptr_t)mod->init_fn)();
        } else {
            const u64 count = init_array_count(mod);
            if (count) {
                nupLogf("init %s DT_INIT_ARRAY (%llu entries, first=%016llx)\n",
                        mod->name, (unsigned long long)count,
                        (unsigned long long)mod->init_array[0]);
                for (u64 i = 0; i < count; i++) {
                    const u64 fn_addr = mod->init_array[i];
                    if (!fn_addr || fn_addr == ~(u64)0)
                        continue;
                    if (!init_array_entry_ok(mod, fn_addr)) {
                        nupLogf("[warn] %s DT_INIT_ARRAY[%llu] = %016llx outside .text, skipped\n",
                                mod->name, (unsigned long long)i, (unsigned long long)fn_addr);
                        continue;
                    }
                    // Name the constructor before running it: a fault here is
                    // otherwise only attributable to the whole module.
                    nupLogf("  %s ctor[%llu]=%016llx\n", mod->name,
                            (unsigned long long)i, (unsigned long long)fn_addr);
                    ((void (*)(void))(uintptr_t)fn_addr)();
                }
            }
        }
        {
            u64 used_now = 0;
            svcGetInfo(&used_now, InfoType_UsedMemorySize, CUR_PROCESS_HANDLE, 0);
            nupLogf("init %s done (used=0x%llx)\n", mod->name, (unsigned long long)used_now);
        }
        if (strcmp(mod->name, "sdk") == 0) {
            elfInitSwitch1CompatParams(set);
            if (after_sdk_cb)
                after_sdk_cb();
        }
    }
}

// SPDX-License-Identifier: MIT
// A/B golden for the RAW half of source/nup.c (run with tests/run_nup_raw_golden.sh): the same
// calls on the same RAW folders, built once against the A/B base's nup.c/nup.h (c7bdee6 unless
// AB_BASE says otherwise) and once against today's, must print the same lines, down to the
// fsp-srv traffic each call makes. Only fields both versions have are printed; today's .nup
// fields are checked to stay zero for RAW.
//   nup_raw_golden --gen <dir>   create the RAW folders
//   nup_raw_golden <dir>         print what every call returns
#define _POSIX_C_SOURCE 200809L
#include "host_fs_shim.h"
#include "nup.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

static const char* g_root;
static FsFileSystem g_sd;
static HostFsStats g_last;
static int g_violations;

static uint64_t fnv(const void* p, size_t n) {
    uint64_t h = 0xcbf29ce484222325ull;
    for (size_t i = 0; i < n; i++) {
        h ^= ((const uint8_t*)p)[i];
        h *= 0x100000001b3ull;
    }
    return h;
}

// What the last call cost in fsp-srv traffic.
static void traffic(void) {
    const HostFsStats s = hostFsStats();
    printf("    io: opens=%llu dirs=%llu reads=%llu bytes=%llu live=%ld\n",
           (unsigned long long)(s.file_opens - g_last.file_opens), (unsigned long long)(s.dir_opens - g_last.dir_opens),
           (unsigned long long)(s.file_reads - g_last.file_reads), (unsigned long long)(s.read_bytes - g_last.read_bytes),
           hostFsLiveObjects());
    g_last = s;
}

static bool mkdirs(const char* p) {
    char b[8192];
    snprintf(b, sizeof(b), "%s", p);
    for (char* s = b + 1; *s; s++) {
        if (*s != '/')
            continue;
        *s = '\0';
        if (mkdir(b, 0755) != 0 && errno != EEXIST)
            return false;
        *s = '/';
    }
    return mkdir(b, 0755) == 0 || errno == EEXIST;
}

static bool put(const char* sd_path, const void* data, size_t n) {
    char host[8192];
    snprintf(host, sizeof(host), "%s%s", g_root, sd_path);
    char dir[8192];
    snprintf(dir, sizeof(dir), "%s", host);
    char* slash = strrchr(dir, '/');
    if (slash) {
        *slash = '\0';
        if (!mkdirs(dir))
            return false;
    }
    FILE* f = fopen(host, "wb");
    if (!f)
        return false;
    const bool ok = n == 0 || fwrite(data, 1, n, f) == n;
    return fclose(f) == 0 && ok;
}

static bool put_gen(const char* sd_path, size_t n) {
    uint8_t* b = (uint8_t*)malloc(n ? n : 1);
    if (!b)
        return false;
    uint64_t x = fnv(sd_path, strlen(sd_path)) | 1u;
    for (size_t i = 0; i < n; i++) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        b[i] = (uint8_t)x;
    }
    const bool ok = put(sd_path, b, n);
    free(b);
    return ok;
}

static bool put_npdm(const char* sd_path, uint64_t aci_id, uint32_t sysres, bool with_aci) {
    uint8_t n[0x300] = {};
    memcpy(n, "META", 4);
    memcpy(n + 0x14, &sysres, 4);
    if (with_aci) {
        memcpy(n + 0x100, "ACI0", 4);
        memcpy(n + 0x110, &aci_id, 8);
    }
    return put(sd_path, n, sizeof(n));
}

static bool gen(void) {
    bool ok = mkdirs(g_root);
    ok = ok && put_gen("/g1/exefs/main", 5000) && put_npdm("/g1/exefs/main.npdm", 0x0100000000010000ull, 0x100000, true) &&
         put_gen("/g1/exefs/rtld", 300) && put_gen("/g1/exefs/sdk", 9000) && put_gen("/g1/exefs/subsdk0", 0) &&
         put_gen("/g1/exefs/subsdk1", 0x400000 + 100) &&
         put_gen("/g1/romfs/a.bin", 10);
    ok = ok && put_gen("/g2/game/exefs/main", 64) && put_npdm("/g2/game/exefs/main.npdm", 0x0100000000020000ull, 0, true) &&
         put_gen("/g2/game/romfs/x", 3);
    ok = ok && put_gen("/g3/game/program1/exefs/main", 77) && put_gen("/g3/game/romfs/shared.bin", 5);
    ok = ok && put_gen("/g4/program2/exefs/main", 12) && put_gen("/g4/program2/romfs/p.bin", 2);
    ok = ok && put_npdm("/g5/exefs/main.npdm", 0x0100000000050000ull, 0, true);
    ok = ok && put_gen("/g6/romfs/only.bin", 1);
    ok = ok && put_gen("/g7/exefs/main", 8);
    for (int i = 0; i < 29 && ok; i++) {
        char p[64];
        snprintf(p, sizeof(p), "/g7/exefs/extra%02d", i);
        ok = put_gen(p, (size_t)i);
    }
    char longname[80];
    memset(longname, 'L', 70);
    longname[70] = '\0';
    char lp[128];
    snprintf(lp, sizeof(lp), "/g8/exefs/%s", longname);
    ok = ok && put_gen("/g8/exefs/main", 4) && put_gen(lp, 4);
    ok = ok && put_gen("/g9/exefs/main", 4) && put_npdm("/g9/exefs/main.npdm", 0, 0, false);
    ok = ok && put_gen("/g10/game/program3/exefs/main", 4) && put_gen("/g10/game/program3/romfs/own.bin", 4) &&
         put_gen("/g10/game/romfs/shared.bin", 4);
    return ok;
}

static void print_nup(const char* what, const NupArchive* n) {
    printf("  %s: open=%d sub=%d sd=%d title=%016llx romfs=%d\n    app_root='%s'\n    root='%s'\n    romfs_root='%s'\n",
           what, n->open, n->raw_is_subprogram, n->raw_sd == &g_sd, (unsigned long long)n->title_id, n->has_romfs,
           n->raw_app_root, n->raw_root, n->raw_romfs_root);
#ifdef NUP_NO_DIR
    // Today's header: a RAW dump must not look like a .nup in any of the fields that say so.
    if (n->is_nup || n->toc_buf || n->files || n->romfs_layer_count || n->has_dlc) {
        printf("  VIOLATION: RAW open set .nup fields\n");
        g_violations++;
    }
#endif
}

static void read_case(NupArchive* n, const NupFileInfo* fi, u64 off, size_t len) {
    uint8_t* b = (uint8_t*)malloc(len ? len : 1);
    if (!b)
        abort();
    memset(b, 0xCD, len ? len : 1);
    const Result rc = nupReadExefs(n, fi, off, b, len);
    printf("    read '%s' +%llu len %zu: rc=0x%x fnv=%016llx\n", fi ? fi->name : "(null)", (unsigned long long)off, len,
           rc, (unsigned long long)fnv(b, len));
    free(b);
    traffic();
}

static void game(const char* path) {
    printf("== %s\n", path ? path : "(null)");
    NupFileInfo ex[NUP_MAX_EXEFS_FILES];
    memset(ex, 0xEE, sizeof(ex));
    u64 tid = 0xAAAAAAAAAAAAAAAAull;
    u32 cnt = 0xBBBBBBBBu;
    const bool ok = nupProbeRaw(&g_sd, path, &tid, ex, &cnt);
    printf("  probe: ok=%d tid=%016llx count=%u\n", ok, (unsigned long long)tid, cnt);
    for (u32 i = 0; ok && i < cnt && i < NUP_MAX_EXEFS_FILES; i++) {
        printf("    exefs[%u] '%s' %llu\n", i, ex[i].name, (unsigned long long)ex[i].size);
#ifdef NUP_NO_DIR
        if (ex[i].offset || ex[i].comp_size || ex[i].codec) {
            printf("  VIOLATION: RAW probe set .nup fields\n");
            g_violations++;
        }
#endif
    }
    traffic();
    u32 cnt2 = 0xCCCCCCCCu;
    const bool ok2 = nupProbeRaw(&g_sd, path, NULL, NULL, &cnt2);
    printf("  probe (no outputs): ok=%d count=%u\n", ok2, cnt2);
    traffic();
    if (!path)
        return;

    NupArchive n;
    memset(&n, 0xA5, sizeof(n));
    const Result orc = nupOpenRaw(&n, &g_sd, path);
    printf("  open: rc=0x%x\n", orc);
    print_nup("after open", &n);
    traffic();
    for (u32 i = 0; ok && i < cnt && i < NUP_MAX_EXEFS_FILES; i++) {
        const u64 sz = ex[i].size;
        read_case(&n, &ex[i], 0, (size_t)sz);
        if (sz > 2)
            read_case(&n, &ex[i], 1, (size_t)(sz - 2));
        read_case(&n, &ex[i], sz ? sz - 1 : 0, 2);  // runs past the end
        read_case(&n, &ex[i], sz, 0);
        read_case(&n, &ex[i], sz + 10, 4);
        if (sz > 0x400000)  // read_exact's 4 MiB chunks
            read_case(&n, &ex[i], 0x3FFFF0, 0x20);
    }
    NupFileInfo missing = {};
    snprintf(missing.name, sizeof(missing.name), "not_there");
    missing.size = 4;
    read_case(&n, &missing, 0, 4);
    read_case(&n, NULL, 0, 4);
    static const char* rels[] = { NULL, "", "/", "a/b", "//a//b/", "x/", "deep/er/path.bin" };
    for (size_t i = 0; i < sizeof(rels) / sizeof(rels[0]); i++) {
        char out[0x300];
        memset(out, 0, sizeof(out));
        nupFormatRawRomPath(&n, rels[i], out, sizeof(out));
        char small[12];
        memset(small, 0, sizeof(small));
        nupFormatRawRomPath(&n, rels[i], small, sizeof(small));
        printf("  rom path %s -> '%s' (12 bytes: '%s')\n", rels[i] ? rels[i] : "(null)", out, small);
    }
    traffic();
    nupClose(&n);
    print_nup("after close", &n);
    if (ok && cnt)
        read_case(&n, &ex[0], 0, 4);
    nupClose(&n);
    traffic();
}

int main(int argc, char** argv) {
    if (argc == 3 && strcmp(argv[1], "--gen") == 0) {
        g_root = argv[2];
        return gen() ? 0 : 2;
    }
    if (argc != 2) {
        fprintf(stderr, "usage: %s --gen <dir> | %s <dir>\n", argv[0], argv[0]);
        return 2;
    }
    g_root = argv[1];
    if (R_FAILED(hostFsMount(&g_sd, g_root)))
        return 2;
    g_last = hostFsStats();
    static const char* games[] = {
        "/g1", "/g2", "/g3/game/program1", "/g4/program2", "/g5", "/g6", "/g7", "/g8", "/g9",
        "/g10/game/program3", "/g1/", "/nope", "", NULL,
    };
    for (size_t i = 0; i < sizeof(games) / sizeof(games[0]); i++)
        game(games[i]);
    nupClose(NULL);
    NupArchive z = {};
    nupClose(&z);
    printf("zero archive after close: open=%d\n", z.open);
    traffic();
    fsFsClose(&g_sd);
    printf("live sessions at exit: %ld\n", hostFsLiveObjects());
    if (g_violations)
        fprintf(stderr, "%d RAW calls set .nup fields\n", g_violations);
    return g_violations ? 1 : 0;
}

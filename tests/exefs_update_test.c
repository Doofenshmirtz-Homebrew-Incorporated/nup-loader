// SPDX-License-Identifier: MIT
// RAW exefs_update/ (run with tests/run_exefs_update_test.sh): a game folder's exefs_update/
// holds an update's complete ExeFS and replaces exefs/ as a whole, in probing, opening,
// reading and nupRawResolveExefsDir alike. Folders without it behave as before.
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
static int g_pass, g_fail;

#define CHECK(cond, ...) do { \
    if (cond) { g_pass++; } else { g_fail++; printf("FAIL %s:%d: ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); } \
} while (0)

static bool mkdirs(const char* p) {
    char b[4096];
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

static void put(const char* sd_path, const void* data, size_t n) {
    char host[4096], dir[4096];
    snprintf(host, sizeof(host), "%s%s", g_root, sd_path);
    snprintf(dir, sizeof(dir), "%s", host);
    *strrchr(dir, '/') = '\0';
    if (!mkdirs(dir)) { perror(dir); exit(2); }
    FILE* f = fopen(host, "wb");
    if (!f || fwrite(data, 1, n, f) != n || fclose(f) != 0) { perror(host); exit(2); }
}

static void put_npdm(const char* sd_path, u64 tid) {
    u8 n[0x300] = {};
    memcpy(n, "META", 4);
    memcpy(n + 0x100, "ACI0", 4);
    memcpy(n + 0x110, &tid, 8);
    put(sd_path, n, sizeof(n));
}

static bool ends_with(const char* s, const char* suf) {
    const size_t a = strlen(s), b = strlen(suf);
    return a >= b && strcmp(s + a - b, suf) == 0;
}

static const NupFileInfo* find(const NupFileInfo* ex, u32 cnt, const char* name) {
    for (u32 i = 0; i < cnt; i++)
        if (strcmp(ex[i].name, name) == 0)
            return &ex[i];
    return NULL;
}

// Probes, opens and reads <path>; expects title <tid>, ExeFS dir ending in <dir_suffix>, a
// main holding <main_data>, and <absent> (if set) not listed.
static void expect(const char* path, u64 tid, const char* dir_suffix, const char* main_data, const char* absent) {
    NupFileInfo ex[NUP_MAX_EXEFS_FILES];
    u32 cnt = 0;
    u64 got_tid = 0;
    const bool ok = nupProbeRaw(&g_sd, path, &got_tid, ex, &cnt);
    CHECK(ok, "%s: probe failed", path);
    CHECK(got_tid == tid, "%s: title %016llx, want %016llx", path, (unsigned long long)got_tid, (unsigned long long)tid);
    CHECK(!absent || !find(ex, cnt, absent), "%s: '%s' listed from the other ExeFS", path, absent);

    char dir[0x300];
    CHECK(nupRawResolveExefsDir(&g_sd, path, dir, sizeof(dir)) && ends_with(dir, dir_suffix),
          "%s: resolved '%s', want *%s", path, dir, dir_suffix);

    NupArchive n;
    CHECK(R_SUCCEEDED(nupOpenRaw(&n, &g_sd, path)), "%s: open failed", path);
    CHECK(ends_with(n.raw_exefs_root, dir_suffix), "%s: raw_exefs_root '%s', want *%s", path, n.raw_exefs_root, dir_suffix);
    const NupFileInfo* m = find(ex, cnt, "main");
    CHECK(m != NULL, "%s: no main", path);
    if (m) {
        char buf[16] = {};
        const size_t len = strlen(main_data);
        CHECK(m->size == len, "%s: main size %llu, want %zu", path, (unsigned long long)m->size, len);
        CHECK(R_SUCCEEDED(nupReadExefs(&n, m, 0, buf, len)) && memcmp(buf, main_data, len) == 0,
              "%s: main read '%.*s', want '%s'", path, (int)len, buf, main_data);
    }
    nupClose(&n);
}

int main(int argc, char** argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: %s <empty dir>\n", argv[0]);
        return 2;
    }
    g_root = argv[1];
    const u64 T_BASE = 0x0100000000010000ull, T_UPD = 0x0100000000010800ull;

    // Base and update side by side: the update wins as a whole.
    put("/both/exefs/main", "BASE", 4);
    put_npdm("/both/exefs/main.npdm", T_BASE);
    put("/both/exefs/subsdk9", "OLD", 3);
    put("/both/exefs_update/main", "UPDATE", 6);
    put_npdm("/both/exefs_update/main.npdm", T_UPD);
    put("/both/romfs/a.bin", "a", 1);
    // Same under game/ and in a program subfolder.
    put("/g/game/exefs/main", "BASE", 4);
    put_npdm("/g/game/exefs/main.npdm", T_BASE);
    put("/g/game/exefs_update/main", "UPDATE", 6);
    put_npdm("/g/game/exefs_update/main.npdm", T_UPD);
    put("/p/game/program1/exefs/main", "BASE", 4);
    put_npdm("/p/game/program1/exefs/main.npdm", T_BASE);
    put("/p/game/program1/exefs_update/main", "UPDATE", 6);
    put_npdm("/p/game/program1/exefs_update/main.npdm", T_UPD);
    // An update's ExeFS alone is a game too.
    put("/onlyupd/exefs_update/main", "UPDATE", 6);
    put_npdm("/onlyupd/exefs_update/main.npdm", T_UPD);
    // No exefs_update: unchanged.
    put("/plain/exefs/main", "BASE", 4);
    put_npdm("/plain/exefs/main.npdm", T_BASE);

    if (R_FAILED(hostFsMount(&g_sd, g_root)))
        return 2;
    expect("/both", T_UPD, "/both/exefs_update", "UPDATE", "subsdk9");
    expect("/g", T_UPD, "/g/game/exefs_update", "UPDATE", NULL);
    expect("/p/game/program1", T_UPD, "/program1/exefs_update", "UPDATE", NULL);
    expect("/onlyupd", T_UPD, "/onlyupd/exefs_update", "UPDATE", NULL);
    expect("/plain", T_BASE, "/plain/exefs", "BASE", NULL);

    char dir[0x300] = "x";
    CHECK(!nupRawResolveExefsDir(&g_sd, "/nope", dir, sizeof(dir)) && dir[0] == '\0', "/nope resolved '%s'", dir);
    fsFsClose(&g_sd);
    CHECK(hostFsLiveObjects() == 0, "%ld fsp-srv objects leaked", hostFsLiveObjects());

    printf("exefs_update_test: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}

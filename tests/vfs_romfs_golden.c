// SPDX-License-Identifier: MIT
// RAW golden for source/vfs_romfs.c (run with tests/run_vfs_romfs_golden.sh).
// Builds every case below through the original API only (vfsRomfsBuildLayered, vfsRomfsBuild),
// so the same file compiles against the A/B base's vfs_romfs.c (c7bdee6 unless AB_BASE says
// otherwise) and against today's, and prints what each build produced: SHA-256 of meta_buf,
// spans and path_pool, the sizes, the progress calls and log lines, and a romfs_check read-back
// compared with the fixture model.
//   vfs_romfs_golden --gen <sd_dir>          create the fixture trees
//   vfs_romfs_golden <sd_dir> [<dump_dir>]   print the golden; optionally write the raw buffers
#define _POSIX_C_SOURCE 200809L
#include "host_fs_shim.h"
#include "romfs_check.h"
#include "sha256_host.h"
#include "vfs_fixtures.h"
#include "vfs_romfs.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef NUPVFS_PLUGIN
#define FLAVOR "plugin"
#else
#define FLAVOR "loader"
#endif

typedef enum {
    API_LAYERED,  // vfsRomfsBuildLayered(r, sd, base, ov, nov)
    API_BUILD,    // vfsRomfsBuild(r, sd, base, ov[0])
    API_NULL_SD,  // vfsRomfsBuildLayered(r, NULL, base, ov, nov)
} Api;

typedef struct {
    const char* name;
    Api api;
    const char* base;
    int nov;
    const char* ov[6];
} GoldenCase;

static const GoldenCase g_cases[] = {
    { "deep", API_LAYERED, "/deep/romfs", 0, {} },
    { "deep_mod", API_LAYERED, "/deep/romfs", 1, { "/deep_mod/romfs" } },
    { "wide", API_LAYERED, "/wide/romfs", 0, {} },
    { "wide_mod", API_LAYERED, "/wide/romfs", 1, { "/wide_mod/romfs" } },
    { "misc", API_LAYERED, "/misc/romfs", 0, {} },
    { "misc_ab", API_LAYERED, "/misc/romfs", 2, { "/misc_a/romfs", "/misc_b/romfs" } },
    { "misc_ba", API_LAYERED, "/misc/romfs", 2, { "/misc_b/romfs", "/misc_a/romfs" } },
    { "misc_skips", API_LAYERED, "/misc/romfs", 5, { NULL, "", "/nope/romfs", "/notadir", "/misc_a/romfs" } },
    { "empty", API_LAYERED, "/empty/romfs", 0, {} },
    { "empty_a", API_LAYERED, "/empty/romfs", 1, { "/misc_a/romfs" } },
    { "onlydirs", API_LAYERED, "/onlydirs/romfs", 0, {} },
    { "sd_root", API_LAYERED, "/", 0, {} },
    { "notadir", API_LAYERED, "/notadir", 0, {} },
    { "missing", API_LAYERED, "/missing", 0, {} },
    { "emptyroot", API_LAYERED, "", 0, {} },
    { "nullroot", API_LAYERED, NULL, 0, {} },
    { "nullsd", API_NULL_SD, "/misc/romfs", 0, {} },
    { "build1", API_BUILD, "/misc/romfs", 1, { "/misc_a/romfs" } },
    { "build0", API_BUILD, "/misc/romfs", 1, { "" } },
    { "buildnull", API_BUILD, "/misc/romfs", 1, { NULL } },
};

static char g_progress[8192];

static void on_progress(u32 dirs, u32 files) {
    const size_t n = strlen(g_progress);
    snprintf(g_progress + n, sizeof(g_progress) - n, " (%u,%u)", dirs, files);
}

static bool dump(const char* dir, const char* name, const char* ext, const void* p, size_t n) {
    if (!dir)
        return true;
    char path[4096];
    snprintf(path, sizeof(path), "%s/%s.%s", dir, name, ext);
    FILE* f = fopen(path, "wb");
    if (!f)
        return false;
    const bool ok = (n == 0 || fwrite(p, 1, n, f) == n);
    return fclose(f) == 0 && ok;
}

static void print_digest(const char* what, const void* p, size_t n) {
    char hex[65];
    sha256Hex(p ? p : "", p ? n : 0, hex);
    printf("  %-6s %s %zu\n", what, hex, n);
}

// Prints each log line indented, so a multi-line log stays readable in the golden.
static void print_log(const char* text) {
    while (*text) {
        const char* nl = strchr(text, '\n');
        const size_t n = nl ? (size_t)(nl - text) : strlen(text);
        printf("  log %.*s\n", (int)n, text);
        text += n + (nl ? 1 : 0);
    }
}

static int run_case(const char* sd_dir, FsFileSystem* sd, const GoldenCase* c, const char* dump_dir) {
    int fails = 0;
    printf("case %s\n", c->name);
    printf("  api=%s base=%s overlays=%d\n",
           c->api == API_BUILD ? "build" : c->api == API_NULL_SD ? "layered-null-sd" : "layered",
           c->base ? c->base : "(null)", c->nov);

    g_progress[0] = '\0';
    hostLogReset();
    vfsRomfsSetProgressCallback(on_progress);
    VfsRomfs r;
    memset(&r, 0xA5, sizeof(r));  // the builder must initialise everything itself
    bool ok;
    if (c->api == API_BUILD)
        ok = vfsRomfsBuild(&r, sd, c->base, c->ov[0]);
    else
        ok = vfsRomfsBuildLayered(&r, c->api == API_NULL_SD ? NULL : sd, c->base, c->nov ? c->ov : NULL, c->nov);
    vfsRomfsSetProgressCallback(NULL);

    printf("  ret=%d ready=%d size=0x%llx\n", ok, r.ready, (unsigned long long)vfsRomfsSize(&r));
    if (ok) {
        printf("  file_data_off=0x%llx total_size=0x%llx spans=%u span_cap=%u path_used=%u path_cap=%u remote_slot=%u\n",
               (unsigned long long)r.file_data_off, (unsigned long long)r.total_size, r.span_count, r.span_cap,
               r.path_used, r.path_cap, r.remote_slot);
        print_digest("meta", r.meta_buf, (size_t)r.file_data_off);
        print_digest("spans", r.spans, (size_t)r.span_count * sizeof(VfsRomfsSpan));
        print_digest("paths", r.path_pool, r.path_used);
        if (!dump(dump_dir, c->name, "meta", r.meta_buf, (size_t)r.file_data_off) ||
            !dump(dump_dir, c->name, "spans", r.spans, (size_t)r.span_count * sizeof(VfsRomfsSpan)) ||
            !dump(dump_dir, c->name, "paths", r.path_pool, r.path_used)) {
            fprintf(stderr, "%s: cannot write dumps to %s\n", c->name, dump_dir);
            fails++;
        }
        u32 tags = 0;
        for (u32 i = 0; i < r.span_count; i++)
            tags |= r.spans[i].pad;
        printf("  span_tags=0x%x\n", tags);
    }
    printf("  progress%s\n", g_progress);
    print_log(hostLogText());

    FixtureModel model;
    const bool model_ok = fixturesModel(sd_dir, c->base, c->nov ? c->ov : NULL, c->nov, &model);
    const bool want_ok = model_ok && c->api != API_NULL_SD;
    if (ok) {
        const HostFsStats before = hostFsStats();
        RomfsCheckStats st;
        char* listing = romfsCheck(&r, 0, NULL, NULL, &st);
        const HostFsStats after = hostFsStats();
        char hex[65];
        sha256Hex(listing, strlen(listing), hex);
        printf("  check problems=%u dirs=%u files=%u bytes=%llu listing=%s\n", st.problems, st.dirs, st.files,
               (unsigned long long)st.file_bytes, hex);
        printf("  read sd_opens=%llu sd_reads=%llu\n", (unsigned long long)(after.file_opens - before.file_opens),
               (unsigned long long)(after.file_reads - before.file_reads));
        if (st.problems)
            fails++;
        if (model_ok) {
            char* expect = fixturesListing(&model);
            const bool same = strcmp(expect, listing) == 0;
            printf("  model %s\n", same ? "match" : "MISMATCH");
            if (!same) {
                fprintf(stderr, "%s: romfs_check listing differs from the model\n--- model\n%s--- image\n%s",
                        c->name, expect, listing);
                fails++;
            }
            free(expect);
        }
        free(listing);
        vfsRomfsDestroy(&r);
    } else if (want_ok) {
#ifdef NUPVFS_PLUGIN
        printf("  model capped\n");  // the plugin bails on trees over its caps, by design
#else
        printf("  model EXPECTED-SUCCESS\n");
        fails++;
#endif
    } else {
        printf("  model fails\n");
    }
    if (model_ok)
        fixturesModelFree(&model);

    if (!ok && (r.ready || vfsRomfsSize(&r) != 0 || r.meta_buf || r.spans || r.path_pool)) {
        printf("  DIRTY failed build left state behind\n");
        fails++;
    }
    if (hostFsLiveObjects() != 1) {
        printf("  LEAK live sessions=%ld\n", hostFsLiveObjects());
        fails++;
    }
    return fails;
}

int main(int argc, char** argv) {
    if (!sha256SelfTest()) {
        fprintf(stderr, "sha256 self-test failed\n");
        return 2;
    }
    if (argc == 3 && strcmp(argv[1], "--gen") == 0) {
        if (!fixturesCreate(argv[2])) {
            fprintf(stderr, "cannot create fixtures in %s\n", argv[2]);
            return 2;
        }
        return 0;
    }
    if (argc < 2 || argc > 3) {
        fprintf(stderr, "usage: %s --gen <sd_dir> | <sd_dir> [<dump_dir>]\n", argv[0]);
        return 2;
    }
    FsFileSystem sd = {};
    if (R_FAILED(hostFsMount(&sd, argv[1]))) {
        fprintf(stderr, "cannot mount %s\n", argv[1]);
        return 2;
    }
    printf("# vfs_romfs RAW golden, flavor=%s, %zu cases\n", FLAVOR, sizeof(g_cases) / sizeof(g_cases[0]));
    int fails = 0;
    for (size_t i = 0; i < sizeof(g_cases) / sizeof(g_cases[0]); i++)
        fails += run_case(argv[1], &sd, &g_cases[i], argc == 3 ? argv[2] : NULL);
    fsFsClose(&sd);
    if (fails)
        fprintf(stderr, "vfs_romfs_golden: %d problem(s)\n", fails);
    return fails ? 1 : 0;
}

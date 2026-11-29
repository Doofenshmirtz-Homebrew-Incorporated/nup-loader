// SPDX-License-Identifier: MIT
// Host tests for the .nup reader (source/nup.c) and its RomFS bridge (source/nup_romfs.c), on
// archives packed from the vfs_romfs fixture trees. Run with tests/run_nup_romfs_test.sh.
//   nup_romfs_test --gen <dir>             create the fixture trees (an SD root) and the ExeFS
//                                          that build_nup.py packs alongside them
//   nup_romfs_test <dir> [<py_sd_dir>]     run the tests; py_sd_dir is the SD directory holding
//                                          build_nup.py archives of the trees, if any
//   nup_romfs_test --scale <archive.nup>   open, validate and build a real archive, check every
//                                          lookup, read 1,000 of its files both ways, and build
//                                          it with its newest layer merged into itself
//   nup_romfs_test --merge-scale <dir> <files> <layers>...
//                                          time the merge of crafted layers of up to 100,000
//                                          same-named files, in archives written to dir
#define _POSIX_C_SOURCE 200809L
#include "host_fs_shim.h"
#include "nup.h"
#include "nup_pack.h"
#include "nup_romfs.h"
#include "romfs_check.h"
#include "vfs_fixtures.h"
#include "vfs_romfs.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static int g_fail = 0, g_pass = 0;

#define CHECK(cond)                                                                    \
    do {                                                                               \
        if (cond) {                                                                    \
            g_pass++;                                                                  \
        } else {                                                                       \
            g_fail++;                                                                  \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);            \
        }                                                                              \
    } while (0)

#define CHECK_MSG(cond, ...)                                                           \
    do {                                                                               \
        if (cond) {                                                                    \
            g_pass++;                                                                  \
        } else {                                                                       \
            g_fail++;                                                                  \
            fprintf(stderr, "FAIL %s:%d: %s: ", __FILE__, __LINE__, #cond);            \
            fprintf(stderr, __VA_ARGS__);                                              \
            fputc('\n', stderr);                                                       \
        }                                                                              \
    } while (0)

#define RC_BAD      MAKERESULT(Module_Libnx, LibnxError_BadInput)
#define RC_IO       MAKERESULT(Module_Libnx, LibnxError_IoError)
#define RC_NOT_INIT MAKERESULT(Module_Libnx, LibnxError_NotInitialized)

#define MIB (1024ull * 1024ull)
#define GIB (1024ull * MIB)

static const char* g_root;  // host directory playing the SD root
static FsFileSystem g_sd;

static void* xmalloc(size_t n) {
    void* p = malloc(n ? n : 1);
    if (!p)
        abort();
    return p;
}

static void host_path(const char* sd_path, char* out, size_t out_sz) {
    snprintf(out, out_sz, "%s%s", g_root, sd_path);
}

static int count_substr(const char* hay, const char* needle) {
    int n = 0;
    for (const char* p = hay; (p = strstr(p, needle)) != NULL; p += strlen(needle))
        n++;
    return n;
}

// --- Fixture content ---------------------------------------------------------------------------

static uint64_t mix64(uint64_t x) {
    x ^= x >> 33;
    x *= 0xff51afd7ed558ccdull;
    x ^= x >> 33;
    x *= 0xc4ceb9fe1a85ec53ull;
    x ^= x >> 33;
    return x;
}

static uint64_t path_key(const char* s) {
    return romfsFnv1a64(ROMFS_FNV_INIT, s, strlen(s));
}

// Position-addressable, so a sparse file's windows can be written and checked independently.
static uint8_t gen_byte(uint64_t key, uint64_t off) {
    return (uint8_t)mix64(key ^ (off * 0x9e3779b97f4a7c15ull));
}

static void gen_fill(uint64_t key, uint64_t off, uint8_t* dst, size_t n) {
    for (size_t i = 0; i < n; i++)
        dst[i] = gen_byte(key, off + i);
}

static bool mkdirs(const char* host) {
    char p[8192];
    snprintf(p, sizeof(p), "%s", host);
    for (char* s = p + 1; *s; s++) {
        if (*s != '/')
            continue;
        *s = '\0';
        if (mkdir(p, 0755) != 0 && errno != EEXIST)
            return false;
        *s = '/';
    }
    return mkdir(p, 0755) == 0 || errno == EEXIST;
}

static bool mkparent(const char* host) {
    char p[8192];
    snprintf(p, sizeof(p), "%s", host);
    char* slash = strrchr(p, '/');
    if (!slash || slash == p)
        return true;
    *slash = '\0';
    return mkdirs(p);
}

// A file whose bytes come from its SD path; with nwin, only those windows hold data and the
// rest is a hole.
static bool put_file(const char* sd_path, uint64_t size, const uint64_t* win, uint32_t nwin, uint32_t win_len) {
    char host[8192];
    host_path(sd_path, host, sizeof(host));
    if (!mkparent(host))
        return false;
    const int fd = open(host, O_WRONLY | O_CREAT | O_EXCL, 0644);
    if (fd < 0)
        return false;
    const uint64_t key = path_key(sd_path);
    static uint8_t buf[64 * 1024];
    bool ok = true;
    if (nwin == 0) {
        for (uint64_t at = 0; at < size && ok; at += sizeof(buf)) {
            const size_t n = size - at < sizeof(buf) ? (size_t)(size - at) : sizeof(buf);
            gen_fill(key, at, buf, n);
            ok = pwrite(fd, buf, n, (off_t)at) == (ssize_t)n;
        }
    } else {
        for (uint32_t i = 0; i < nwin && ok; i++) {
            if (win[i] >= size)
                continue;
            const size_t n = (size_t)(win_len < size - win[i] ? win_len : size - win[i]);
            gen_fill(key, win[i], buf, n);
            ok = pwrite(fd, buf, n, (off_t)win[i]) == (ssize_t)n;
        }
    }
    ok = ok && ftruncate(fd, (off_t)size) == 0;
    return close(fd) == 0 && ok;
}

#define HUGE_SIZE ((4ull * GIB) + 64u * 1024u + 7u)  // straddles 4 GiB with room on both sides
static const uint64_t g_huge_win[] = { 0, MIB - 8, 4 * MIB - 40, 4 * GIB - 48, HUGE_SIZE - 64 };
#define HUGE_WIN_LEN 96u

// The ExeFS of a test archive: main (any bytes: nothing parses it) and a main.npdm whose META
// gives the system resource size and whose ACI0 gives the program id.
#define TEST_SYSRES 0x00a40000u

typedef struct {
    uint8_t main[0x340];
    uint8_t npdm[0x200];
    NupPackBlob blobs[2];
} TestExefs;

static void exefs_init(TestExefs* e, uint64_t aci_id, uint32_t sysres, uint64_t salt) {
    gen_fill(salt, 0, e->main, sizeof(e->main));
    memcpy(e->main, "NSO0", 4);
    memset(e->npdm, 0, sizeof(e->npdm));
    memcpy(e->npdm, "META", 4);
    memcpy(e->npdm + 0x14, &sysres, 4);
    memcpy(e->npdm + 0x80, "ACI0", 4);
    memcpy(e->npdm + 0x90, &aci_id, 8);
    e->blobs[0] = (NupPackBlob){ "main", e->main, sizeof(e->main), 0, 0 };
    e->blobs[1] = (NupPackBlob){ "main.npdm", e->npdm, sizeof(e->npdm), 0, 0 };
}

#define PY_ACI_ID 0x0100c0de00042000ull  // what --gen's /nupsrc/exefs/main.npdm says

static bool put_blob(const char* sd_path, const void* data, size_t n) {
    char host[8192];
    host_path(sd_path, host, sizeof(host));
    if (!mkparent(host))
        return false;
    FILE* f = fopen(host, "wb");
    if (!f)
        return false;
    const bool ok = fwrite(data, 1, n, f) == n;
    return fclose(f) == 0 && ok;
}

// Trees beside the vfs_romfs ones: RomFS layers for multi-part archives (no .stub files, so an
// SD overlay of them means the same as a newer archive layer), a tree with a sparse 4 GiB file,
// a small tree for the malformed-TOC cases, a RAW game folder, and the ExeFS for build_nup.py.
static bool gen_extra(void) {
    bool ok = true;
    ok = ok && put_file("/upd_base/romfs/a.txt", 10, NULL, 0, 0) &&
         put_file("/upd_base/romfs/keep.bin", 77, NULL, 0, 0) &&
         put_file("/upd_base/romfs/zero.bin", 0, NULL, 0, 0) &&
         put_file("/upd_base/romfs/dir/b.bin", 300, NULL, 0, 0) &&
         put_file("/upd_base/romfs/dir/sub/c.bin", 33, NULL, 0, 0) &&
         put_file("/upd_base/romfs/collide", 5, NULL, 0, 0) &&
         put_file("/upd_base/romfs/only_base/x.bin", 1, NULL, 0, 0);
    ok = ok && put_file("/upd_1/romfs/a.txt", 11, NULL, 0, 0) &&
         put_file("/upd_1/romfs/dir/new.bin", 40, NULL, 0, 0) &&
         put_file("/upd_1/romfs/dir/sub/c.bin", 3, NULL, 0, 0) &&
         put_file("/upd_1/romfs/newdir/y.bin", 64, NULL, 0, 0) &&
         put_file("/upd_1/romfs/collide/inner.txt", 4, NULL, 0, 0) &&
         put_file("/upd_1/romfs/zero.bin", 9, NULL, 0, 0);
    ok = ok && put_file("/upd_2/romfs/a.txt", 12, NULL, 0, 0) &&
         put_file("/upd_2/romfs/dir/new.bin", 0, NULL, 0, 0) &&
         put_file("/upd_2/romfs/z.bin", 1000, NULL, 0, 0) &&
         put_file("/upd_2/romfs/newdir/deeper/q.bin", 2, NULL, 0, 0);
    ok = ok && put_file("/dlc/romfs/dlc_only.bin", 50, NULL, 0, 0);

    ok = ok && put_file("/edge/romfs/a_huge.bin", HUGE_SIZE, g_huge_win,
                        (uint32_t)(sizeof(g_huge_win) / sizeof(g_huge_win[0])), HUGE_WIN_LEN);
    static const uint32_t sizes[] = { 1, 15, 16, 17, 4095, 4096, 4097 };
    for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]) && ok; i++) {
        char p[128];
        snprintf(p, sizeof(p), "/edge/romfs/align/s%u", sizes[i]);
        ok = put_file(p, sizes[i], NULL, 0, 0);
    }
    ok = ok && put_file("/edge/romfs/b_zero", 0, NULL, 0, 0) &&
         put_file("/edge/romfs/chunk4m.bin", 4 * MIB, NULL, 0, 0) &&
         put_file("/edge/romfs/chunk8m.bin", 8 * MIB + 3u, NULL, 0, 0) &&
         put_file("/edge/romfs/sub/zero", 0, NULL, 0, 0) &&
         put_file("/edge/romfs/sub/after.bin", 100, NULL, 0, 0) &&
         put_file("/edge/romfs/sub/zz/last.bin", 1, NULL, 0, 0) &&
         put_file("/edge/romfs/z_end0", 0, NULL, 0, 0);

    ok = ok && put_file("/fuzz/romfs/a.txt", 10, NULL, 0, 0) && put_file("/fuzz/romfs/b.bin", 0, NULL, 0, 0) &&
         put_file("/fuzz/romfs/other/f.dat", 100, NULL, 0, 0) &&
         put_file("/fuzz/romfs/other/g/h.txt", 5, NULL, 0, 0) &&
         put_file("/fuzz/romfs/sub/c.bin", 33, NULL, 0, 0) &&
         put_file("/fuzz/romfs/sub/deeper/d.bin", 17, NULL, 0, 0) &&
         put_file("/fuzz/romfs/sub/deeper/e", 0, NULL, 0, 0);

    TestExefs e;
    exefs_init(&e, PY_ACI_ID, TEST_SYSRES, 7);
    ok = ok && put_blob("/nupsrc/exefs/main", e.main, sizeof(e.main)) &&
         put_blob("/nupsrc/exefs/main.npdm", e.npdm, sizeof(e.npdm));
    ok = ok && put_blob("/rawgame/exefs/main", e.main, sizeof(e.main)) &&
         put_blob("/rawgame/exefs/main.npdm", e.npdm, sizeof(e.npdm)) &&
         put_file("/rawgame/romfs/r.bin", 20, NULL, 0, 0);
    char p[8192];
    host_path("/nups/bad", p, sizeof(p));
    ok = ok && mkdirs(p);
    return ok;
}

// --- Packing ----------------------------------------------------------------------------------

static bool pack(const char* sd_out, const NupPackPart* parts, uint32_t n, NupPackInfo* info) {
    char host[8192];
    host_path(sd_out, host, sizeof(host));
    unlink(host);
    return nupPackWrite(host, parts, n, info);
}

static bool pack_tree(const char* sd_out, const char* sd_romfs, uint64_t tid, const TestExefs* e) {
    char romfs[8192];
    host_path(sd_romfs, romfs, sizeof(romfs));
    const NupPackPart part = { .title_id = tid, .version = 0, .kind = 0, .exefs = e->blobs, .exefs_count = 2,
                               .romfs_host_dir = romfs };
    return pack(sd_out, &part, 1, NULL);
}

// --- Comparing a .nup build with a RAW build ---------------------------------------------------

static const char* base_name(const char* p) {
    const char* s = strrchr(p, '/');
    return s ? s + 1 : p;
}

static bool under(const char* path, const char* root) {
    const size_t n = strlen(root);
    return strncmp(path, root, n) == 0 && path[n] == '/';
}

// Every span of nr against raw's: the same place and size; EXT, naming that very file's TOC
// entry, where raw read it from a tree that went into the archive; SD, from the same path,
// where raw read it from an SD overlay.
static uint32_t compare_spans(const VfsRomfs* raw, const VfsRomfs* nr, const NupArchive* a,
                              const char* const* archived, int narchived, uint32_t* n_ext, uint32_t* n_sd) {
    uint32_t bad = 0;
    *n_ext = *n_sd = 0;
    if (raw->span_count != nr->span_count)
        return 1;
    for (uint32_t i = 0; i < raw->span_count; i++) {
        const VfsRomfsSpan* rs = &raw->spans[i];
        const VfsRomfsSpan* ns = &nr->spans[i];
        const char* rpath = raw->path_pool + rs->path_off;
        bool from_archive = false;
        for (int k = 0; k < narchived; k++)
            from_archive = from_archive || under(rpath, archived[k]);
        if (rs->pad != VFS_SPAN_SRC_SD || rs->data_off != ns->data_off || rs->size != ns->size) {
            bad++;
        } else if (from_archive) {
            (*n_ext)++;
            const char* bn = base_name(rpath);
            if (ns->pad != VFS_SPAN_SRC_EXT || ns->path_off >= a->file_count) {
                bad++;
                continue;
            }
            const NupFileEntry* fe = &a->files[ns->path_off];
            if (fe->name_len != strlen(bn) || memcmp(a->strings + fe->name_off, bn, fe->name_len) != 0 ||
                fe->size != ns->size || fe->codec != 0)
                bad++;
        } else {
            (*n_sd)++;
            if (ns->pad != VFS_SPAN_SRC_SD || ns->path_off >= nr->path_used ||
                strcmp(nr->path_pool + ns->path_off, rpath) != 0)
                bad++;
        }
    }
    return bad;
}

// The checks every successful .nup open must pass, whatever the archive.
static void check_open_shape(const NupArchive* a) {
    CHECK(a->is_nup && a->open && a->toc_buf && a->parts && a->dirs && a->files && a->strings);
    CHECK(a->child_count > 0 && a->archive_size > a->toc_off + a->toc_size - 1u);
    CHECK(nupLastOpenError()[0] == '\0');
}

typedef struct {
    const char* name;
    const char* nup;           // SD path of the archive
    const char* raw_base;      // the RAW build: base dir ...
    const char* raw_ov[8];     // ... and overlays (archive layers first, then SD overlays)
    int raw_nov;
    const char* nup_ov[6];     // SD overlays on the .nup build
    int nup_nov;
    const char* archived[4];   // SD trees that went into the archive
    int narchived;
    uint64_t want_tid;         // nup->title_id
    uint64_t want_aci;         // nupProbe's title id (main.npdm's ACI0)
    uint8_t want_hash;
    uint32_t want_layers;
} ParityCase;

static void test_parity(const ParityCase* c) {
    NupFileInfo exefs[NUP_MAX_EXEFS_FILES];
    u32 exefs_n = 0;
    u64 tid = 0;
    const bool probed = nupProbe(&g_sd, c->nup, &tid, exefs, &exefs_n);
    CHECK_MSG(probed, "%s: %s", c->name, nupLastProbeError());
    CHECK_MSG(tid == c->want_aci, "%s: probe tid %016llx", c->name, (unsigned long long)tid);
    CHECK(nupLastProbeTocTitle() == c->want_tid && nupLastProbeNpdmSysres() == TEST_SYSRES);
    CHECK(exefs_n == 2 && strcmp(exefs[0].name, "main") == 0 && strcmp(exefs[1].name, "main.npdm") == 0);

    NupArchive a;
    hostLogReset();
    const Result orc = nupOpenFull(&a, &g_sd, c->nup);
    CHECK_MSG(orc == 0, "%s: open rc=0x%x %s", c->name, orc, nupLastOpenError());
    if (orc != 0)
        return;
    check_open_shape(&a);
    CHECK_MSG(a.title_id == c->want_tid, "%s: title %016llx", c->name, (unsigned long long)a.title_id);
    CHECK(a.toc_hash == c->want_hash && a.codec_nonzero == 0);
    CHECK(a.has_romfs && a.romfs_layer_count == c->want_layers && a.romfs_dir_idx == a.romfs_dirs[0]);
    CHECK(strstr(hostLogText(), c->want_hash == NUP_TOC_HASH_OK ? "[nup] TOC SHA-256 matches the header"
                                                                 : "[nup] TOC SHA-256 not stored") != NULL);

    // The ExeFS through nupReadExefs, against what nupProbe said.
    u8 buf[0x400];
    CHECK(nupReadExefs(&a, &exefs[1], 0, buf, (size_t)exefs[1].size) == 0 && memcmp(buf, "META", 4) == 0);

    VfsRomfs raw, nr;
    hostLogReset();
    const bool raw_ok = vfsRomfsBuildLayered(&raw, &g_sd, c->raw_base, c->raw_ov, c->raw_nov);
    const bool nup_ok = nupRomfsBuild(&nr, &g_sd, &a, c->nup_ov, c->nup_nov);
    CHECK_MSG(raw_ok && nup_ok, "%s: raw=%d nup=%d", c->name, raw_ok, nup_ok);
    if (!raw_ok || !nup_ok) {
        if (raw_ok)
            vfsRomfsDestroy(&raw);
        if (nup_ok)
            vfsRomfsDestroy(&nr);
        nupClose(&a);
        return;
    }
    char want_line[96];
    snprintf(want_line, sizeof(want_line), "[romfs] virtual IStorage built for 'nup:%016llx': ",
             (unsigned long long)a.title_id);
    CHECK(strstr(hostLogText(), want_line) != NULL);
    CHECK(count_substr(hostLogText(), "]: dir ") == (int)c->want_layers);  // one line per layer walked
    if (strcmp(c->raw_base, "/deep/romfs") == 0)
        CHECK(strstr(hostLogText(), "dirs more than 32 levels deep were not read") != NULL);
    CHECK(nr.ext_read != NULL && nr.ext_ctx == &a && raw.ext_read == NULL);

    // The tables come out byte for byte the same: the walk adds dirs and files in the order
    // walk_sd_tree does, since the TOC lists each dir's entries sorted, as the host shim does.
    CHECK(raw.file_data_off == nr.file_data_off && raw.total_size == nr.total_size);
    const bool same_meta = raw.file_data_off == nr.file_data_off &&
                           memcmp(raw.meta_buf, nr.meta_buf, (size_t)raw.file_data_off) == 0;
    CHECK_MSG(same_meta, "%s: meta_buf differs", c->name);
    uint32_t n_ext = 0, n_sd = 0;
    const uint32_t bad = compare_spans(&raw, &nr, &a, c->archived, c->narchived, &n_ext, &n_sd);
    CHECK_MSG(bad == 0, "%s: %u spans differ", c->name, bad);
    if (c->nup_nov == 0)
        CHECK(n_sd == 0 && nr.path_pool == NULL);

    // What both images mean, read back through vfsRomfsRead only, against each other and the model.
    RomfsCheckStats sr, sn;
    char* lr = romfsCheck(&raw, 0, NULL, NULL, &sr);
    const HostFsStats before = hostFsStats();
    char* ln = romfsCheck(&nr, 0, NULL, NULL, &sn);
    const HostFsStats after = hostFsStats();
    CHECK(sr.problems == 0 && sn.problems == 0);
    CHECK_MSG(strcmp(lr, ln) == 0, "%s: listings differ", c->name);
    // The archive is opened once; EXT reads open nothing.
    CHECK(n_sd > 0 || after.file_opens == before.file_opens);
    FixtureModel m;
    CHECK(fixturesModel(g_root, c->raw_base, c->raw_ov, c->raw_nov, &m));
    char* lm = fixturesListing(&m);
    CHECK_MSG(strcmp(lm, ln) == 0, "%s: listing differs from the model", c->name);
    printf("  %-14s %u spans (%u EXT, %u SD), %u files, %llu bytes read back, meta %s\n", c->name,
           nr.span_count, n_ext, n_sd, sn.files, (unsigned long long)sn.file_bytes,
           same_meta ? "identical" : "DIFFERENT");
    free(lm);
    fixturesModelFree(&m);
    free(lr);
    free(ln);
    vfsRomfsDestroy(&raw);
    vfsRomfsDestroy(&nr);
    nupClose(&a);
    CHECK(!a.is_nup && !a.open && a.toc_buf == NULL && a.files == NULL);
    nupClose(&a);  // a second close is harmless
    CHECK(hostFsLiveObjects() == 1);
}

static void pack_and_test_tree(const char* name, const char* tree, const char* const* ov, int nov) {
    char nup[256];
    snprintf(nup, sizeof(nup), "/nups/%s.nup", name);
    TestExefs e;
    const uint64_t tid = 0x0100000000010000ull + ((uint64_t)strlen(name) << 13);
    exefs_init(&e, tid | 0x42u, TEST_SYSRES, path_key(name));
    CHECK(pack_tree(nup, tree, tid, &e));
    ParityCase c = { .name = name, .nup = nup, .raw_base = tree, .raw_nov = nov, .nup_nov = nov,
                     .archived = { tree }, .narchived = 1, .want_tid = tid, .want_aci = tid | 0x42u,
                     .want_hash = NUP_TOC_HASH_OK, .want_layers = 1 };
    for (int i = 0; i < nov; i++)
        c.raw_ov[i] = c.nup_ov[i] = ov[i];
    test_parity(&c);
}

static void test_trees(void) {
    const char* misc_ab[2] = { "/misc_a/romfs", "/misc_b/romfs" };
    const char* misc_ba[2] = { "/misc_b/romfs", "/misc_a/romfs" };
    const char* misc_skips[5] = { NULL, "", "/nope/romfs", "/notadir", "/misc_a/romfs" };
    const char* deep_mod[1] = { "/deep_mod/romfs" };
    const char* wide_mod[1] = { "/wide_mod/romfs" };
    const char* empty_a[1] = { "/misc_a/romfs" };
    pack_and_test_tree("misc", "/misc/romfs", NULL, 0);
    pack_and_test_tree("deep", "/deep/romfs", NULL, 0);
    pack_and_test_tree("wide", "/wide/romfs", NULL, 0);
    pack_and_test_tree("empty", "/empty/romfs", NULL, 0);
    pack_and_test_tree("onlydirs", "/onlydirs/romfs", NULL, 0);
    pack_and_test_tree("misc_ab", "/misc/romfs", misc_ab, 2);
    pack_and_test_tree("misc_ba", "/misc/romfs", misc_ba, 2);
    pack_and_test_tree("misc_skips", "/misc/romfs", misc_skips, 5);
    pack_and_test_tree("deep_mod", "/deep/romfs", deep_mod, 1);
    pack_and_test_tree("wide_mod", "/wide/romfs", wide_mod, 1);
    pack_and_test_tree("empty_a", "/empty/romfs", empty_a, 1);
}

// The same trees packed by build_nup.py: header v0 without a hash, a NUL-terminated string pool,
// files then dirs in each dir, 0x1000-aligned data, and 0-byte files pointing past the data.
// (Not the edge tree: build_nup.py writes its 4 GiB hole out as data.)
static void test_py_trees(const char* py_dir) {
    static const struct {
        const char* name;
        const char* tree;
    } trees[] = {
        { "misc", "/misc/romfs" }, { "deep", "/deep/romfs" }, { "wide", "/wide/romfs" },
        { "empty", "/empty/romfs" }, { "onlydirs", "/onlydirs/romfs" },
    };
    for (size_t i = 0; i < sizeof(trees) / sizeof(trees[0]); i++) {
        char nup[512], label[64];
        snprintf(nup, sizeof(nup), "%s/%s.nup", py_dir, trees[i].name);
        snprintf(label, sizeof(label), "py:%s", trees[i].name);
        char host[8192];
        struct stat st;
        host_path(nup, host, sizeof(host));
        if (stat(host, &st) != 0) {
            printf("  %-14s (no archive, skipped)\n", label);
            continue;
        }
        ParityCase c = { .name = label, .nup = nup, .raw_base = trees[i].tree, .archived = { trees[i].tree },
                         .narchived = 1, .want_tid = 0x0400000000000000ull, .want_aci = PY_ACI_ID,
                         .want_hash = NUP_TOC_HASH_NONE, .want_layers = 1 };
        test_parity(&c);
    }
}

// --- SD overlays on a .nup base, file by file ----------------------------------------------------

typedef struct {
    const char* want;
    uint32_t seen;
    uint32_t index;
    bool found;
} FindCtx;

static void find_cb(void* ctx, const char* path, uint32_t table_off, uint64_t data_off, uint64_t size) {
    (void)table_off;
    (void)data_off;
    (void)size;
    FindCtx* f = (FindCtx*)ctx;
    if (!f->found && strcmp(path, f->want) == 0) {
        f->found = true;
        f->index = f->seen;
    }
    f->seen++;
}

static const VfsRomfsSpan* span_of(VfsRomfs* r, const char* path) {
    FindCtx f = { .want = path };
    RomfsCheckStats st;
    free(romfsCheck(r, ROMFS_CHECK_NO_DATA, find_cb, &f, &st));
    return f.found && f.index < r->span_count ? &r->spans[f.index] : NULL;
}

static bool ext_is(const NupArchive* a, const VfsRomfsSpan* s, const char* name) {
    if (!s || s->pad != VFS_SPAN_SRC_EXT || s->path_off >= a->file_count)
        return false;
    const NupFileEntry* fe = &a->files[s->path_off];
    return fe->name_len == strlen(name) && memcmp(a->strings + fe->name_off, name, fe->name_len) == 0;
}

static bool sd_is(const VfsRomfs* r, const VfsRomfsSpan* s, const char* sd_path) {
    return s && s->pad == VFS_SPAN_SRC_SD && s->path_off < r->path_used && strcmp(r->path_pool + s->path_off, sd_path) == 0;
}

static void test_overlay_tags(void) {
    const char* ov[2] = { "/misc_a/romfs", "/misc_b/romfs" };
    NupArchive a;
    VfsRomfs r;
    CHECK(nupOpenFull(&a, &g_sd, "/nups/misc.nup") == 0);
    CHECK(nupRomfsBuild(&r, &g_sd, &a, ov, 2));
    CHECK(ext_is(&a, span_of(&r, "/big4m.bin"), "big4m.bin"));
    CHECK(ext_is(&a, span_of(&r, "/日本語/ファイル.bin"), "ファイル.bin"));
    CHECK(ext_is(&a, span_of(&r, "/keep.stub"), "keep.stub"));             // misc_a's keep.stub deletes "keep"
    CHECK(sd_is(&r, span_of(&r, "/dir/empty1"), "/misc_a/romfs/dir/empty1"));   // the source tag flips to SD
    CHECK(sd_is(&r, span_of(&r, "/align/s16"), "/misc_a/romfs/align/s16"));
    CHECK(sd_is(&r, span_of(&r, "/to_delete.bin"), "/misc_b/romfs/to_delete.bin"));  // deleted, re-added
    CHECK(sd_is(&r, span_of(&r, "/new.txt"), "/misc_b/romfs/new.txt"));
    CHECK(span_of(&r, "/café.txt") == NULL);        // replaced by misc_a, then deleted by misc_b
    CHECK(span_of(&r, "/to_delete2.bin") == NULL);  // a .nup file deleted by an SD .stub
    CHECK(span_of(&r, "/x.bin") == NULL);
    vfsRomfsDestroy(&r);
    nupClose(&a);
}

// --- Multi-part archives ---------------------------------------------------------------------------

static void test_layers(void) {
    char base[8192], u1[8192], u2[8192], dlc[8192];
    host_path("/upd_base/romfs", base, sizeof(base));
    host_path("/upd_1/romfs", u1, sizeof(u1));
    host_path("/upd_2/romfs", u2, sizeof(u2));
    host_path("/dlc/romfs", dlc, sizeof(dlc));
    TestExefs e0, e1, e2;
    exefs_init(&e0, 0x0100000000010000ull, TEST_SYSRES, 100);
    exefs_init(&e1, 0x0100000000010000ull, TEST_SYSRES, 101);
    exefs_init(&e2, 0x0100000000010000ull, TEST_SYSRES, 102);
    // Stored out of order: the open sorts the layers newest first, and the DLC is not one.
    const uint8_t meta[] = { 4, 0, 0, 0, 6, 0, 0, 0, '1', '.', '2', '.', '0', 0 };
    const NupPackPart parts[4] = {
        { .title_id = 0x0100000000010800ull, .version = 65536, .kind = 1, .exefs = e1.blobs, .exefs_count = 2,
          .romfs_host_dir = u1 },
        { .title_id = 0x0100000000011001ull, .version = 0, .kind = 2, .romfs_host_dir = dlc },
        { .title_id = 0x0100000000010000ull, .version = 0, .kind = 0, .exefs = e0.blobs, .exefs_count = 2,
          .romfs_host_dir = base },
        { .title_id = 0x0100000000010800ull, .version = 131072, .kind = 1, .exefs = e2.blobs, .exefs_count = 2,
          .romfs_host_dir = u2, .meta = meta, .meta_size = sizeof(meta) },
    };
    CHECK(pack("/nups/layers.nup", parts, 4, NULL));

    NupFileInfo exefs[NUP_MAX_EXEFS_FILES];
    u32 n = 0;
    CHECK(nupProbe(&g_sd, "/nups/layers.nup", NULL, exefs, &n) && n == 2);
    NupArchive a;
    CHECK(nupOpenFull(&a, &g_sd, "/nups/layers.nup") == 0);
    CHECK(a.part_count == 4 && a.romfs_layer_count == 3);
    CHECK(a.romfs_dirs[0] == a.parts[3].romfs_dir_idx && a.romfs_dirs[1] == a.parts[0].romfs_dir_idx &&
          a.romfs_dirs[2] == a.parts[2].romfs_dir_idx);
    CHECK(a.title_id == 0x0100000000010800ull && nupLastProbeTocTitle() == a.title_id);
    CHECK(a.parts[3].meta_size == sizeof(meta));
    // The probe picked the newest update's ExeFS.
    u8 buf[sizeof(e2.main)];
    CHECK(nupReadExefs(&a, &exefs[0], 0, buf, sizeof(buf)) == 0 && memcmp(buf, e2.main, sizeof(buf)) == 0);
    u8 mbuf[sizeof(meta)];
    CHECK(nupReadRaw(&a, a.parts[3].meta_off, mbuf, sizeof(mbuf)) == 0 && memcmp(mbuf, meta, sizeof(meta)) == 0);
    nupClose(&a);

    ParityCase c = { .name = "layers", .nup = "/nups/layers.nup", .raw_base = "/upd_base/romfs",
                     .raw_ov = { "/upd_1/romfs", "/upd_2/romfs" }, .raw_nov = 2,
                     .archived = { "/upd_base/romfs", "/upd_1/romfs", "/upd_2/romfs" }, .narchived = 3,
                     .want_tid = 0x0100000000010800ull, .want_aci = 0x0100000000010000ull,
                     .want_hash = NUP_TOC_HASH_OK, .want_layers = 3 };
    test_parity(&c);
    ParityCase c2 = c;
    c2.name = "layers+sd";
    c2.raw_ov[2] = "/misc_a/romfs";
    c2.raw_ov[3] = "/misc_b/romfs";
    c2.raw_nov = 4;
    c2.nup_ov[0] = "/misc_a/romfs";
    c2.nup_ov[1] = "/misc_b/romfs";
    c2.nup_nov = 2;
    test_parity(&c2);

    // A Switch 2 upgrade outranks any update, whatever the versions.
    const NupPackPart s2parts[3] = {
        { .title_id = 0x0100000000010000ull, .version = 0, .kind = 0, .exefs = e0.blobs, .exefs_count = 2,
          .romfs_host_dir = base },
        { .title_id = 0x0400000000020000ull, .version = 0, .kind = 1, .exefs = e2.blobs, .exefs_count = 2,
          .romfs_host_dir = u2 },
        { .title_id = 0x0100000000010800ull, .version = 393216, .kind = 1, .exefs = e1.blobs, .exefs_count = 2,
          .romfs_host_dir = u1 },
    };
    CHECK(pack("/nups/s2.nup", s2parts, 3, NULL));
    CHECK(nupOpenFull(&a, &g_sd, "/nups/s2.nup") == 0);
    CHECK(a.title_id == 0x0400000000020000ull && a.romfs_layer_count == 3 &&
          a.romfs_dirs[0] == a.parts[1].romfs_dir_idx && a.romfs_dirs[1] == a.parts[2].romfs_dir_idx &&
          a.romfs_dirs[2] == a.parts[0].romfs_dir_idx);
    nupClose(&a);
    ParityCase c3 = c;
    c3.name = "s2";
    c3.nup = "/nups/s2.nup";
    c3.raw_ov[0] = "/upd_1/romfs";
    c3.raw_ov[1] = "/upd_2/romfs";
    c3.want_tid = 0x0400000000020000ull;
    test_parity(&c3);
}

// --- ExeFS reads, codecs, and a RAW dump next to a .nup ------------------------------------------

// A zstd frame with the ZBIC magic (what the bundled decoder takes), single segment, holding the
// data in raw blocks: compressed in name only, but decoded by the real decoder.
static size_t zbic_raw_frame(uint8_t* out, const uint8_t* src, uint32_t n) {
    size_t o = 0;
    memcpy(out, "ZBIC", 4);
    o = 4;
    out[o++] = 0xA0;  // Frame_Content_Size of 4 bytes, Single_Segment
    memcpy(out + o, &n, 4);
    o += 4;
    uint32_t done = 0;
    do {
        const uint32_t bs = n - done > 0x20000u ? 0x20000u : n - done;
        const uint32_t bh = (done + bs == n ? 1u : 0u) | (bs << 3);  // Block_Type 0 (raw)
        out[o++] = (uint8_t)bh;
        out[o++] = (uint8_t)(bh >> 8);
        out[o++] = (uint8_t)(bh >> 16);
        memcpy(out + o, src + done, bs);
        o += bs;
        done += bs;
    } while (done < n);
    return o;
}

static const NupFileInfo* find_fi(const NupFileInfo* v, u32 n, const char* name) {
    for (u32 i = 0; i < n; i++) {
        if (strcmp(v[i].name, name) == 0)
            return &v[i];
    }
    return NULL;
}

static void test_exefs(void) {
    TestExefs e;
    exefs_init(&e, 0x0100000000077000ull, TEST_SYSRES, 55);
    static uint8_t rtld_raw[5000], rtld_z[5100], sdk[64];
    gen_fill(56, 0, rtld_raw, sizeof(rtld_raw));
    gen_fill(57, 0, sdk, sizeof(sdk));
    const size_t zn = zbic_raw_frame(rtld_z, rtld_raw, sizeof(rtld_raw));
    const NupPackBlob blobs[4] = {
        e.blobs[0], e.blobs[1],
        { "rtld", rtld_z, zn, 1, sizeof(rtld_raw) },
        { "sdk", sdk, sizeof(sdk), 2, sizeof(sdk) },
    };
    char romfs[8192];
    host_path("/fuzz/romfs", romfs, sizeof(romfs));
    const NupPackPart part = { .title_id = 0x0100000000077000ull, .exefs = blobs, .exefs_count = 4, .romfs_host_dir = romfs };
    CHECK(pack("/nups/exefs.nup", &part, 1, NULL));

    NupFileInfo fi[NUP_MAX_EXEFS_FILES];
    u32 n = 0;
    u64 tid = 0;
    CHECK(nupProbe(&g_sd, "/nups/exefs.nup", &tid, fi, &n) && n == 4 && tid == 0x0100000000077000ull);
    const NupFileInfo* fmain = find_fi(fi, n, "main");
    const NupFileInfo* frtld = find_fi(fi, n, "rtld");
    const NupFileInfo* fsdk = find_fi(fi, n, "sdk");
    CHECK(fmain && frtld && fsdk);
    if (!fmain || !frtld || !fsdk)
        return;
    CHECK(frtld->codec == 1 && frtld->size == sizeof(rtld_raw) && frtld->comp_size == zn && fsdk->codec == 2);
    NupArchive a;
    CHECK(nupOpenFull(&a, &g_sd, "/nups/exefs.nup") == 0 && a.codec_nonzero == 2);

    static uint8_t buf[8192];
    CHECK(nupReadExefs(&a, fmain, 0, buf, sizeof(e.main)) == 0 && memcmp(buf, e.main, sizeof(e.main)) == 0);
    CHECK(nupReadExefs(&a, fmain, 0x101, buf, 0x33) == 0 && memcmp(buf, e.main + 0x101, 0x33) == 0);
    CHECK(nupReadExefs(&a, fmain, sizeof(e.main), buf, 0) == 0);
    CHECK(nupReadExefs(&a, fmain, sizeof(e.main) - 4, buf, 5) == RC_BAD);  // past the end: not the next file's bytes
    CHECK(nupReadExefs(&a, fmain, sizeof(e.main) + 1, buf, 0) == RC_BAD);
    CHECK(nupReadExefs(&a, fmain, ~0ull - 2, buf, 8) == RC_BAD);
    memset(buf, 0, sizeof(buf));
    CHECK(nupReadExefs(&a, frtld, 0, buf, sizeof(rtld_raw)) == 0 && memcmp(buf, rtld_raw, sizeof(rtld_raw)) == 0);
    memset(buf, 0, sizeof(buf));
    CHECK(nupReadExefs(&a, frtld, 100, buf, 1000) == 0 && memcmp(buf, rtld_raw + 100, 1000) == 0);
    CHECK(nupReadExefs(&a, frtld, 4000, buf, 1001) == RC_BAD);
    CHECK(nupReadExefs(&a, fsdk, 0, buf, 16) == RC_BAD);  // an unknown codec is never handed out as code
    CHECK(nupReadRaw(&a, 0, buf, 4) == 0 && memcmp(buf, "NUP\x01", 4) == 0);
    CHECK(nupReadRaw(&a, a.archive_size - 2, buf, 4) == RC_IO);

    // Compressed ExeFS files do not stop the RomFS: only RomFS entries are checked.
    VfsRomfs r;
    CHECK(nupRomfsBuild(&r, NULL, &a, NULL, 0) && r.span_count == 7);
    vfsRomfsDestroy(&r);
    nupClose(&a);
    CHECK(nupReadExefs(&a, fmain, 0, buf, 4) == RC_BAD && nupReadRaw(&a, 0, buf, 4) == RC_NOT_INIT);

    // A RAW dump goes through her code as before; is_nup stays clear and there is no archive file.
    NupFileInfo rfi[NUP_MAX_EXEFS_FILES];
    u32 rn = 0;
    u64 rtid = 0;
    CHECK(nupProbeRaw(&g_sd, "/rawgame", &rtid, rfi, &rn) && rn == 2 && rtid == PY_ACI_ID);
    CHECK(rfi[0].offset == 0 && rfi[0].comp_size == 0 && rfi[0].codec == 0);
    NupArchive raw;
    memset(&raw, 0xA5, sizeof(raw));  // nupOpenRaw must not depend on what was there
    CHECK(nupOpenRaw(&raw, &g_sd, "/rawgame") == 0 && raw.open && !raw.is_nup && raw.has_romfs);
    const NupFileInfo* rmain = find_fi(rfi, rn, "main");
    CHECK(rmain && nupReadExefs(&raw, rmain, 0, buf, sizeof(e.main)) == 0);
    CHECK(nupReadRaw(&raw, 0, buf, 4) == RC_NOT_INIT);
    CHECK(!nupRomfsBuild(&r, &g_sd, &raw, NULL, 0) && !r.ready);
    nupClose(&raw);
    CHECK(!raw.open && hostFsLiveObjects() == 1);
    NupArchive zero = {};
    nupClose(&zero);  // a zero NupArchive is RAW: closing it touches no file
    nupClose(NULL);
    CHECK(hostFsLiveObjects() == 1);

    // A .nup without any RomFS: nothing to build, and the log says so.
    const NupPackPart only_exefs = { .title_id = 0x0100000000077000ull, .exefs = e.blobs, .exefs_count = 2 };
    CHECK(pack("/nups/noromfs.nup", &only_exefs, 1, NULL));
    CHECK(nupOpenFull(&a, &g_sd, "/nups/noromfs.nup") == 0 && !a.has_romfs && a.romfs_layer_count == 0);
    hostLogReset();
    CHECK(!nupRomfsBuild(&r, &g_sd, &a, NULL, 0) && !r.ready && strstr(hostLogText(), "has no RomFS") != NULL);
    nupClose(&a);
    CHECK(hostFsLiveObjects() == 1);
}

// --- Reader edge cases, against an image assembled from the host files --------------------------

typedef struct {
    char* path;
    uint64_t data_off;
    uint64_t size;
} Placed;

typedef struct {
    Placed* v;
    uint32_t n, cap;
} PlaceList;

static void place_cb(void* ctx, const char* path, uint32_t table_off, uint64_t data_off, uint64_t size) {
    (void)table_off;
    PlaceList* l = (PlaceList*)ctx;
    if (l->n == l->cap) {
        l->cap = l->cap ? l->cap * 2u : 64u;
        l->v = (Placed*)realloc(l->v, l->cap * sizeof(Placed));
        if (!l->v)
            abort();
    }
    l->v[l->n++] = (Placed){ strdup(path), data_off, size };
}

static int cmp_placed(const void* a, const void* b) {
    const Placed* x = (const Placed*)a;
    const Placed* y = (const Placed*)b;
    if (x->data_off != y->data_off)
        return x->data_off < y->data_off ? -1 : 1;
    return (x->size > y->size) - (x->size < y->size);
}

static bool pread_host(const char* host, uint64_t off, uint8_t* dst, size_t n) {
    const int fd = open(host, O_RDONLY);
    if (fd < 0)
        return false;
    size_t got = 0;
    while (got < n) {
        const ssize_t r = pread(fd, dst + got, n - got, (off_t)(off + got));
        if (r <= 0)
            break;
        got += (size_t)r;
    }
    close(fd);
    return got == n;
}

// Expected bytes of [off, off + len) of an image whose metadata is meta (the RAW build's, which
// never touched the archive) and whose files are the host files under host_root, placed where
// the file table says.
static void expected_range(const uint8_t* meta, uint64_t data_start, uint64_t total, const PlaceList* pl,
                           const char* host_root, uint64_t off, uint64_t len, uint8_t* out) {
    memset(out, 0, (size_t)len);
    const uint64_t end = off + len;
    if (off < data_start) {
        const uint64_t m = (end < data_start ? end : data_start) - off;
        memcpy(out, meta + off, (size_t)m);
    }
    (void)total;
    for (uint32_t i = 0; i < pl->n; i++) {
        const uint64_t fs = data_start + pl->v[i].data_off;
        const uint64_t fe = fs + pl->v[i].size;
        if (fe <= off || fs >= end)
            continue;
        const uint64_t a = fs > off ? fs : off;
        const uint64_t b = fe < end ? fe : end;
        char host[8192];
        snprintf(host, sizeof(host), "%s%s", host_root, pl->v[i].path);
        if (!pread_host(host, a - fs, out + (a - off), (size_t)(b - a)))
            memset(out + (a - off), 0xEE, (size_t)(b - a));  // cannot match a correct read
    }
}

static uint64_t rng(uint64_t* x) {
    *x ^= *x << 13;
    *x ^= *x >> 7;
    *x ^= *x << 17;
    return *x;
}

static u32 token_of(VfsRomfs* r, const char* path) {
    const VfsRomfsSpan* s = span_of(r, path);
    return s && s->pad == VFS_SPAN_SRC_EXT ? s->path_off : UINT32_MAX;
}

static void test_edge(void) {
    char host_tree[8192], host_nup[8192];
    host_path("/edge/romfs", host_tree, sizeof(host_tree));
    TestExefs e;
    exefs_init(&e, 0x0100000000088000ull, TEST_SYSRES, 88);
    CHECK(pack_tree("/nups/edge.nup", "/edge/romfs", 0x0100000000088000ull, &e));
    host_path("/nups/edge.nup", host_nup, sizeof(host_nup));
    struct stat st;
    CHECK(stat(host_nup, &st) == 0 && (uint64_t)st.st_size > HUGE_SIZE);
    // The 4 GiB file must have stayed a hole, or this test would fill the disk.
    CHECK_MSG((uint64_t)st.st_blocks * 512u < 64u * MIB, "edge.nup uses %llu bytes",
              (unsigned long long)st.st_blocks * 512u);

    NupArchive a;
    CHECK(nupOpenFull(&a, &g_sd, "/nups/edge.nup") == 0);
    uint32_t above_4g = 0;
    for (u64 i = 0; i < a.file_count; i++)
        above_4g += a.files[i].data_off > 4 * GIB;
    CHECK(above_4g >= 10);  // everything packed after the 4 GiB file

    VfsRomfs raw, nr;
    CHECK(vfsRomfsBuildLayered(&raw, &g_sd, "/edge/romfs", NULL, 0));
    hostLogReset();
    CHECK(nupRomfsBuild(&nr, &g_sd, &a, NULL, 0));
    CHECK(raw.total_size == nr.total_size && raw.file_data_off == nr.file_data_off &&
          memcmp(raw.meta_buf, nr.meta_buf, (size_t)raw.file_data_off) == 0);
    CHECK(nr.total_size > 4 * GIB + MIB);
    RomfsCheckStats rs, ns;
    PlaceList pl = {};
    char* lr = romfsCheck(&raw, ROMFS_CHECK_NO_DATA, NULL, NULL, &rs);
    char* ln = romfsCheck(&nr, ROMFS_CHECK_NO_DATA, place_cb, &pl, &ns);
    CHECK(rs.problems == 0 && ns.problems == 0 && strcmp(lr, ln) == 0 && pl.n == 15);
    free(lr);
    free(ln);
    qsort(pl.v, pl.n, sizeof(Placed), cmp_placed);

    // Reads aimed at the edges: the end of the metadata, every file's start and end, the padding,
    // 0-byte files, the 4 GiB line of the image and of the big file, the 4 MiB read chunks inside
    // the 8 MiB file, and the image's end.
    uint64_t marks[96];
    uint32_t nm = 0;
    marks[nm++] = 0;
    marks[nm++] = nr.file_data_off;
    marks[nm++] = nr.total_size;
    marks[nm++] = 4 * GIB;
    for (uint32_t i = 0; i < pl.n && nm + 8 < 96; i++) {
        const uint64_t s = nr.file_data_off + pl.v[i].data_off;
        marks[nm++] = s;
        marks[nm++] = s + pl.v[i].size;
        if (strcmp(pl.v[i].path, "/chunk8m.bin") == 0) {
            marks[nm++] = s + 4 * MIB;
            marks[nm++] = s + 8 * MIB;
        }
        if (strcmp(pl.v[i].path, "/a_huge.bin") == 0) {
            for (size_t w = 0; w < sizeof(g_huge_win) / sizeof(g_huge_win[0]); w++)
                marks[nm++] = s + g_huge_win[w] + HUGE_WIN_LEN / 2u;
        }
    }
    uint8_t* got = (uint8_t*)xmalloc(10 * MIB);
    uint8_t* want = (uint8_t*)xmalloc(10 * MIB);
    uint8_t* want_raw = (uint8_t*)xmalloc(10 * MIB);
    uint64_t x = 0x243f6a8885a308d3ull;
    uint32_t bad = 0, bad_raw = 0, big_reads = 0;
    for (uint32_t it = 0; it < 3000; it++) {
        uint64_t off;
        if (rng(&x) % 5u == 0)
            off = rng(&x) % (nr.total_size + 64u);
        else
            off = marks[rng(&x) % nm] + (rng(&x) % 41u) - 20u;
        if (off > nr.total_size + 64u)
            off = 0;
        uint64_t len = rng(&x) % 70000u;
        if (rng(&x) % 64u == 0) {
            len = 9 * MIB + rng(&x) % 4096u;
            big_reads++;
        }
        const uint64_t exp_len = (off >= nr.total_size || len == 0) ? 0 : (len < nr.total_size - off ? len : nr.total_size - off);
        u64 g = ~0ull;
        const Result rc = vfsRomfsRead(&nr, off, got, len, &g);
        expected_range(raw.meta_buf, nr.file_data_off, nr.total_size, &pl, host_tree, off, exp_len, want);
        if (rc != 0 || g != exp_len || memcmp(got, want, (size_t)exp_len) != 0)
            bad++;
        u64 g2 = ~0ull;
        const Result rc2 = vfsRomfsRead(&raw, off, want_raw, len, &g2);
        if (rc2 != 0 || g2 != exp_len || memcmp(want_raw, want, (size_t)exp_len) != 0)
            bad_raw++;
    }
    CHECK_MSG(bad == 0, "%u of 3000 .nup reads differ from the expected image", bad);
    CHECK_MSG(bad_raw == 0, "%u of 3000 RAW reads differ from the expected image", bad_raw);
    printf("  edge: image 0x%llx bytes, %u files (%u at archive offsets past 4 GiB), 3000 reads (%u of 9 MiB)\n",
           (unsigned long long)nr.total_size, pl.n, above_4g, big_reads);

    // At and past the end.
    u64 g = 1;
    CHECK(vfsRomfsRead(&nr, nr.total_size, got, 100, &g) == 0 && g == 0);
    CHECK(vfsRomfsRead(&nr, nr.total_size - 5u, got, 100, &g) == 0 && g == 5);
    CHECK(vfsRomfsRead(&nr, ~0ull, got, 100, &g) == 0 && g == 0);

    // ext_read itself: the 4 MiB chunking, every argument check, short reads, failures.
    VfsRomfsExtReadFn rd = nr.ext_read;
    void* ctx = nr.ext_ctx;
    const u32 t8 = token_of(&nr, "/chunk8m.bin");
    const u32 thuge = token_of(&nr, "/a_huge.bin");
    CHECK(t8 != UINT32_MAX && thuge != UINT32_MAX);
    char h8[8192], hhuge[8192];
    snprintf(h8, sizeof(h8), "%.8000s/chunk8m.bin", host_tree);
    snprintf(hhuge, sizeof(hhuge), "%.8000s/a_huge.bin", host_tree);
    static const struct {
        uint64_t off, len;
        uint64_t reads;
    } chunks[] = {
        { 0, 8 * MIB + 3u, 3 }, { 0, 4 * MIB, 1 }, { 1, 4 * MIB, 1 }, { 0, 4 * MIB + 1u, 2 },
        { 3, 8 * MIB, 2 }, { 8 * MIB + 2u, 1, 1 }, { 8 * MIB + 3u, 0, 0 },
    };
    for (size_t i = 0; i < sizeof(chunks) / sizeof(chunks[0]); i++) {
        const HostFsStats s0 = hostFsStats();
        const Result rc = rd(ctx, t8, chunks[i].off, got, chunks[i].len);
        const HostFsStats s1 = hostFsStats();
        CHECK_MSG(rc == 0 && s1.file_reads - s0.file_reads == chunks[i].reads, "chunk case %zu: rc=0x%x reads=%llu", i,
                  rc, (unsigned long long)(s1.file_reads - s0.file_reads));
        CHECK(pread_host(h8, chunks[i].off, want, (size_t)chunks[i].len) && memcmp(got, want, (size_t)chunks[i].len) == 0);
    }
    CHECK(rd(ctx, thuge, 4 * GIB - 48u, got, 96) == 0 && pread_host(hhuge, 4 * GIB - 48u, want, 96) &&
          memcmp(got, want, 96) == 0);
    memset(want, 0, 4096);
    CHECK(rd(ctx, thuge, 4 * GIB + 1000u, got, 4096) == 0 && memcmp(got, want, 4096) == 0);

    hostLogReset();
    CHECK(rd(ctx, t8, 8 * MIB + 3u, got, 1) == RC_BAD);
    CHECK(rd(ctx, t8, 8 * MIB + 4u, got, 0) == RC_BAD);
    CHECK(rd(ctx, t8, 1, got, ~0ull) == RC_BAD);
    CHECK(rd(ctx, (u32)a.file_count, 0, got, 1) == RC_BAD);
    CHECK(rd(ctx, UINT32_MAX, 0, got, 1) == RC_BAD);
    hostFsFailNextReads(1);
    CHECK(rd(ctx, t8, 0, got, 16) == RC_IO);
    CHECK(count_substr(hostLogText(), "[romfs] nup read failed") == 1);  // the first failure only
    CHECK(strstr(hostLogText(), "file 4294967295") == NULL);
    // A short read (the archive shrank) zero-fills, as an SD file's does, and is no failure.
    hostFsSetReadCap(MIB);
    memset(got, 0x55, 3 * MIB);
    CHECK(rd(ctx, t8, 0, got, 3 * MIB) == 0);
    hostFsSetReadCap(0);
    CHECK(pread_host(h8, 0, want, MIB) && memcmp(got, want, MIB) == 0);
    memset(want, 0, 2 * MIB);
    CHECK(memcmp(got + MIB, want, 2 * MIB) == 0);
    // A failed span read reports the bytes before it (here the end of the metadata: no IPC).
    CHECK(nr.span_count && nr.spans[0].data_off == 0 && nr.spans[0].pad == VFS_SPAN_SRC_EXT && nr.spans[0].size);
    hostFsFailNextReads(1);
    CHECK(vfsRomfsRead(&nr, nr.file_data_off - 10u, got, 100, &g) == RC_IO && g == 10);
    CHECK(memcmp(got, raw.meta_buf + nr.file_data_off - 10u, 10) == 0);
    const VfsRomfsSpan* s8 = span_of(&nr, "/chunk8m.bin");
    CHECK(count_substr(hostLogText(), "[romfs] nup read failed") == 1);

    // Each build logs its own first failure.
    VfsRomfs nr2;
    CHECK(nupRomfsBuild(&nr2, NULL, &a, NULL, 0));
    hostFsFailNextReads(1);
    CHECK(nr2.ext_read(nr2.ext_ctx, t8, 0, got, 1) == RC_IO);
    CHECK(count_substr(hostLogText(), "[romfs] nup read failed") == 2);
    vfsRomfsDestroy(&nr2);

    // The archive closed under a live image: reads fail cleanly instead of touching freed memory.
    nupClose(&a);
    CHECK(rd(ctx, t8, 0, got, 16) == RC_BAD);
    CHECK(s8 && vfsRomfsRead(&nr, nr.file_data_off + s8->data_off, got, 16, &g) == RC_BAD && g == 0);

    for (uint32_t i = 0; i < pl.n; i++)
        free(pl.v[i].path);
    free(pl.v);
    free(got);
    free(want);
    free(want_raw);
    vfsRomfsDestroy(&raw);
    vfsRomfsDestroy(&nr);
    CHECK(hostFsLiveObjects() == 1);
}

// --- Malformed TOCs -----------------------------------------------------------------------------

typedef struct {
    uint8_t* img;
    size_t size;
    uint64_t toc_off, toc_size;
    uint32_t parts;
    uint64_t dirs, files, str_off, str_size;
    uint64_t parts_at, dirs_at, files_at, children_at, child_count, strings_at;  // offsets in img
} Img;

static bool img_load(const char* sd_path, Img* m) {
    char host[8192];
    host_path(sd_path, host, sizeof(host));
    struct stat st;
    if (stat(host, &st) != 0)
        return false;
    m->size = (size_t)st.st_size;
    m->img = (uint8_t*)xmalloc(m->size);
    if (!pread_host(host, 0, m->img, m->size))
        return false;
    memcpy(&m->toc_off, m->img + 0x08, 8);
    memcpy(&m->toc_size, m->img + 0x10, 8);
    const uint8_t* t = m->img + m->toc_off;
    memcpy(&m->parts, t + 0x04, 4);
    memcpy(&m->dirs, t + 0x08, 8);
    memcpy(&m->files, t + 0x10, 8);
    memcpy(&m->str_off, t + 0x18, 8);
    memcpy(&m->str_size, t + 0x20, 8);
    m->parts_at = m->toc_off + 0x30;
    m->dirs_at = m->parts_at + m->parts * 0x40ull;
    m->files_at = m->dirs_at + m->dirs * 0x18ull;
    m->children_at = m->files_at + m->files * 0x50ull;
    m->strings_at = m->toc_off + m->str_off;
    m->child_count = (m->strings_at - m->children_at) / 4u;
    return true;
}

static uint32_t rd32(const uint8_t* b, uint64_t off) {
    uint32_t v;
    memcpy(&v, b + off, 4);
    return v;
}

static void wr32(uint8_t* b, uint64_t off, uint32_t v) { memcpy(b + off, &v, 4); }
static void wr64(uint8_t* b, uint64_t off, uint64_t v) { memcpy(b + off, &v, 8); }
static void wr8(uint8_t* b, uint64_t off, uint8_t v) { b[off] = v; }

static uint64_t dir_rec(const Img* m, uint32_t i) { return m->dirs_at + (uint64_t)i * 0x18u; }
static uint64_t file_rec(const Img* m, uint32_t i) { return m->files_at + (uint64_t)i * 0x50u; }
static uint64_t part_rec(const Img* m, uint32_t i) { return m->parts_at + (uint64_t)i * 0x40u; }

static uint32_t dir_named(const Img* m, const char* name) {
    for (uint32_t i = 0; i < m->dirs; i++) {
        const uint32_t no = rd32(m->img, dir_rec(m, i)), nl = rd32(m->img, dir_rec(m, i) + 4);
        if (nl == strlen(name) && memcmp(m->img + m->strings_at + no, name, nl) == 0)
            return i;
    }
    return UINT32_MAX;
}

static uint32_t file_named(const Img* m, const char* name) {
    for (uint32_t i = 0; i < m->files; i++) {
        const uint32_t no = rd32(m->img, file_rec(m, i)), nl = rd32(m->img, file_rec(m, i) + 4);
        if (nl == strlen(name) && memcmp(m->img + m->strings_at + no, name, nl) == 0)
            return i;
    }
    return UINT32_MAX;
}

// The offset in img of the slot in dir's children that holds id.
static uint64_t slot_of(const Img* m, uint32_t dir, uint32_t id) {
    const uint32_t first = rd32(m->img, dir_rec(m, dir) + 8), count = rd32(m->img, dir_rec(m, dir) + 12);
    for (uint32_t k = 0; k < count; k++) {
        const uint64_t at = m->children_at + 4ull * (first + k);
        if (rd32(m->img, at) == id)
            return at;
    }
    return 0;
}

typedef enum {
    EXPECT_OPEN_FAILS,   // nupOpenFull fails with reason
    EXPECT_BUILD_FAILS,  // opens, then nupRomfsBuild fails and logs reason
    EXPECT_WORKS,        // opens and builds; reason is in the log
} Expect;

typedef void (*MutateFn)(const Img* m, uint8_t* img, size_t* size);

typedef struct {
    const char* name;
    MutateFn fn;
    Expect expect;
    const char* reason;
} BadCase;

static const Img* g_fz;  // the fuzz archive, for the mutators
#define FZ_DIR(n) dir_named(g_fz, n)
#define FZ_FILE(n) file_named(g_fz, n)
#define FZ_NODE_FILE(n) ((uint32_t)g_fz->dirs + file_named(g_fz, n))

static void m_hdr_magic(const Img* m, uint8_t* b, size_t* n) { (void)m; (void)n; b[3] = 2; }
static void m_toc_magic(const Img* m, uint8_t* b, size_t* n) { (void)n; b[m->toc_off] = 'X'; }
static void m_toc_small(const Img* m, uint8_t* b, size_t* n) { (void)m; (void)n; wr64(b, 0x10, 0x40); }
static void m_toc_huge(const Img* m, uint8_t* b, size_t* n) { (void)m; (void)n; wr64(b, 0x10, 1ull << 40); }
static void m_toc_eof(const Img* m, uint8_t* b, size_t* n) { (void)m; wr64(b, 0x08, *n - 0x100u); }
static void m_toc_off_wrap(const Img* m, uint8_t* b, size_t* n) { (void)m; (void)n; wr64(b, 0x08, ~0ull - 7u); }
static void m_truncated(const Img* m, uint8_t* b, size_t* n) { (void)m; (void)b; *n = 0x40; }
static void m_empty(const Img* m, uint8_t* b, size_t* n) { (void)m; (void)b; *n = 0; }
static void m_parts0(const Img* m, uint8_t* b, size_t* n) { (void)n; wr32(b, m->toc_off + 4, 0); }
static void m_parts129(const Img* m, uint8_t* b, size_t* n) { (void)n; wr32(b, m->toc_off + 4, 129); }
static void m_dirs1(const Img* m, uint8_t* b, size_t* n) { (void)n; wr64(b, m->toc_off + 8, 1); }
static void m_dirs_huge(const Img* m, uint8_t* b, size_t* n) { (void)n; wr64(b, m->toc_off + 8, 1ull << 60); }
static void m_dirs_wrap(const Img* m, uint8_t* b, size_t* n) { (void)n; wr64(b, m->toc_off + 8, ~0ull / 0x18u + 2u); }
static void m_files_huge(const Img* m, uint8_t* b, size_t* n) { (void)n; wr64(b, m->toc_off + 0x10, 1ull << 61); }
static void m_files_more(const Img* m, uint8_t* b, size_t* n) { (void)n; wr64(b, m->toc_off + 0x10, m->files + 1000u); }
static void m_str_below(const Img* m, uint8_t* b, size_t* n) { (void)n; wr64(b, m->toc_off + 0x18, m->str_off - (m->strings_at - m->children_at) - 4u); }
static void m_str_past(const Img* m, uint8_t* b, size_t* n) { (void)n; wr64(b, m->toc_off + 0x20, m->toc_size); }
static void m_str_wrap(const Img* m, uint8_t* b, size_t* n) { (void)n; wr64(b, m->toc_off + 0x20, ~0ull); }
static void m_dir_name_out(const Img* m, uint8_t* b, size_t* n) { (void)n; wr32(b, dir_rec(m, FZ_DIR("sub")), (uint32_t)m->str_size - 1u); }
static void m_dir_name_long(const Img* m, uint8_t* b, size_t* n) { (void)n; wr32(b, dir_rec(m, FZ_DIR("sub")) + 4, 0x301); }
static void m_file_name_out(const Img* m, uint8_t* b, size_t* n) { (void)n; wr32(b, file_rec(m, FZ_FILE("c.bin")), (uint32_t)m->str_size); }
static void m_file_name_wrap(const Img* m, uint8_t* b, size_t* n) { (void)n; wr32(b, file_rec(m, FZ_FILE("c.bin")), 0xFFFFFFF0u); }
static void m_children_past(const Img* m, uint8_t* b, size_t* n) { (void)n; wr32(b, dir_rec(m, FZ_DIR("sub")) + 12, (uint32_t)m->child_count); }
static void m_children_wrap(const Img* m, uint8_t* b, size_t* n) { (void)n; wr32(b, dir_rec(m, FZ_DIR("sub")) + 8, 0xFFFFFFFFu); }
static void m_child_id(const Img* m, uint8_t* b, size_t* n) { (void)n; wr32(b, slot_of(m, FZ_DIR("sub"), FZ_NODE_FILE("c.bin")), (uint32_t)(m->dirs + m->files)); }
static void m_child_id_max(const Img* m, uint8_t* b, size_t* n) { (void)n; wr32(b, slot_of(m, FZ_DIR("sub"), FZ_NODE_FILE("c.bin")), 0xFFFFFFFFu); }
static void m_root_child(const Img* m, uint8_t* b, size_t* n) { (void)n; wr32(b, slot_of(m, FZ_DIR("sub"), FZ_NODE_FILE("c.bin")), 0); }
static void m_dir_twice(const Img* m, uint8_t* b, size_t* n) {
    (void)n;
    wr32(b, slot_of(m, FZ_DIR("romfs"), FZ_NODE_FILE("a.txt")), FZ_DIR("sub"));
}
// other -> g -> other, with romfs's entry for "other" pointing at a file instead.
static void m_cycle(const Img* m, uint8_t* b, size_t* n) {
    (void)n;
    wr32(b, slot_of(m, FZ_DIR("g"), FZ_NODE_FILE("h.txt")), FZ_DIR("other"));
    wr32(b, slot_of(m, FZ_DIR("romfs"), FZ_DIR("other")), FZ_NODE_FILE("a.txt"));
}
static void m_self_cycle(const Img* m, uint8_t* b, size_t* n) {
    (void)n;
    wr32(b, slot_of(m, FZ_DIR("g"), FZ_NODE_FILE("h.txt")), FZ_DIR("g"));
    wr32(b, slot_of(m, FZ_DIR("other"), FZ_DIR("g")), FZ_NODE_FILE("f.dat"));
}
static void m_empty_name(const Img* m, uint8_t* b, size_t* n) { (void)n; wr32(b, file_rec(m, FZ_FILE("d.bin")) + 4, 0); }
static void m_extent_eof(const Img* m, uint8_t* b, size_t* n) { wr64(b, file_rec(m, FZ_FILE("f.dat")) + 0x10, *n - 99u); }
static void m_extent_wrap(const Img* m, uint8_t* b, size_t* n) { (void)n; wr64(b, file_rec(m, FZ_FILE("f.dat")) + 0x10, ~0ull - 15u); }
static void m_size_huge(const Img* m, uint8_t* b, size_t* n) { (void)n; wr64(b, file_rec(m, FZ_FILE("f.dat")) + 0x08, 1ull << 62); }
static void m_codec1_eof(const Img* m, uint8_t* b, size_t* n) {
    wr8(b, file_rec(m, FZ_FILE("f.dat")) + 0x40, 1);
    wr64(b, file_rec(m, FZ_FILE("f.dat")) + 0x18, *n);
}
static void m_part_exefs(const Img* m, uint8_t* b, size_t* n) { (void)n; wr32(b, part_rec(m, 0) + 0x0C, (uint32_t)m->dirs); }
static void m_part_romfs(const Img* m, uint8_t* b, size_t* n) { (void)n; wr32(b, part_rec(m, 0) + 0x10, (uint32_t)m->dirs + 5u); }
static void m_meta_eof(const Img* m, uint8_t* b, size_t* n) { wr64(b, part_rec(m, 0) + 0x20, *n); wr32(b, part_rec(m, 0) + 0x28, 8); }
static void m_meta_wrap(const Img* m, uint8_t* b, size_t* n) { (void)n; wr64(b, part_rec(m, 0) + 0x20, ~0ull - 3u); wr32(b, part_rec(m, 0) + 0x28, 8); }
static void m_codec1_romfs(const Img* m, uint8_t* b, size_t* n) { (void)n; wr8(b, file_rec(m, FZ_FILE("c.bin")) + 0x40, 1); }
static void m_codec2_romfs(const Img* m, uint8_t* b, size_t* n) {
    (void)n;
    wr8(b, file_rec(m, FZ_FILE("h.txt")) + 0x40, 2);
    wr8(b, file_rec(m, FZ_FILE("c.bin")) + 0x40, 2);
}
static void m_codec7_garbage(const Img* m, uint8_t* b, size_t* n) {
    (void)n;
    wr8(b, file_rec(m, FZ_FILE("a.txt")) + 0x40, 7);
    wr64(b, file_rec(m, FZ_FILE("a.txt")) + 0x10, ~0ull - 1u);  // never read, so never checked
}
static void m_no_romfs_dir(const Img* m, uint8_t* b, size_t* n) { (void)n; wr32(b, part_rec(m, 0) + 0x10, 0xFFFFFFFFu); }
static void m_hash(const Img* m, uint8_t* b, size_t* n) { (void)n; b[part_rec(m, 0) + 0x30] ^= 1; }
static void m_dot_names(const Img* m, uint8_t* b, size_t* n) {
    // "other" becomes ".." and "a.txt" becomes ".": the walk skips both, as walk_sd_tree does.
    (void)n;
    const uint64_t o = dir_rec(m, FZ_DIR("other"));
    const uint32_t no = rd32(b, o);
    b[m->strings_at + no] = '.';
    b[m->strings_at + no + 1] = '.';
    wr32(b, o + 4, 2);
    const uint64_t f = file_rec(m, FZ_FILE("a.txt"));
    b[m->strings_at + rd32(b, f)] = '.';
    wr32(b, f + 4, 1);
}
static void m_zero_file_far(const Img* m, uint8_t* b, size_t* n) {
    (void)n;
    wr64(b, file_rec(m, FZ_FILE("b.bin")) + 0x10, ~0ull);  // a 0-byte file may point anywhere
}
// Child ranges that share slots, every shared slot holding a file id, so the overlap is all that
// is wrong (each of these opened before nup_toc_validate checked for it). children[] holds the
// dirs' ranges in dir order: ... other [f.dat, g], g [h.txt], sub [c.bin, deeper], deeper [d.bin, e].
static uint32_t dir_first(const uint8_t* b, const Img* m, const char* name) { return rd32(b, dir_rec(m, dir_named(m, name)) + 8); }
static uint32_t dir_nkids(const uint8_t* b, const Img* m, const char* name) { return rd32(b, dir_rec(m, dir_named(m, name)) + 12); }
static void m_overlap_same(const Img* m, uint8_t* b, size_t* n) {  // g's range becomes deeper's
    (void)n;
    const uint64_t g = dir_rec(m, FZ_DIR("g"));
    wr32(b, g + 8, dir_first(b, m, "deeper"));
    wr32(b, g + 12, dir_nkids(b, m, "deeper"));
}
static void m_overlap_part(const Img* m, uint8_t* b, size_t* n) {  // g's [h.txt] runs on into sub's c.bin
    (void)n;
    CHECK(dir_first(b, m, "g") + 1u == dir_first(b, m, "sub") &&
          rd32(b, m->children_at + 4ull * dir_first(b, m, "sub")) == FZ_NODE_FILE("c.bin"));
    wr32(b, dir_rec(m, FZ_DIR("g")) + 12, 2);
}
// g's range becomes deeper's last slot, the last one in children[]: deeper, checked after g, finds
// the overlap at the end of its own range, on the slot bitmap's last bit.
static void m_overlap_tail(const Img* m, uint8_t* b, size_t* n) {
    (void)n;
    const uint32_t end = dir_first(b, m, "deeper") + dir_nkids(b, m, "deeper");
    CHECK(end == m->child_count && FZ_DIR("g") < FZ_DIR("deeper"));
    wr32(b, dir_rec(m, FZ_DIR("g")) + 8, end - 1u);
    wr32(b, dir_rec(m, FZ_DIR("g")) + 12, 1);
}
// h.txt listed under g and, in a slot of its own, under deeper (in place of e): that opens. Each
// listing takes a slot, so however many dirs list a file, a walk adds child_count entries at most.
static void m_file_two_dirs(const Img* m, uint8_t* b, size_t* n) {
    (void)n;
    wr32(b, slot_of(m, FZ_DIR("deeper"), FZ_NODE_FILE("e")), FZ_NODE_FILE("h.txt"));
}

static const BadCase g_bad[] = {
    { "hdr_magic", m_hdr_magic, EXPECT_OPEN_FAILS, "bad magic" },
    { "toc_magic", m_toc_magic, EXPECT_OPEN_FAILS, "bad toc magic" },
    { "toc_small", m_toc_small, EXPECT_OPEN_FAILS, "toc_size" },
    { "toc_huge", m_toc_huge, EXPECT_OPEN_FAILS, "toc_size" },
    { "toc_eof", m_toc_eof, EXPECT_OPEN_FAILS, "past the end of the" },
    { "toc_off_wrap", m_toc_off_wrap, EXPECT_OPEN_FAILS, "past the end of the" },
    { "truncated", m_truncated, EXPECT_OPEN_FAILS, "no header" },
    { "empty", m_empty, EXPECT_OPEN_FAILS, "no header" },
    { "parts0", m_parts0, EXPECT_OPEN_FAILS, "bad counts" },
    { "parts129", m_parts129, EXPECT_OPEN_FAILS, "bad counts" },
    { "dirs1", m_dirs1, EXPECT_OPEN_FAILS, "bad counts" },
    { "dirs_huge", m_dirs_huge, EXPECT_OPEN_FAILS, "dirs do not fit" },
    { "dirs_wrap", m_dirs_wrap, EXPECT_OPEN_FAILS, "dirs do not fit" },
    { "files_huge", m_files_huge, EXPECT_OPEN_FAILS, "files do not fit" },
    { "files_more", m_files_more, EXPECT_OPEN_FAILS, "files do not fit" },
    { "str_below", m_str_below, EXPECT_OPEN_FAILS, "string pool" },
    { "str_past", m_str_past, EXPECT_OPEN_FAILS, "string pool" },
    { "str_wrap", m_str_wrap, EXPECT_OPEN_FAILS, "string pool" },
    { "dir_name_out", m_dir_name_out, EXPECT_OPEN_FAILS, "name 0x" },
    { "dir_name_long", m_dir_name_long, EXPECT_OPEN_FAILS, "name 0x" },
    { "file_name_out", m_file_name_out, EXPECT_OPEN_FAILS, "name 0x" },
    { "file_name_wrap", m_file_name_wrap, EXPECT_OPEN_FAILS, "name 0x" },
    { "children_past", m_children_past, EXPECT_OPEN_FAILS, "children " },
    { "children_wrap", m_children_wrap, EXPECT_OPEN_FAILS, "children " },
    { "child_id", m_child_id, EXPECT_OPEN_FAILS, "child id" },
    { "child_id_max", m_child_id_max, EXPECT_OPEN_FAILS, "child id" },
    { "root_child", m_root_child, EXPECT_OPEN_FAILS, "root dir" },
    { "dir_twice", m_dir_twice, EXPECT_OPEN_FAILS, "child of two dirs" },
    { "cycle", m_cycle, EXPECT_OPEN_FAILS, "2 dirs are on or below a cycle" },
    { "self_cycle", m_self_cycle, EXPECT_OPEN_FAILS, "1 dirs are on or below a cycle" },
    { "overlap_same", m_overlap_same, EXPECT_OPEN_FAILS, "overlap dir" },
    { "overlap_part", m_overlap_part, EXPECT_OPEN_FAILS, "overlap dir" },
    { "overlap_tail", m_overlap_tail, EXPECT_OPEN_FAILS, "overlap dir" },
    { "empty_name", m_empty_name, EXPECT_OPEN_FAILS, "has no name" },
    { "extent_eof", m_extent_eof, EXPECT_OPEN_FAILS, "past the end of the" },
    { "extent_wrap", m_extent_wrap, EXPECT_OPEN_FAILS, "past the end of the" },
    { "size_huge", m_size_huge, EXPECT_OPEN_FAILS, "past the end of the" },
    { "codec1_eof", m_codec1_eof, EXPECT_OPEN_FAILS, "past the end of the" },
    { "part_exefs", m_part_exefs, EXPECT_OPEN_FAILS, "part 0" },
    { "part_romfs", m_part_romfs, EXPECT_OPEN_FAILS, "part 0" },
    { "meta_eof", m_meta_eof, EXPECT_OPEN_FAILS, "metadata" },
    { "meta_wrap", m_meta_wrap, EXPECT_OPEN_FAILS, "metadata" },
    { "codec1_romfs", m_codec1_romfs, EXPECT_BUILD_FAILS, "1 RomFS files are compressed, which is not served (first 'c.bin', codec 1)" },
    { "codec2_romfs", m_codec2_romfs, EXPECT_BUILD_FAILS, "2 RomFS files are compressed" },
    { "codec7_garbage", m_codec7_garbage, EXPECT_BUILD_FAILS, "codec 7" },
    { "no_romfs_dir", m_no_romfs_dir, EXPECT_WORKS, "" },
    { "hash", m_hash, EXPECT_WORKS, "TOC SHA-256 does not match the header" },
    { "dot_names", m_dot_names, EXPECT_WORKS, "" },
    { "zero_file_far", m_zero_file_far, EXPECT_WORKS, "" },
    { "file_two_dirs", m_file_two_dirs, EXPECT_WORKS, "" },
};

// What follows line_start on the line of romfsCheck's listing l that begins with it, or NULL.
static const char* listed(const char* l, const char* line_start) {
    const size_t n = strlen(line_start);
    for (const char* p = l; p && *p; p = strchr(p, '\n') ? strchr(p, '\n') + 1 : NULL) {
        if (strncmp(p, line_start, n) == 0)
            return p + n;
    }
    return NULL;
}

static bool write_img(const char* sd_path, const uint8_t* b, size_t n) {
    char host[8192];
    host_path(sd_path, host, sizeof(host));
    unlink(host);
    return put_blob(sd_path, b, n);
}

static void test_malformed(const Img* fz) {
    g_fz = fz;
    uint8_t* b = (uint8_t*)xmalloc(fz->size);
    uint32_t n_open = 0, n_build = 0, n_work = 0;
    for (size_t i = 0; i < sizeof(g_bad) / sizeof(g_bad[0]); i++) {
        const BadCase* c = &g_bad[i];
        memcpy(b, fz->img, fz->size);
        size_t n = fz->size;
        c->fn(fz, b, &n);
        char sd_path[256];
        snprintf(sd_path, sizeof(sd_path), "/nups/bad/%s_%s.nup", c->expect == EXPECT_WORKS ? "warn" : "fail", c->name);
        CHECK(write_img(sd_path, b, n));
        alarm(30);  // a hang fails the run instead of stalling it

        NupFileInfo fi[NUP_MAX_EXEFS_FILES];
        u32 fn = 0;
        u64 tid = 0;
        (void)nupProbe(&g_sd, sd_path, &tid, fi, &fn);  // whatever it says, it must not fault
        NupArchive a;
        memset(&a, 0x5A, sizeof(a));
        hostLogReset();
        const Result rc = nupOpenFull(&a, &g_sd, sd_path);
        if (c->expect == EXPECT_OPEN_FAILS) {
            CHECK_MSG(R_FAILED(rc) && strstr(nupLastOpenError(), c->reason) != NULL, "%s: rc=0x%x '%s'", c->name, rc,
                      nupLastOpenError());
            CHECK_MSG(!a.is_nup && !a.open && a.toc_buf == NULL && a.dirs == NULL, "%s: not cleaned up", c->name);
            nupClose(&a);
            n_open++;
        } else {
            CHECK_MSG(rc == 0, "%s: rc=0x%x '%s'", c->name, rc, nupLastOpenError());
            if (rc == 0) {
                const char* ov[1] = { "/misc_a/romfs" };
                VfsRomfs r;
                const bool built = nupRomfsBuild(&r, &g_sd, &a, ov, 1);
                if (c->expect == EXPECT_BUILD_FAILS) {
                    CHECK_MSG(!built && !r.ready && strstr(hostLogText(), c->reason) != NULL &&
                                  strstr(hostLogText(), "were not built") != NULL,
                              "%s: built=%d log='%s'", c->name, built, hostLogText());
                    n_build++;
                } else {
                    // no_romfs_dir: the open finds the dir named "romfs" instead, as the fork did.
                    CHECK_MSG(built && strstr(hostLogText(), c->reason) != NULL, "%s: built=%d", c->name, built);
                    if (strcmp(c->name, "no_romfs_dir") == 0)
                        CHECK(a.romfs_layer_count == 1 && a.romfs_dirs[0] == FZ_DIR("romfs"));
                    if (built) {
                        RomfsCheckStats st;
                        char* l = romfsCheck(&r, 0, NULL, NULL, &st);
                        CHECK_MSG(st.problems == 0, "%s: %u problems", c->name, st.problems);
                        if (strcmp(c->name, "dot_names") == 0)
                            CHECK(strstr(l, "D /..\n") == NULL && strstr(l, "F /. ") == NULL && strstr(l, "F /b.bin 0 ") != NULL);
                        if (strcmp(c->name, "zero_file_far") == 0)
                            CHECK(strstr(l, "F /b.bin 0 ") != NULL);
                        if (strcmp(c->name, "file_two_dirs") == 0) {  // both paths, the same bytes
                            const char* g = listed(l, "F /other/g/h.txt 5 ");
                            const char* d = listed(l, "F /sub/deeper/h.txt 5 ");
                            CHECK(g && d && strncmp(g, d, 16) == 0 && listed(l, "F /sub/deeper/e ") == NULL);
                        }
                        free(l);
                        vfsRomfsDestroy(&r);
                    }
                    n_work++;
                }
            }
            nupClose(&a);
        }
        alarm(0);
        CHECK_MSG(hostFsLiveObjects() == 1, "%s: %ld sessions left open", c->name, hostFsLiveObjects() - 1);
    }
    printf("  malformed: %u refused at open, %u refused at build, %u opened as they should\n", n_open, n_build, n_work);
    free(b);
}

// Random damage to the header and TOC, in place in one working copy. Whatever happens, nothing
// may fault, hang or leak, and whatever opens must build or fail cleanly and read back cleanly.
static void test_fuzz(const Img* fz, uint32_t iters) {
    const char* work = "/nups/fuzz_work.nup";
    CHECK(write_img(work, fz->img, fz->size));
    char host[8192];
    host_path(work, host, sizeof(host));
    const int fd = open(host, O_WRONLY);
    CHECK(fd >= 0);
    if (fd < 0)
        return;
    const size_t prefix = (size_t)(fz->toc_off + fz->toc_size);
    uint8_t* b = (uint8_t*)xmalloc(prefix);
    uint64_t x = 0x0123456789abcdefull;
    uint32_t opened = 0, built = 0, refused = 0;
    const uint64_t nasty64[] = { 0, 1, 2, 0x7F, 0x80, 0xFFFFFFFFull, 0x100000000ull, ~0ull, ~0ull - 0x2F, 1ull << 63,
                                 fz->size, fz->toc_size, fz->dirs, fz->files };
    for (uint32_t it = 0; it < iters; it++) {
        memcpy(b, fz->img, prefix);
        const uint32_t muts = 1u + (uint32_t)(rng(&x) % 4u);
        for (uint32_t k = 0; k < muts; k++) {
            const uint64_t r = rng(&x);
            switch (r % 6u) {
            case 0:  // flip bits anywhere in the header or TOC
                b[rng(&x) % prefix] ^= (uint8_t)(1u << (rng(&x) % 8u));
                break;
            case 1: {  // a nasty value in a u32 of the tables
                const uint64_t at = fz->toc_off + 0x30u + 4u * (rng(&x) % ((fz->toc_size - 0x30u) / 4u));
                const uint32_t v = (uint32_t)(rng(&x) % 3u == 0 ? nasty64[rng(&x) % 14u] : rng(&x) % (fz->dirs + fz->files + 3u));
                wr32(b, at, v);
                break;
            }
            case 2:  // a nasty u64 in the header or the TOC header
                wr64(b, (rng(&x) % 2u) ? 0x08u + 8u * (rng(&x) % 2u) : fz->toc_off + 8u + 8u * (rng(&x) % 4u),
                     nasty64[rng(&x) % 14u]);
                break;
            case 3:  // re-point a child at another entry
                if (fz->child_count)
                    wr32(b, fz->children_at + 4u * (rng(&x) % fz->child_count), (uint32_t)(rng(&x) % (fz->dirs + fz->files)));
                break;
            case 4:  // a codec
                wr8(b, file_rec(fz, (uint32_t)(rng(&x) % fz->files)) + 0x40, (uint8_t)(rng(&x) % 4u));
                break;
            default:  // a name length
                wr32(b, (rng(&x) % 2u ? dir_rec(fz, (uint32_t)(rng(&x) % fz->dirs)) : file_rec(fz, (uint32_t)(rng(&x) % fz->files))) + 4u,
                     (uint32_t)(rng(&x) % 12u));
                break;
            }
        }
        if (pwrite(fd, b, prefix, 0) != (ssize_t)prefix) {
            CHECK(false);
            break;
        }
        alarm(30);
        NupFileInfo fi[NUP_MAX_EXEFS_FILES];
        u32 fn = 0;
        u64 tid = 0;
        if (nupProbe(&g_sd, work, &tid, fi, &fn) && fn > NUP_MAX_EXEFS_FILES)
            CHECK(false);
        NupArchive a;
        if (nupOpenFull(&a, &g_sd, work) == 0) {
            opened++;
            for (u32 i = 0; i < fn && i < 2; i++) {
                u8 tmp[64];
                (void)nupReadExefs(&a, &fi[i], 0, tmp, fi[i].size < sizeof(tmp) ? (size_t)fi[i].size : sizeof(tmp));
            }
            const char* ov[1] = { "/misc_a/romfs" };
            VfsRomfs r;
            if (nupRomfsBuild(&r, (it & 1u) ? &g_sd : NULL, &a, ov, 1)) {
                built++;
                // The whole image through vfsRomfsRead (damaged names can hold '/', so path lookups
                // would only miss): every read must succeed, the archive's bytes being in range.
                static uint8_t chunk[64 * 1024];
                bool read_ok = true;
                for (uint64_t at = 0; at < r.total_size && read_ok; at += sizeof(chunk)) {
                    u64 got = 0;
                    const uint64_t want = r.total_size - at < sizeof(chunk) ? r.total_size - at : sizeof(chunk);
                    read_ok = vfsRomfsRead(&r, at, chunk, sizeof(chunk), &got) == 0 && got == want;
                }
                CHECK_MSG(read_ok, "fuzz %u: a read of a built image failed", it);
                vfsRomfsDestroy(&r);
            }
            nupClose(&a);
        } else {
            refused++;
            CHECK(!a.is_nup && a.toc_buf == NULL);
        }
        alarm(0);
        if (hostFsLiveObjects() != 1) {
            CHECK_MSG(false, "fuzz %u: %ld sessions left open", it, hostFsLiveObjects() - 1);
            break;
        }
    }
    close(fd);
    free(b);
    printf("  fuzz: %u damaged TOCs, %u refused at open, %u opened (%u built)\n", iters, refused, opened, built);
}

// --- A real archive at scale ------------------------------------------------------------------------

static double now_s(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

static long peak_rss_kib(void) {
    struct rusage ru;
    getrusage(RUSAGE_SELF, &ru);
    return ru.ru_maxrss;
}

static void scale_self_merge(NupArchive* a, const VfsRomfs* r, double t_build);

static int run_scale(const char* host_file) {
    char dir[4096];
    snprintf(dir, sizeof(dir), "%s", host_file);
    char* slash = strrchr(dir, '/');
    if (!slash) {
        fprintf(stderr, "--scale needs a path with a directory\n");
        return 2;
    }
    *slash = '\0';
    char sd_path[1024];
    snprintf(sd_path, sizeof(sd_path), "/%s", slash + 1);
    FsFileSystem sd;
    if (R_FAILED(hostFsMount(&sd, dir[0] ? dir : "/"))) {
        fprintf(stderr, "cannot mount %s\n", dir);
        return 2;
    }
    const long rss0 = peak_rss_kib();
    NupFileInfo fi[NUP_MAX_EXEFS_FILES];
    u32 fn = 0;
    u64 tid = 0;
    const double t0 = now_s();
    const bool probed = nupProbe(&sd, sd_path, &tid, fi, &fn);
    const double t1 = now_s();
    NupArchive a;
    const Result rc = nupOpenFull(&a, &sd, sd_path);
    const double t2 = now_s();
    CHECK_MSG(probed, "probe: %s", nupLastProbeError());
    CHECK_MSG(rc == 0, "open: 0x%x %s", rc, nupLastOpenError());
    if (rc != 0)
        return 1;
    const long rss_open = peak_rss_kib();
    VfsRomfs r;
    const bool ok = nupRomfsBuild(&r, NULL, &a, NULL, 0);
    const double t3 = now_s();
    const long rss_build = peak_rss_kib();
    CHECK(ok);
    if (!ok)
        return 1;
    printf("scale: %s\n", host_file);
    printf("  probe %.3f s (%u ExeFS files, title %016llx, sysres 0x%x); open+validate %.3f s (TOC %llu bytes, "
           "%u parts, %llu dirs, %llu files, %llu children, hash %s)\n",
           t1 - t0, fn, (unsigned long long)tid, nupLastProbeNpdmSysres(), t2 - t1, (unsigned long long)a.toc_size,
           a.part_count, (unsigned long long)a.dir_count, (unsigned long long)a.file_count,
           (unsigned long long)a.child_count,
           a.toc_hash == NUP_TOC_HASH_OK ? "ok" : a.toc_hash == NUP_TOC_HASH_MISMATCH ? "MISMATCH" : "none");
    printf("  build %.3f s: %u spans, meta %llu bytes, spans %llu bytes, image %llu bytes\n", t3 - t2, r.span_count,
           (unsigned long long)r.file_data_off, (unsigned long long)r.span_count * sizeof(VfsRomfsSpan),
           (unsigned long long)r.total_size);
    printf("  peak RSS: %ld KiB at start, %ld after open, %ld after build\n", rss0, rss_open, rss_build);

    RomfsCheckStats st;
    const double t4 = now_s();
    free(romfsCheck(&r, ROMFS_CHECK_NO_DATA, NULL, NULL, &st));
    const double t5 = now_s();
    CHECK_MSG(st.problems == 0, "%u problems", st.problems);
    printf("  every path looked up through the hash chains: %u dirs, %u files, %u problems (%.3f s)\n", st.dirs,
           st.files, st.problems, t5 - t4);

    const int fd = open(host_file, O_RDONLY);
    CHECK(fd >= 0);
    uint8_t* g = (uint8_t*)xmalloc(256 * 1024);
    uint8_t* w = (uint8_t*)xmalloc(256 * 1024);
    uint64_t x = 0x9e3779b97f4a7c15ull;
    uint32_t reads = 0, bad = 0;
    uint64_t bytes = 0;
    for (uint32_t tries = 0; reads < 1000 && tries < 100000 && r.span_count; tries++) {
        const VfsRomfsSpan* sp = &r.spans[rng(&x) % r.span_count];
        if (sp->size == 0 || sp->pad != VFS_SPAN_SRC_EXT)
            continue;
        const uint64_t off = rng(&x) % sp->size;
        uint64_t len = 1u + rng(&x) % (256u * 1024u);
        if (len > sp->size - off)
            len = sp->size - off;
        u64 got = 0;
        const Result rr = vfsRomfsRead(&r, r.file_data_off + sp->data_off + off, g, len, &got);
        const uint64_t at = a.files[sp->path_off].data_off + off;
        const bool direct = pread(fd, w, (size_t)len, (off_t)at) == (ssize_t)len;
        if (rr != 0 || got != len || !direct || memcmp(g, w, (size_t)len) != 0)
            bad++;
        reads++;
        bytes += len;
    }
    CHECK_MSG(bad == 0, "%u of %u reads differ", bad, reads);
    printf("  %u random file reads (%llu bytes) through vfsRomfsRead vs pread at the TOC offsets: %u differ (%.3f s)\n",
           reads, (unsigned long long)bytes, bad, now_s() - t5);
    scale_self_merge(&a, &r, t3 - t2);
    close(fd);
    free(g);
    free(w);
    vfsRomfsDestroy(&r);
    nupClose(&a);
    fsFsClose(&sd);
    CHECK(hostFsLiveObjects() == 0);
    printf("nup_romfs_test --scale: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}

// --- TOC shapes no writer makes: shared child ranges, and what one probe may read --------------
//
// Archives written from scratch: a v0 header (no TOC hash), then a TOC with one part, the given
// dirs, files (0 bytes, stored) and children[] slots, all zero until set, and a string pool.

#define CRAFT_TID 0x0100000000abc000ull

typedef struct {
    uint8_t* toc;
    uint64_t toc_size;
    uint64_t dirs_at, files_at, children_at;  // offsets in toc
} Craft;

static void craft_init(Craft* t, uint32_t exefs, uint32_t romfs, uint64_t dirs, uint64_t files, uint64_t children,
                       const char* pool) {
    const uint64_t pool_len = strlen(pool);
    t->dirs_at = 0x30u + 0x40u;
    t->files_at = t->dirs_at + dirs * 0x18u;
    t->children_at = t->files_at + files * 0x50u;
    const uint64_t pool_at = t->children_at + children * 4u;
    t->toc_size = pool_at + pool_len;
    t->toc = (uint8_t*)calloc(1, (size_t)t->toc_size);
    if (!t->toc)
        abort();
    memcpy(t->toc, "TOC\x01", 4);
    wr32(t->toc, 0x04, 1);
    wr64(t->toc, 0x08, dirs);
    wr64(t->toc, 0x10, files);
    wr64(t->toc, 0x18, pool_at);
    wr64(t->toc, 0x20, pool_len);
    wr64(t->toc, 0x30, CRAFT_TID);
    wr32(t->toc, 0x30 + 0x0C, exefs);
    wr32(t->toc, 0x30 + 0x10, romfs);
    memcpy(t->toc + pool_at, pool, (size_t)pool_len);
}

static void craft_dir(Craft* t, uint64_t i, uint32_t name_off, uint32_t name_len, uint32_t first, uint32_t count) {
    const uint64_t o = t->dirs_at + i * 0x18u;
    wr32(t->toc, o, name_off);
    wr32(t->toc, o + 4, name_len);
    wr32(t->toc, o + 8, first);
    wr32(t->toc, o + 12, count);
}

static void craft_file(Craft* t, uint64_t i, uint32_t name_off, uint32_t name_len) {
    wr32(t->toc, t->files_at + i * 0x50u, name_off);
    wr32(t->toc, t->files_at + i * 0x50u + 4, name_len);
}

static void craft_child(Craft* t, uint64_t slot, uint32_t id) { wr32(t->toc, t->children_at + slot * 4u, id); }

// Writes the archive to sd_path, replacing it, with a hole after the TOC up to file_size if that
// is larger, and frees the TOC.
static bool craft_write(Craft* t, const char* sd_path, uint64_t file_size) {
    char host[8192];
    host_path(sd_path, host, sizeof(host));
    uint8_t hdr[0x80] = {};
    memcpy(hdr, "NUP\x01", 4);
    hdr[4] = 0x80;  // header_size; header_version 0
    wr64(hdr, 0x08, 0x80);
    wr64(hdr, 0x10, t->toc_size);
    unlink(host);
    const int fd = mkparent(host) ? open(host, O_WRONLY | O_CREAT | O_EXCL, 0644) : -1;
    bool ok = fd >= 0 && pwrite(fd, hdr, sizeof(hdr), 0) == (ssize_t)sizeof(hdr) &&
              pwrite(fd, t->toc, (size_t)t->toc_size, 0x80) == (ssize_t)t->toc_size &&
              (file_size <= 0x80u + t->toc_size || ftruncate(fd, (off_t)file_size) == 0);
    if (fd >= 0)
        ok = close(fd) == 0 && ok;
    free(t->toc);
    t->toc = NULL;
    return ok;
}

// nupOpenFull must refuse sd_path, with a reason that starts with want, and keep nothing open.
static double expect_open_fails(const char* sd_path, const char* want) {
    NupArchive a;
    memset(&a, 0x5A, sizeof(a));
    const double t0 = now_s();
    const Result rc = nupOpenFull(&a, &g_sd, sd_path);
    const double dt = now_s() - t0;
    CHECK_MSG(R_FAILED(rc) && strncmp(nupLastOpenError(), want, strlen(want)) == 0, "%s: rc=0x%x '%s' (want '%s')",
              sd_path, rc, nupLastOpenError(), want);
    if (R_SUCCEEDED(rc))
        nupClose(&a);
    CHECK(!a.is_nup && a.toc_buf == NULL && hostFsLiveObjects() == 1);
    return dt;
}

static void expect_opens(const char* sd_path, uint64_t want_children) {
    NupArchive a;
    const Result rc = nupOpenFull(&a, &g_sd, sd_path);
    CHECK_MSG(rc == 0 && a.child_count == want_children, "%s: rc=0x%x '%s'", sd_path, rc, nupLastOpenError());
    if (rc == 0)
        nupClose(&a);
    CHECK(hostFsLiveObjects() == 1);
}

// F1: no two dirs' child ranges may share a slot of children[], which keeps the validator and
// every walk at O(children).
static void test_toc_overlap(void) {
    // The review's case scaled down from 40,000 dirs x 400,000 slots (22 s to open): 1,000
    // parentless dirs whose ranges are all children[0..10000), every slot the same 0-byte file.
    // It opened at a cost of dirs x slots; now dir 1's first slot ends the open.
    const uint32_t D = 1000, C = 10000;
    Craft t;
    craft_init(&t, NUP_NO_DIR, NUP_NO_DIR, D, 1, C, "df");
    craft_file(&t, 0, 1, 1);
    for (uint32_t k = 0; k < C; k++)
        craft_child(&t, k, D);
    for (uint32_t i = 0; i < D; i++)
        craft_dir(&t, i, 0, 1, 0, C);
    CHECK(craft_write(&t, "/nups/toc/overlap_big.nup", 0));
    const double t_big = expect_open_fails("/nups/toc/overlap_big.nup",
                                           "dir 1: children 0+10000 overlap dir 0's 0+10000 at slot 0");

    // The same counts and size with disjoint ranges open: the one file is listed in all 10,000
    // slots, ten per dir. Each listing has a slot of its own, so that costs child_count, no more.
    craft_init(&t, NUP_NO_DIR, NUP_NO_DIR, D, 1, C, "df");
    craft_file(&t, 0, 1, 1);
    for (uint32_t k = 0; k < C; k++)
        craft_child(&t, k, D);
    for (uint32_t i = 0; i < D; i++)
        craft_dir(&t, i, 0, 1, i * (C / D), C / D);
    CHECK(craft_write(&t, "/nups/toc/disjoint_big.nup", 0));
    const double t0 = now_s();
    expect_opens("/nups/toc/disjoint_big.nup", C);
    const double t_disjoint = now_s() - t0;

    // The review's tiny archive with a huge image, scaled down: the root, the part's RomFS dir,
    // and 50 dirs in it that all list the same 500 file slots. The walk would have added 25,000
    // entries for 500 slots; now the open stops at the second of those dirs.
    const uint32_t K = 50, M = 500;
    craft_init(&t, NUP_NO_DIR, 1, K + 2u, 1, 1u + K + M, "df");
    craft_file(&t, 0, 1, 1);
    craft_dir(&t, 0, 0, 0, 0, 1);  // the root, named ""
    craft_child(&t, 0, 1);
    craft_dir(&t, 1, 0, 1, 1, K);
    for (uint32_t j = 0; j < K; j++) {
        craft_child(&t, 1u + j, 2u + j);
        craft_dir(&t, 2u + j, 0, 1, 1u + K, M);
    }
    for (uint32_t k = 0; k < M; k++)
        craft_child(&t, 1u + K + k, K + 2u);
    CHECK(craft_write(&t, "/nups/toc/overlap_reach.nup", 0));
    expect_open_fails("/nups/toc/overlap_reach.nup", "dir 3: children 51+500 overlap dir 2's 51+500 at slot 51");
    printf("  overlap: open of %u dirs sharing %u slots %.4f s; of the same size with disjoint ranges %.4f s\n", D, C,
           t_big, t_disjoint);
}

// nupProbe's reads of sd_path (one IPC each on the console), and whether it lists the archive.
static bool probe_reads(const char* sd_path, u64* reads, u32* files) {
    NupFileInfo fi[NUP_MAX_EXEFS_FILES];
    u32 n = 0;
    u64 tid = 0;
    const HostFsStats s0 = hostFsStats();
    const bool ok = nupProbe(&g_sd, sd_path, &tid, fi, &n);
    *reads = hostFsStats().file_reads - s0.file_reads;
    if (files)
        *files = n;
    return ok;
}

// N1 and the fallback search: whatever the archive, one probe reads a bounded number of times,
// since ui.c probes every .nup in the dumps folder.
static void test_probe_bounds(void) {
    // An ExeFS dir that claims 0xFFFFFFFF children in a 1 MiB file (a hole after the TOC): the
    // probe read one 4-byte slot per entry until the reads ran past the end (262k reads here, 4.2M
    // for the review's 16 MiB). Now it refuses the dir before reading any slot.
    Craft t;
    craft_init(&t, 1, NUP_NO_DIR, 2, 2, 0, "df");
    craft_dir(&t, 1, 0, 1, 0, 0xFFFFFFFFu);
    CHECK(craft_write(&t, "/nups/toc/exefs_stall.nup", MIB));
    u64 r_stall = 0;
    const bool stall_ok = probe_reads("/nups/toc/exefs_stall.nup", &r_stall, NULL);
    CHECK_MSG(!stall_ok && r_stall <= 8 && strcmp(nupLastProbeError(), "exefs lists 4294967295 entries (at most 256)") == 0,
              "exefs_stall: ok=%d after %llu reads '%s'", stall_ok, (unsigned long long)r_stall, nupLastProbeError());
    expect_open_fails("/nups/toc/exefs_stall.nup", "dir 1: children 0+4294967295 past");

    // The edge: 256 entries (254 empty dirs, then main and main.npdm) are read, 257 refused. A
    // probe that reads them costs 4 + 3 reads per entry at most (+1 for a stored main.npdm).
    u64 r_edge[2] = {};
    for (uint32_t pad = NUP_MAX_EXEFS_CHILDREN - 2u; pad <= NUP_MAX_EXEFS_CHILDREN - 1u; pad++) {
        const uint32_t D = 2u + pad, n = pad + 2u;
        craft_init(&t, 1, NUP_NO_DIR, D, 2, 1u + n, "dexefsmainmain.npdm");
        craft_dir(&t, 0, 0, 0, 0, 1);
        craft_child(&t, 0, 1);
        craft_dir(&t, 1, 1, 5, 1, n);
        for (uint32_t j = 0; j < pad; j++) {
            craft_dir(&t, 2u + j, 0, 1, 0, 0);
            craft_child(&t, 1u + j, 2u + j);
        }
        craft_file(&t, 0, 6, 4);
        craft_file(&t, 1, 10, 9);
        craft_child(&t, 1u + pad, D);
        craft_child(&t, 2u + pad, D + 1u);
        char path[64];
        snprintf(path, sizeof(path), "/nups/toc/exefs_%u.nup", n);
        CHECK(craft_write(&t, path, 0));
        u32 files = 0;
        u64* reads = &r_edge[n > NUP_MAX_EXEFS_CHILDREN];
        const bool ok = probe_reads(path, reads, &files);
        if (n <= NUP_MAX_EXEFS_CHILDREN)
            CHECK_MSG(ok && files == 2 && *reads <= 4u + 3u * n, "%s: ok=%d files=%u after %llu reads '%s'", path, ok,
                      files, (unsigned long long)*reads, nupLastProbeError());
        else
            CHECK_MSG(!ok && *reads <= 8 && strcmp(nupLastProbeError(), "exefs lists 257 entries (at most 256)") == 0,
                      "%s: ok=%d after %llu reads '%s'", path, ok, (unsigned long long)*reads, nupLastProbeError());
        expect_opens(path, 1u + n);  // a valid TOC either way: the bound is the probe's, for the menu
    }

    // No part names an exefs dir, so the probe searches for one by name, and dir 1 lists itself in
    // every slot: 148,548 reads for 16 slots (34.6M for 64, the scan's cap, in a 706-byte file).
    // The search now reads 256 slots in all.
    const uint32_t S = 16;
    craft_init(&t, NUP_NO_DIR, NUP_NO_DIR, 2, 2, S, "df");
    craft_dir(&t, 0, 0, 1, 0, S);
    craft_dir(&t, 1, 0, 1, 0, S);
    for (uint32_t k = 0; k < S; k++)
        craft_child(&t, k, 1);
    CHECK(craft_write(&t, "/nups/toc/exefs_search.nup", 0));
    u64 r_search = 0;
    const bool search_ok = probe_reads("/nups/toc/exefs_search.nup", &r_search, NULL);
    CHECK_MSG(!search_ok && r_search <= 4u + 3u * 256u && strcmp(nupLastProbeError(), "no exefs dir (parts=1)") == 0,
              "exefs_search: ok=%d after %llu reads '%s'", search_ok, (unsigned long long)r_search, nupLastProbeError());
    expect_open_fails("/nups/toc/exefs_search.nup", "dir 1 is a child of two dirs");
    // ... and it still finds one where archives keep it, under the root (here after another dir).
    craft_init(&t, NUP_NO_DIR, NUP_NO_DIR, 3, 2, 4, "dexefsmainmain.npdm");
    craft_dir(&t, 0, 0, 0, 0, 2);
    craft_child(&t, 0, 1);
    craft_child(&t, 1, 2);
    craft_dir(&t, 1, 0, 1, 0, 0);
    craft_dir(&t, 2, 1, 5, 2, 2);
    craft_file(&t, 0, 6, 4);
    craft_file(&t, 1, 10, 9);
    craft_child(&t, 2, 3);
    craft_child(&t, 3, 4);
    CHECK(craft_write(&t, "/nups/toc/exefs_by_name.nup", 0));
    u64 r_name = 0;
    u32 files = 0;
    const bool name_ok = probe_reads("/nups/toc/exefs_by_name.nup", &r_name, &files);
    CHECK_MSG(name_ok && files == 2 && nupLastProbeTocTitle() == CRAFT_TID, "exefs_by_name: ok=%d files=%u '%s'",
              name_ok, files, nupLastProbeError());
    expect_opens("/nups/toc/exefs_by_name.nup", 4);
    // An ExeFS name becomes part of SD override paths, so a name with '/' or a "."/".." one is refused.
    static const char* const bad_names[] = { "subsdk0/../../x", "..", "." };
    for (unsigned k = 0; k < sizeof(bad_names) / sizeof(bad_names[0]); k++) {
        char pool[64];
        const int plen = snprintf(pool, sizeof(pool), "exefsmainmain.npdm%s", bad_names[k]);
        craft_init(&t, 1, NUP_NO_DIR, 2, 3, 4, pool);
        craft_dir(&t, 0, 0, 0, 0, 1);  // root: exefs
        craft_child(&t, 0, 1);
        craft_dir(&t, 1, 0, 5, 1, 3);  // exefs: main, main.npdm, the bad name
        craft_file(&t, 0, 5, 4);
        craft_file(&t, 1, 9, 9);
        craft_file(&t, 2, 18, (uint32_t)plen - 18u);
        craft_child(&t, 1, 2);
        craft_child(&t, 2, 3);
        craft_child(&t, 3, 4);
        CHECK(craft_write(&t, "/nups/toc/exefs_bad_name.nup", 0));
        u64 r_bad = 0;
        const bool bad_ok = probe_reads("/nups/toc/exefs_bad_name.nup", &r_bad, NULL);
        CHECK_MSG(!bad_ok && strstr(nupLastProbeError(), "is not a plain file name") != NULL,
                  "exefs name \"%s\": ok=%d '%s'", bad_names[k], bad_ok, nupLastProbeError());
    }
    printf("  probe reads: exefs of 0xFFFFFFFF entries %llu, of 256 %llu, of 257 %llu; self-listing search %llu, "
           "exefs found by name %llu\n",
           (unsigned long long)r_stall, (unsigned long long)r_edge[0], (unsigned long long)r_edge[1],
           (unsigned long long)r_search, (unsigned long long)r_name);
}

// --- Layer merges at scale (R3) -------------------------------------------------------------------
//
// An archive of `layers` parts, the base and then updates of rising version, each with a RomFS dir
// of its own holding the same n files, "f00000" and on: every newer layer replaces every file of
// the older ones, which is the merge's worst case short of crafted names. File i of layer l is TOC
// file l * n + i, of l + 1 + i % 3 bytes at offset 0 (inside the header, which nothing forbids), so
// the newest layer's files are told apart by token and size. With repeat, the last part names the
// first part's RomFS dir.
static bool craft_layers(const char* sd_path, uint32_t layers, uint32_t n, bool repeat) {
    const uint64_t dirs = 1u + layers, files = (uint64_t)layers * n, children = layers + files;
    Craft t;
    const uint64_t parts_at = 0x30u;
    t.dirs_at = parts_at + 0x40ull * layers;
    t.files_at = t.dirs_at + 0x18u * dirs;
    t.children_at = t.files_at + 0x50u * files;
    const uint64_t pool_at = t.children_at + 4u * children, pool_len = 5u + 6ull * n;  // "romfs", the names
    t.toc_size = pool_at + pool_len;
    t.toc = (uint8_t*)calloc(1, (size_t)t.toc_size);
    if (!t.toc)
        abort();
    memcpy(t.toc, "TOC\x01", 4);
    wr32(t.toc, 0x04, layers);
    wr64(t.toc, 0x08, dirs);
    wr64(t.toc, 0x10, files);
    wr64(t.toc, 0x18, pool_at);
    wr64(t.toc, 0x20, pool_len);
    memcpy(t.toc + pool_at, "romfs", 5);
    for (uint32_t i = 0; i < n; i++) {
        char nm[16];
        snprintf(nm, sizeof(nm), "f%05u", i % 100000u);
        memcpy(t.toc + pool_at + 5u + 6ull * i, nm, 6);
    }
    craft_dir(&t, 0, 0, 0, 0, layers);  // the root lists the layers' dirs
    for (uint32_t l = 0; l < layers; l++) {
        const uint64_t part = parts_at + 0x40ull * l;
        wr64(t.toc, part, CRAFT_TID | (l ? 0x800u : 0u));
        wr32(t.toc, part + 0x0C, NUP_NO_DIR);
        wr32(t.toc, part + 0x10, repeat && l + 1u == layers ? 1u : 1u + l);
        wr32(t.toc, part + 0x14, l * 0x10000u);
        wr8(t.toc, part + 0x18, l ? 1u : 0u);
        craft_child(&t, l, 1u + l);
        craft_dir(&t, 1u + l, 0, 5, (uint32_t)(layers + (uint64_t)l * n), n);
        for (uint32_t i = 0; i < n; i++) {
            const uint64_t f = (uint64_t)l * n + i;
            craft_child(&t, layers + f, (uint32_t)(dirs + f));
            craft_file(&t, f, 5u + 6u * i, 6);
            wr64(t.toc, t.files_at + 0x50u * f + 0x08, l + 1u + i % 3u);
        }
    }
    return craft_write(&t, sd_path, 0);
}

typedef struct {
    double secs;           // the fastest build
    uint64_t ops, probes;  // the merge index's lookups and insertions, and the slots they looked at
    bool built;
} MergeRun;

// The merge index's line in the log, or false if there is none.
static bool merge_stats(uint64_t* ops, uint64_t* probes) {
    const char* p = strstr(hostLogText(), "[romfs] EXT layer merge: ");
    unsigned d = 0, f = 0;
    unsigned long long o = 0, s = 0;
    if (!p || sscanf(p, "[romfs] EXT layer merge: %u dir and %u file names indexed; %llu lookups and insertions "
                        "looked at %llu slots", &d, &f, &o, &s) != 4)
        return false;
    *ops = o;
    *probes = s;
    return true;
}

// Opens a craft_layers archive and builds it reps times, checking the first image: one file per
// name, each the newest layer's, and the layers' log lines.
static MergeRun merge_build(const char* sd_path, uint32_t layers, uint32_t n, int reps) {
    MergeRun m = { .secs = 1e9 };
    NupArchive a;
    const Result rc = nupOpenFull(&a, &g_sd, sd_path);
    CHECK_MSG(rc == 0 && a.romfs_layer_count == layers, "%s: rc=0x%x '%s' layers=%u", sd_path, rc,
              nupLastOpenError(), rc == 0 ? a.romfs_layer_count : 0u);
    if (rc != 0)
        return m;
    for (int k = 0; k < reps; k++) {
        VfsRomfs r;
        hostLogReset();
        const double t0 = now_s();
        const bool built = nupRomfsBuild(&r, NULL, &a, NULL, 0);
        const double dt = now_s() - t0;
        CHECK_MSG(built, "%s: not built: %s", sd_path, hostLogText());
        if (!built)
            break;
        m.built = true;
        if (dt < m.secs)
            m.secs = dt;
        if (k == 0) {
            const uint64_t first = (uint64_t)(layers - 1u) * n;
            uint32_t bad = 0;
            for (uint32_t i = 0; i < r.span_count; i++) {
                const VfsRomfsSpan* s = &r.spans[i];
                if (s->pad != VFS_SPAN_SRC_EXT || s->path_off < first || s->path_off >= first + n ||
                    a.files[s->path_off].size != s->size)
                    bad++;
            }
            CHECK_MSG(r.span_count == n && bad == 0, "%s: %u spans, %u not the newest layer's", sd_path,
                      r.span_count, bad);
            char want[64];
            snprintf(want, sizeof(want), "(replaced=%u added=0)", n);
            CHECK(count_substr(hostLogText(), want) == (int)layers - 1);
            snprintf(want, sizeof(want), "(replaced=0 added=%u)", n);
            CHECK(count_substr(hostLogText(), want) == 1);
            const bool have = merge_stats(&m.ops, &m.probes);
            CHECK_MSG(have, "%s: no merge index line", sd_path);
        }
        vfsRomfsDestroy(&r);
    }
    nupClose(&a);
    return m;
}

// The merge index on a real archive's names (--scale): its newest RomFS layer once more on top of
// itself merges every dir into itself and replaces every file by itself, so the image r was built
// from the archive as it is must come out byte for byte the same, and the index must look at a few
// slots per lookup. romfs_dirs[] is newest first, so the newest goes in at the front again (a TOC
// cannot say this: nupOpenFull refuses parts that name one RomFS dir twice).
static void scale_self_merge(NupArchive* a, const VfsRomfs* r, double t_build) {
    if (a->romfs_layer_count == 0 || a->romfs_layer_count >= NUP_MAX_ROMFS_LAYERS)
        return;
    u32 saved[NUP_MAX_ROMFS_LAYERS];
    memcpy(saved, a->romfs_dirs, sizeof(saved));
    const u32 count = a->romfs_layer_count;
    memmove(&a->romfs_dirs[1], &a->romfs_dirs[0], count * sizeof(u32));
    a->romfs_layer_count = count + 1u;
    VfsRomfs m;
    hostLogReset();
    const double t0 = now_s();
    const bool built = nupRomfsBuild(&m, NULL, a, NULL, 0);
    const double dt = now_s() - t0;
    memcpy(a->romfs_dirs, saved, sizeof(saved));
    a->romfs_layer_count = count;
    CHECK_MSG(built, "self-merge: not built: %s", hostLogText());
    if (!built)
        return;
    const bool same = m.file_data_off == r->file_data_off && m.total_size == r->total_size &&
                      m.span_count == r->span_count &&
                      memcmp(m.meta_buf, r->meta_buf, (size_t)r->file_data_off) == 0 &&
                      (r->span_count == 0 || memcmp(m.spans, r->spans, r->span_count * sizeof(VfsRomfsSpan)) == 0);
    CHECK_MSG(same, "self-merge: the image differs from the single build");
    uint64_t ops = 0, probes = 0;
    const bool have = merge_stats(&ops, &probes);
    CHECK_MSG(have && probes <= 3u * ops, "self-merge: %llu probes for %llu index ops",
              (unsigned long long)probes, (unsigned long long)ops);
    printf("  newest layer merged into itself: built in %.3f s (%.3f s once), image %s; %llu index lookups and "
           "insertions looked at %llu slots (%.2f each)\n",
           dt, t_build, same ? "identical" : "DIFFERENT", (unsigned long long)ops, (unsigned long long)probes,
           ops ? (double)probes / (double)ops : 0.0);
    vfsRomfsDestroy(&m);
}

// Each layer after the first used to replace every file by walking its dir's list of files, so n
// same-named files cost n^2/2 compares per layer (0.46 s for 2 layers of 20,000, 7 s for 2 of
// 80,000, and a crafted archive lists millions). The merge index makes it linear: the build time
// grows with layers x files, and the index looks at a few slots per lookup.
static void test_merge_layers(void) {
    static const uint32_t L[3] = { 2, 4, 8 };
    const uint32_t N = 20000;
    MergeRun m[3];
    char path[64];
    char host[8192];
    for (int i = 0; i < 3; i++) {
        snprintf(path, sizeof(path), "/nups/merge/l%u_n%u.nup", L[i], N);
        CHECK(craft_layers(path, L[i], N, false));
        m[i] = merge_build(path, L[i], N, 3);
        host_path(path, host, sizeof(host));
        unlink(host);
    }
    CHECK(craft_layers("/nups/merge/l2_n80000.nup", 2, 4u * N, false));
    const MergeRun m4 = merge_build("/nups/merge/l2_n80000.nup", 2, 4u * N, 3);
    host_path("/nups/merge/l2_n80000.nup", host, sizeof(host));
    unlink(host);
    printf("  merge: %u same-named files a layer: 2 layers %.3f s, 4 layers %.3f s, 8 layers %.3f s; "
           "2 layers of %u: %.3f s (%.1fx the time for 4x the files)\n",
           N, m[0].secs, m[1].secs, m[2].secs, 4u * N, m4.secs, m4.secs / m[0].secs);
    const MergeRun* all[4] = { &m[0], &m[1], &m[2], &m4 };
    for (int i = 0; i < 4; i++) {
        const MergeRun* x = all[i];
        printf("    %llu index lookups and insertions looked at %llu slots (%.2f each)\n",
               (unsigned long long)x->ops, (unsigned long long)x->probes,
               x->ops ? (double)x->probes / (double)x->ops : 0.0);
        CHECK_MSG(x->built && x->ops > 0 && x->probes <= 3u * x->ops, "merge run %d: %llu probes for %llu ops", i,
                  (unsigned long long)x->probes, (unsigned long long)x->ops);
    }
    // Twice the layers take at most about twice as long (the timer's noise allowed for), and 4x the
    // files about 4x: the list walks took 16x.
    CHECK_MSG(m[1].secs <= 2.5 * m[0].secs + 0.02 && m[2].secs <= 2.5 * m[1].secs + 0.02,
              "layers: %.3f %.3f %.3f s", m[0].secs, m[1].secs, m[2].secs);
    CHECK_MSG(m4.secs <= 10.0 * m[0].secs + 0.02, "files: %.3f s for %u, %.3f s for %u", m[0].secs, N, m4.secs,
              4u * N);
    CHECK_MSG(m[2].secs < 5.0, "8 layers of %u files took %.3f s", N, m[2].secs);

    // Two parts naming the same RomFS dir are refused at open: the layer would only merge into itself.
    CHECK(craft_layers("/nups/merge/repeat.nup", 3, 10, true));
    expect_open_fails("/nups/merge/repeat.nup", "part 2: romfs dir 1 is part 0's too");
    CHECK(craft_layers("/nups/merge/norepeat.nup", 3, 10, false));
    const MergeRun ok = merge_build("/nups/merge/norepeat.nup", 3, 10, 1);
    CHECK(ok.built);
}

// nup_romfs_test --merge-scale <dir> <files> <layers>...: the merge timings alone, on archives
// crafted into the host directory dir (built without sanitizers, this times the merge itself).
static int run_merge_scale(int argc, char** argv) {
    g_root = argv[2];
    if (R_FAILED(hostFsMount(&g_sd, g_root))) {
        fprintf(stderr, "cannot mount %s\n", g_root);
        return 2;
    }
    const uint32_t n = (uint32_t)strtoul(argv[3], NULL, 10);
    for (int i = 4; i < argc; i++) {
        const uint32_t layers = (uint32_t)strtoul(argv[i], NULL, 10);
        char path[64], host[8192];
        snprintf(path, sizeof(path), "/merge_l%u_n%u.nup", layers, n);
        if (!craft_layers(path, layers, n, false)) {
            fprintf(stderr, "cannot write %s\n", path);
            return 2;
        }
        const MergeRun m = merge_build(path, layers, n, 1);
        printf("merge-scale: %u layers of %u same-named files: %s in %.3f s (%llu index ops, %llu slots)\n", layers, n,
               m.built ? "built" : "NOT BUILT", m.secs, (unsigned long long)m.ops, (unsigned long long)m.probes);
        host_path(path, host, sizeof(host));
        unlink(host);
    }
    fsFsClose(&g_sd);
    return g_fail ? 1 : 0;
}

int main(int argc, char** argv) {
    if (argc >= 5 && strcmp(argv[1], "--merge-scale") == 0)
        return run_merge_scale(argc, argv);
    if (argc == 3 && strcmp(argv[1], "--gen") == 0) {
        g_root = argv[2];
        if (!fixturesCreate(g_root) || !gen_extra()) {
            fprintf(stderr, "cannot create the fixtures in %s\n", g_root);
            return 2;
        }
        return 0;
    }
    if (argc == 3 && strcmp(argv[1], "--scale") == 0)
        return run_scale(argv[2]);
    if (argc != 2 && argc != 3) {
        fprintf(stderr,
                "usage: %s --gen <dir> | %s <dir> [<py_sd_dir>] | %s --scale <archive.nup> |\n"
                "       %s --merge-scale <dir> <files> <layers>...\n",
                argv[0], argv[0], argv[0], argv[0]);
        return 2;
    }
    g_root = argv[1];
    if (R_FAILED(hostFsMount(&g_sd, g_root))) {
        fprintf(stderr, "cannot mount %s\n", g_root);
        return 2;
    }
    signal(SIGALRM, SIG_DFL);
    printf(".nup builds against RAW builds of the same trees:\n");
    test_trees();
    if (argc == 3) {
        printf("build_nup.py archives:\n");
        test_py_trees(argv[2]);
    }
    printf("SD overlays, layers, ExeFS:\n");
    test_overlay_tags();
    test_layers();
    test_exefs();
    printf("Reader edge cases:\n");
    test_edge();
    printf("Malformed TOCs:\n");
    TestExefs e;
    exefs_init(&e, 0x0100000000099000ull, TEST_SYSRES, 99);
    CHECK(pack_tree("/nups/fuzz.nup", "/fuzz/romfs", 0x0100000000099000ull, &e));
    Img fz = {};
    CHECK(img_load("/nups/fuzz.nup", &fz));
    if (fz.img) {
        test_malformed(&fz);
        test_fuzz(&fz, 4000);
        free(fz.img);
    }
    printf("Crafted TOCs:\n");
    alarm(60);  // a hang fails the run instead of stalling it
    test_toc_overlap();
    test_probe_bounds();
    alarm(0);
    printf("Layer merges:\n");
    alarm(120);
    test_merge_layers();
    alarm(0);
    fsFsClose(&g_sd);
    CHECK(hostFsLiveObjects() == 0);
    printf("nup_romfs_test: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}

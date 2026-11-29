// SPDX-License-Identifier: MIT
// Host tests for nupRomfsScan (source/nup_romfs.c), the check main.c's launch_nup runs right
// after nupOpenFull, before any NSO is mapped, to refuse a .nup whose RomFS nupRomfsBuild would
// refuse later. It must find exactly the files the build refuses (codec != 0): the same count
// and the same first file as the build's "[romfs] nup: N RomFS files are compressed" line. It
// must not count ExeFS files, which nupOpenFull's codec_nonzero does count, nor files below the
// build's depth limit. Run with tests/run_nup_launch_test.sh.
//   nup_launch_test <dir>                    pack the archives under <dir> (empty) and test them
//   nup_launch_test --scale <archive.nup>    scan a real archive and compare with its build
#define _POSIX_C_SOURCE 200809L
#include "host_fs_shim.h"
#include "nup.h"
#include "nup_pack.h"
#include "nup_romfs.h"
#include "sha256_host.h"
#include "vfs_romfs.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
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

static char g_dir[2048];  // the work directory: src/ holds the trees, sd/ (the SD root) the archives
static FsFileSystem g_sd;

static void die(const char* what) {
    fprintf(stderr, "setup failed: %s: %s\n", what, strerror(errno));
    exit(2);
}

static void mkdir_p(const char* path) {
    char tmp[4096];
    snprintf(tmp, sizeof(tmp), "%s", path);
    for (char* p = tmp + 1; *p; p++) {
        if (*p != '/')
            continue;
        *p = '\0';
        if (mkdir(tmp, 0755) != 0 && errno != EEXIST)
            die(tmp);
        *p = '/';
    }
    if (mkdir(tmp, 0755) != 0 && errno != EEXIST)
        die(tmp);
}

// src/<tree>/romfs/<rel>, size bytes of a pattern (the scan never reads them; the build does not
// either, it only takes the sizes).
static void put(const char* tree, const char* rel, size_t size) {
    char path[4096];
    snprintf(path, sizeof(path), "%s/src/%s/romfs/%s", g_dir, tree, rel);
    char* slash = strrchr(path, '/');
    *slash = '\0';
    mkdir_p(path);
    *slash = '/';
    FILE* f = fopen(path, "wb");
    if (!f)
        die(path);
    for (size_t i = 0; i < size; i++)
        fputc((int)((i * 31u + strlen(rel)) & 0xFFu), f);
    if (fclose(f) != 0)
        die(path);
}

static void romfs_dir(const char* tree, char* out, size_t out_sz) {
    snprintf(out, out_sz, "%s/src/%s/romfs", g_dir, tree);
}

// --- Archives ------------------------------------------------------------------------------------

static const uint8_t k_main[64] = { 'N', 'S', 'O', '0' };
static const uint8_t k_npdm[0x80] = { 'M', 'E', 'T', 'A' };
static const uint8_t k_rtld_stored[48] = { 0x28, 0xB5, 0x2F, 0xFD };  // never decoded here
static const uint8_t k_sdk_stored[16] = { 0x02 };

static const NupPackBlob k_exefs[] = {
    { "main", k_main, sizeof(k_main), 0, 0 },
    { "main.npdm", k_npdm, sizeof(k_npdm), 0, 0 },
};

// The ExeFS of a KaiDump archive may hold codec 1 files, which nupReadExefs decodes; codec 2 is
// there to show that any ExeFS codec stays out of the RomFS count.
static const NupPackBlob k_exefs_coded[] = {
    { "main", k_main, sizeof(k_main), 0, 0 },
    { "main.npdm", k_npdm, sizeof(k_npdm), 0, 0 },
    { "rtld", k_rtld_stored, sizeof(k_rtld_stored), 1, 4096 },
    { "sdk", k_sdk_stored, sizeof(k_sdk_stored), 2, 512 },
};

#define TID_APP 0x04007ef01f8ae000ull

static NupPackPart part(uint64_t tid, uint8_t kind, uint32_t version, const NupPackBlob* exefs,
                        uint32_t exefs_count, const char* romfs_host_dir) {
    NupPackPart p;
    memset(&p, 0, sizeof(p));
    p.title_id = tid;
    p.kind = kind;
    p.version = version;
    p.exefs = exefs;
    p.exefs_count = exefs_count;
    p.romfs_host_dir = romfs_host_dir;
    return p;
}

static void pack(const char* name, const NupPackPart* parts, uint32_t n) {
    char out[4096];
    snprintf(out, sizeof(out), "%s/sd/%s.nup", g_dir, name);
    NupPackInfo info;
    if (!nupPackWrite(out, parts, n, &info))
        die(out);
}

// An archive's header and TOC, to patch codecs into (nup_pack stores every RomFS file with
// codec 0) and write back with the header's TOC hash brought up to date.
typedef struct {
    char host[4096];
    uint8_t* b;  // the first n bytes of the archive: header, then the TOC
    size_t n;
    uint64_t toc_off, toc_size, dirs, files;
    uint32_t parts;
    uint64_t files_at, strings_at;  // offsets in b
} Toc;

static void read_all(int fd, uint8_t* dst, size_t n, uint64_t off, const char* what) {
    size_t got = 0;
    while (got < n) {
        const ssize_t r = pread(fd, dst + got, n - got, (off_t)(off + got));
        if (r <= 0)
            die(what);
        got += (size_t)r;
    }
}

static void toc_load(const char* name, Toc* t) {
    memset(t, 0, sizeof(*t));
    snprintf(t->host, sizeof(t->host), "%s/sd/%s.nup", g_dir, name);
    const int fd = open(t->host, O_RDONLY);
    if (fd < 0)
        die(t->host);
    uint8_t hdr[0x80];
    read_all(fd, hdr, sizeof(hdr), 0, t->host);
    memcpy(&t->toc_off, hdr + 0x08, 8);
    memcpy(&t->toc_size, hdr + 0x10, 8);
    t->n = (size_t)(t->toc_off + t->toc_size);
    t->b = (uint8_t*)malloc(t->n);
    if (!t->b)
        die("malloc");
    read_all(fd, t->b, t->n, 0, t->host);
    close(fd);
    const uint8_t* toc = t->b + t->toc_off;
    uint64_t str_off = 0;
    memcpy(&t->parts, toc + 0x04, 4);
    memcpy(&t->dirs, toc + 0x08, 8);
    memcpy(&t->files, toc + 0x10, 8);
    memcpy(&str_off, toc + 0x18, 8);
    t->files_at = t->toc_off + 0x30u + t->parts * 0x40ull + t->dirs * 0x18ull;
    t->strings_at = t->toc_off + str_off;
}

static bool toc_name_is(const Toc* t, uint32_t i, const char* name) {
    uint32_t off = 0, len = 0;
    memcpy(&off, t->b + t->files_at + i * 0x50ull, 4);
    memcpy(&len, t->b + t->files_at + i * 0x50ull + 4, 4);
    return len == strlen(name) && memcmp(t->b + t->strings_at + off, name, len) == 0;
}

// The nth (from 0) file named name, in TOC order: nup_pack numbers part 0's files first.
static uint32_t toc_find(const Toc* t, const char* name, uint32_t nth) {
    for (uint32_t i = 0; i < t->files; i++) {
        if (toc_name_is(t, i, name) && nth-- == 0)
            return i;
    }
    fprintf(stderr, "setup failed: no file '%s' in %s\n", name, t->host);
    exit(2);
}

static void toc_set_codec(Toc* t, uint32_t i, uint8_t codec) {
    t->b[t->files_at + i * 0x50ull + 0x40u] = codec;
}

static void toc_store(Toc* t) {
    Sha256 s;
    sha256Init(&s);
    sha256Update(&s, t->b + t->toc_off, (size_t)t->toc_size);
    sha256Final(&s, t->b + 0x18);
    const int fd = open(t->host, O_WRONLY);
    if (fd < 0)
        die(t->host);
    size_t done = 0;
    while (done < t->n) {
        const ssize_t w = pwrite(fd, t->b + done, t->n - done, (off_t)done);
        if (w <= 0)
            die(t->host);
        done += (size_t)w;
    }
    if (close(fd) != 0)
        die(t->host);
}

// Sets codec on the nth file named name and writes the archive back.
static void patch_codec(const char* archive, const char* name, uint32_t nth, uint8_t codec) {
    Toc t;
    toc_load(archive, &t);
    toc_set_codec(&t, toc_find(&t, name, nth), codec);
    toc_store(&t);
    free(t.b);
}

static void open_nup(const char* archive, NupArchive* a) {
    char sd_path[256];
    snprintf(sd_path, sizeof(sd_path), "/%s.nup", archive);
    const Result rc = nupOpenFull(a, &g_sd, sd_path);
    if (rc != 0) {
        fprintf(stderr, "setup failed: nupOpenFull %s: 0x%x %s\n", sd_path, rc, nupLastOpenError());
        exit(2);
    }
}

// --- The check -----------------------------------------------------------------------------------

// nupRomfsScan on a, which must find want files the build refuses, the first of them want_first
// with want_codec (want 0: none), without logging or touching the archive. Then nupRomfsBuild,
// which has to agree: it fails exactly when the scan finds files, and its line names the same.
static void expect_scan(const char* what, NupArchive* a, uint32_t want, const char* want_first,
                        uint8_t want_codec) {
    hostLogReset();
    const HostFsStats before = hostFsStats();
    const long live = hostFsLiveObjects();
    NupRomfsScan sc;
    memset(&sc, 0xA5, sizeof(sc));  // every field must be set
    const bool ok = nupRomfsScan(a, &sc);
    const HostFsStats after = hostFsStats();
    CHECK_MSG(ok, "%s: the scan did not run", what);
    CHECK_MSG(hostLogText()[0] == '\0', "%s: the scan logged:\n%s", what, hostLogText());
    CHECK_MSG(after.file_opens == before.file_opens && after.file_reads == before.file_reads &&
              after.dir_opens == before.dir_opens && hostFsLiveObjects() == live,
              "%s: the scan did I/O", what);
    CHECK_MSG(sc.compressed == want, "%s: %u compressed RomFS files, want %u", what, sc.compressed, want);
    if (want) {
        const size_t len = strlen(want_first);
        CHECK_MSG(sc.first_name && sc.first_name_len == len && memcmp(sc.first_name, want_first, len) == 0,
                  "%s: first '%.*s', want '%s'", what, sc.first_name ? (int)sc.first_name_len : 0,
                  sc.first_name ? sc.first_name : "", want_first);
        CHECK_MSG(sc.first_codec == want_codec, "%s: first codec %u, want %u", what, sc.first_codec, want_codec);
        CHECK_MSG(sc.first_file < a->file_count && a->files[sc.first_file].codec == want_codec &&
                  a->files[sc.first_file].name_len == len &&
                  memcmp(a->strings + a->files[sc.first_file].name_off, want_first, len) == 0,
                  "%s: first_file %u is not '%s'", what, sc.first_file, want_first);
        CHECK(sc.first_name >= a->strings && sc.first_name + sc.first_name_len <= a->strings + a->str_size);
    } else {
        CHECK_MSG(sc.first_file == 0 && sc.first_name == NULL && sc.first_name_len == 0 && sc.first_codec == 0,
                  "%s: first_* set with nothing found", what);
    }

    hostLogReset();
    VfsRomfs r;
    const bool built = nupRomfsBuild(&r, NULL, a, NULL, 0);
    CHECK_MSG(built == (want == 0), "%s: the build %s, the scan found %u", what,
              built ? "succeeded" : "failed", sc.compressed);
    if (want) {
        char line[1024];
        snprintf(line, sizeof(line),
                 "[romfs] nup: %u RomFS files are compressed, which is not served (first '%s', codec %u)\n",
                 want, want_first, want_codec);
        CHECK_MSG(strstr(hostLogText(), line) != NULL, "%s: the build did not log\n  %s  but:\n%s", what,
                  line, hostLogText());
    }
    vfsRomfsDestroy(&r);
}

// --- Cases ---------------------------------------------------------------------------------------

// romfs: a/x.bin a/y.bin b.bin c.bin (0 bytes) d.bin. The root's files come before a's in the
// walk: a is listed first, but the walk takes a dir's files before it reads the dirs pushed.
static void make_three(const char* tree) {
    put(tree, "a/x.bin", 300);
    put(tree, "a/y.bin", 10);
    put(tree, "b.bin", 200);
    put(tree, "c.bin", 0);
    put(tree, "d.bin", 64);
}

static void test_basic(void) {
    char rd[4096];
    make_three("three");
    romfs_dir("three", rd, sizeof(rd));

    // A clean archive: nothing to refuse, and the build works.
    {
        const NupPackPart p = part(TID_APP, 0, 0, k_exefs, 2, rd);
        pack("clean", &p, 1);
        NupArchive a;
        open_nup("clean", &a);
        CHECK(a.has_romfs && a.romfs_layer_count == 1 && a.codec_nonzero == 0);
        expect_scan("clean", &a, 0, NULL, 0);
        nupClose(&a);
    }
    // Codec 1 and 2 ExeFS files: codec_nonzero counts them, the scan must not (the RomFS is clean).
    {
        const NupPackPart p = part(TID_APP, 0, 0, k_exefs_coded, 4, rd);
        pack("exefs_coded", &p, 1);
        NupArchive a;
        open_nup("exefs_coded", &a);
        CHECK(a.codec_nonzero == 2);
        expect_scan("ExeFS codecs 1 and 2", &a, 0, NULL, 0);
        nupClose(&a);
    }
    // One codec 1 RomFS file: refused, with that file named.
    {
        const NupPackPart p = part(TID_APP, 0, 0, k_exefs, 2, rd);
        pack("romfs_codec1", &p, 1);
        patch_codec("romfs_codec1", "b.bin", 0, 1);
        NupArchive a;
        open_nup("romfs_codec1", &a);
        CHECK(a.codec_nonzero == 1 && a.toc_hash == NUP_TOC_HASH_OK);
        expect_scan("one codec 1 RomFS file", &a, 1, "b.bin", 1);
        nupClose(&a);
    }
    // Three RomFS files (codecs 1, 2 and 1, one in a subdir) next to codec 1 and 2 ExeFS files:
    // codec_nonzero says 5, the scan 3, and the first is the root's b.bin although a/ is listed
    // before it.
    {
        const NupPackPart p = part(TID_APP, 0, 0, k_exefs_coded, 4, rd);
        pack("romfs_codec3", &p, 1);
        Toc t;
        toc_load("romfs_codec3", &t);
        toc_set_codec(&t, toc_find(&t, "b.bin", 0), 1);
        toc_set_codec(&t, toc_find(&t, "d.bin", 0), 2);
        toc_set_codec(&t, toc_find(&t, "x.bin", 0), 1);
        toc_store(&t);
        free(t.b);
        NupArchive a;
        open_nup("romfs_codec3", &a);
        CHECK(a.codec_nonzero == 5);
        expect_scan("three RomFS codecs and two ExeFS ones", &a, 3, "b.bin", 1);
        nupClose(&a);
    }
    // A 0-byte file with a codec (its extent is never checked or read) counts like any other.
    {
        const NupPackPart p = part(TID_APP, 0, 0, k_exefs, 2, rd);
        pack("romfs_empty_coded", &p, 1);
        patch_codec("romfs_empty_coded", "c.bin", 0, 7);
        NupArchive a;
        open_nup("romfs_empty_coded", &a);
        expect_scan("a 0-byte file with codec 7", &a, 1, "c.bin", 7);
        nupClose(&a);
    }
}

// Two layers: a base (kind 0) and an update (kind 1, newer) that replaces f.bin. The build walks
// the base first and refuses its codec 1 f.bin even though the update's replaces it; the scan
// must say the same. A codec on the update's own f.bin counts too.
static void test_layers(void) {
    put("base", "f.bin", 100);
    put("base", "g.bin", 100);
    put("base", "sub/h.bin", 5);
    put("upd", "f.bin", 120);
    put("upd", "new.bin", 7);
    char base[4096], upd[4096];
    romfs_dir("base", base, sizeof(base));
    romfs_dir("upd", upd, sizeof(upd));
    const NupPackPart parts[2] = {
        part(TID_APP, 0, 0, k_exefs, 2, base),
        part(TID_APP | 0x800u, 1, 0x10000u, k_exefs, 2, upd),
    };

    pack("layers", parts, 2);
    NupArchive a;
    open_nup("layers", &a);
    CHECK(a.romfs_layer_count == 2);
    expect_scan("two clean layers", &a, 0, NULL, 0);
    nupClose(&a);

    pack("layers_base", parts, 2);
    patch_codec("layers_base", "f.bin", 0, 1);  // part 0's, the base's
    open_nup("layers_base", &a);
    expect_scan("codec 1 base file the update replaces", &a, 1, "f.bin", 1);
    nupClose(&a);

    pack("layers_upd", parts, 2);
    patch_codec("layers_upd", "new.bin", 0, 1);  // only in the update
    open_nup("layers_upd", &a);
    expect_scan("codec 1 file in the update layer", &a, 1, "new.bin", 1);
    nupClose(&a);
}

// The build reads dirs at most 32 levels below the RomFS root (walk_sd_tree's limit): d00 is at
// depth 1, so d31 is read and d32, at depth 33, is added but not read. A codec on a file in d32
// is never met, by the build or the scan; one in d31 is.
static void test_depth(void) {
    char rel[512] = "";
    size_t len = 0;
    for (int i = 0; i <= 31; i++)
        len += (size_t)snprintf(rel + len, sizeof(rel) - len, "d%02d/", i);
    char shallow[600], deep[600];
    snprintf(shallow, sizeof(shallow), "%sshallow.bin", rel);
    snprintf(deep, sizeof(deep), "%sd32/deep.bin", rel);
    put("deep", shallow, 10);
    put("deep", deep, 10);
    put("deep", "top.bin", 1);
    char rd[4096];
    romfs_dir("deep", rd, sizeof(rd));
    const NupPackPart p = part(TID_APP, 0, 0, k_exefs, 2, rd);

    pack("deep_unread", &p, 1);
    patch_codec("deep_unread", "deep.bin", 0, 1);
    NupArchive a;
    open_nup("deep_unread", &a);
    expect_scan("codec 1 file 34 levels down", &a, 0, NULL, 0);
    CHECK(strstr(hostLogText(), "[romfs] nup layer[0]: 1 dirs more than 32 levels deep were not read\n") != NULL);
    nupClose(&a);

    pack("deep_read", &p, 1);
    patch_codec("deep_read", "shallow.bin", 0, 2);
    open_nup("deep_read", &a);
    expect_scan("codec 2 file 33 levels down", &a, 1, "shallow.bin", 2);
    nupClose(&a);
}

// Nothing the build would walk: no RomFS, a closed archive, a RAW one (`= {}`), no archive.
static void test_nothing_to_walk(void) {
    {
        const NupPackPart p = part(TID_APP, 0, 0, k_exefs_coded, 4, NULL);
        pack("noromfs", &p, 1);
        NupArchive a;
        open_nup("noromfs", &a);
        CHECK(!a.has_romfs && a.codec_nonzero == 2);
        NupRomfsScan sc;
        memset(&sc, 0xA5, sizeof(sc));
        hostLogReset();
        CHECK(nupRomfsScan(&a, &sc) && sc.compressed == 0 && sc.first_name == NULL);
        CHECK(hostLogText()[0] == '\0');
        nupClose(&a);
        memset(&sc, 0xA5, sizeof(sc));
        CHECK(nupRomfsScan(&a, &sc) && sc.compressed == 0 && sc.first_name == NULL);  // closed
    }
    {
        NupArchive raw = {};
        NupRomfsScan sc;
        memset(&sc, 0xA5, sizeof(sc));
        CHECK(nupRomfsScan(&raw, &sc) && sc.compressed == 0 && sc.first_name == NULL);
        memset(&sc, 0xA5, sizeof(sc));
        CHECK(nupRomfsScan(NULL, &sc) && sc.compressed == 0 && sc.first_name == NULL);
        CHECK(!nupRomfsScan(&raw, NULL));
    }
}

// Random codec sets on a wider tree, each checked against a first file worked out here from the
// walk order (a dir's files in name order, then its subdirs, the last listed first), not taken
// from the walker. r*.bin sort before s*, and s5's files before its subdir t.
#define WIDE_FILES 60

static void wide_names(char names[WIDE_FILES][32]) {
    int n = 0;
    for (int i = 0; i < 8; i++)
        snprintf(names[n++], 32, "r%d.bin", i);
    for (int i = 0; i < 8; i++)
        snprintf(names[n++], 32, "s5_f%d.bin", i);
    for (int i = 0; i < 4; i++)
        snprintf(names[n++], 32, "t%d.bin", i);
    for (int d = 4; d >= 0; d--) {
        for (int i = 0; i < 8; i++)
            snprintf(names[n++], 32, "s%d_f%d.bin", d, i);
    }
}

static uint64_t rng(uint64_t* x) {
    *x = *x * 6364136223846793005ull + 1442695040888963407ull;
    return *x >> 33;
}

static void test_random(void) {
    for (int i = 0; i < 8; i++) {
        char rel[64];
        snprintf(rel, sizeof(rel), "r%d.bin", i);
        put("wide", rel, (size_t)(i * 7));
    }
    for (int d = 0; d < 6; d++) {
        for (int i = 0; i < 8; i++) {
            char rel[64];
            snprintf(rel, sizeof(rel), "s%d/s%d_f%d.bin", d, d, i);
            put("wide", rel, (size_t)(d * 8 + i + 1));
        }
    }
    for (int i = 0; i < 4; i++) {
        char rel[64];
        snprintf(rel, sizeof(rel), "s5/t/t%d.bin", i);
        put("wide", rel, 3);
    }
    char rd[4096];
    romfs_dir("wide", rd, sizeof(rd));
    const NupPackPart p = part(TID_APP, 0, 0, k_exefs_coded, 4, rd);
    pack("wide", &p, 1);

    char names[WIDE_FILES][32];
    wide_names(names);
    static const uint8_t codecs[4] = { 1, 2, 7, 255 };
    uint64_t seed = 0x5eed;
    int trials_with_files = 0;
    for (int trial = 0; trial < 64; trial++) {
        Toc t;
        toc_load("wide", &t);
        uint8_t set[WIDE_FILES];
        uint32_t want = 0;
        int first = -1;
        for (int i = 0; i < WIDE_FILES; i++) {
            set[i] = 0;
            if (trial == 1 || (trial > 1 && rng(&seed) % 6u == 0))
                set[i] = codecs[rng(&seed) % 4u];
            toc_set_codec(&t, toc_find(&t, names[i], 0), set[i]);
            if (set[i]) {
                want++;
                if (first < 0)
                    first = i;
            }
        }
        toc_store(&t);
        free(t.b);
        NupArchive a;
        open_nup("wide", &a);
        CHECK(a.codec_nonzero == want + 2u);  // the ExeFS's rtld and sdk
        char what[64];
        snprintf(what, sizeof(what), "random trial %d (%u files)", trial, want);
        expect_scan(what, &a, want, first >= 0 ? names[first] : NULL, first >= 0 ? set[first] : 0);
        nupClose(&a);
        if (want)
            trials_with_files++;
    }
    CHECK(trials_with_files >= 40);
}

static int run_tests(const char* dir) {
    snprintf(g_dir, sizeof(g_dir), "%s", dir);
    char sd[4096];
    snprintf(sd, sizeof(sd), "%s/sd", g_dir);
    mkdir_p(sd);
    if (R_FAILED(hostFsMount(&g_sd, sd))) {
        fprintf(stderr, "cannot mount %s\n", sd);
        return 2;
    }
    test_basic();
    test_layers();
    test_depth();
    test_nothing_to_walk();
    test_random();
    CHECK(hostFsLiveObjects() == 1);  // only the SD mount
    fsFsClose(&g_sd);
    printf("nup_launch_test: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}

// --- A real archive --------------------------------------------------------------------------------

static double now_s(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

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
    if (R_FAILED(hostFsMount(&g_sd, dir[0] ? dir : "/"))) {
        fprintf(stderr, "cannot mount %s\n", dir);
        return 2;
    }
    NupArchive a;
    const Result rc = nupOpenFull(&a, &g_sd, sd_path);
    CHECK_MSG(rc == 0, "open: 0x%x %s", rc, nupLastOpenError());
    if (rc != 0)
        return 1;
    const HostFsStats before = hostFsStats();
    NupRomfsScan sc;
    const double t0 = now_s();
    const bool ok = nupRomfsScan(&a, &sc);
    const double t1 = now_s();
    const HostFsStats after = hostFsStats();
    CHECK(ok);
    CHECK(after.file_reads == before.file_reads);
    VfsRomfs r;
    const double t2 = now_s();
    const bool built = nupRomfsBuild(&r, NULL, &a, NULL, 0);
    const double t3 = now_s();
    CHECK_MSG(built == (sc.compressed == 0), "the build %s, the scan found %u", built ? "succeeded" : "failed",
              sc.compressed);
    printf("scale: %s: %llu dirs, %llu files (codec_nonzero=%llu), %u RomFS layers\n", host_file,
           (unsigned long long)a.dir_count, (unsigned long long)a.file_count,
           (unsigned long long)a.codec_nonzero, a.romfs_layer_count);
    printf("  scan %.4f s: %u compressed RomFS files%s%.*s%s; build %.3f s: %s (%u spans)\n", t1 - t0,
           sc.compressed, sc.compressed ? " (first '" : "", sc.compressed ? (int)sc.first_name_len : 0,
           sc.compressed ? sc.first_name : "", sc.compressed ? "')" : "", t3 - t2, built ? "built" : "failed",
           r.span_count);
    vfsRomfsDestroy(&r);
    nupClose(&a);
    fsFsClose(&g_sd);
    printf("nup_launch_test --scale: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}

int main(int argc, char** argv) {
    if (argc == 3 && strcmp(argv[1], "--scale") == 0)
        return run_scale(argv[2]);
    if (argc == 2)
        return run_tests(argv[1]);
    fprintf(stderr, "usage: %s <empty dir> | %s --scale <archive.nup>\n", argv[0], argv[0]);
    return 2;
}

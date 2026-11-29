// SPDX-License-Identifier: MIT
// Host tests for vfs_romfs's EXT base layer (vfsRomfsBuildLayeredEx, the builder calls and the
// EXT read path), with fake ext_read callbacks. Run with tests/run_vfs_romfs_ext_test.sh.
#define _POSIX_C_SOURCE 200809L
#include "host_fs_shim.h"
#include "romfs_check.h"
#include "vfs_fixtures.h"
#include "vfs_romfs.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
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

#define RC_NOT_INIT MAKERESULT(Module_Libnx, LibnxError_NotInitialized)
#define RC_IO       MAKERESULT(Module_Libnx, LibnxError_IoError)
#define RC_BAD      MAKERESULT(Module_Libnx, LibnxError_BadInput)

static const char* g_root;  // host directory of the fixture SD
static FsFileSystem g_sd;

static char* xstrdup(const char* s) {
    char* p = strdup(s);
    if (!p)
        abort();
    return p;
}

static int count_substr(const char* hay, const char* needle) {
    int n = 0;
    for (const char* p = hay; (p = strstr(p, needle)) != NULL; p += strlen(needle))
        n++;
    return n;
}

// --- An EXT base made from a fixture tree: listed through the shim, served with pread ---

typedef struct {
    const char* sd_root;
    char** paths;   // token -> SD path
    u64* sizes;
    u32 count, cap;
    u32 reads;
    bool bad_call;  // ext_read was asked for bytes outside its file
    u32 fail_token;
} TreeBase;

static u32 tree_token(TreeBase* t, const char* sd_path, u64 size) {
    if (t->count == t->cap) {
        t->cap = t->cap ? t->cap * 2 : 1024;
        t->paths = (char**)realloc(t->paths, t->cap * sizeof(char*));
        t->sizes = (u64*)realloc(t->sizes, t->cap * sizeof(u64));
        if (!t->paths || !t->sizes)
            abort();
    }
    t->paths[t->count] = xstrdup(sd_path);
    t->sizes[t->count] = size;
    return t->count++;
}

static void tree_free(TreeBase* t) {
    for (u32 i = 0; i < t->count; i++)
        free(t->paths[i]);
    free(t->paths);
    free(t->sizes);
}

// walk_sd_tree, step for step: the same IPC and listing order, a LIFO stack of directories,
// nothing read below depth 32. Without merge, as its base pass: dirs added without dedup and files
// without replace. With merge, as its overlay pass on a tree without .stub files: dirs with dedup
// and files with replace. Its tables must therefore come out byte-identical to the RAW build that
// walks the same trees.
static bool tree_walk_layer(VfsRomfsBuilder* b, TreeBase* t, bool merge) {
    typedef struct {
        u32 idx;
        char* path;
        u32 depth;
    } Item;
    u32 sp = 0, cap = 256;
    Item* stack = (Item*)malloc(cap * sizeof(Item));
    FsDirectoryEntry* ents = (FsDirectoryEntry*)malloc(128 * sizeof(FsDirectoryEntry));
    if (!stack || !ents)
        abort();
    stack[sp++] = (Item){ VFS_ROMFS_ROOT_DIR, xstrdup(t->sd_root), 0 };
    while (sp && !vfsRomfsBuilderFailed(b)) {
        const Item it = stack[--sp];
        FsDir dir = {};
        if (it.depth <= 32 &&
            R_SUCCEEDED(nupRawFsOpenDir(&g_sd, it.path, FsDirOpenMode_ReadDirs | FsDirOpenMode_ReadFiles, &dir))) {
            s64 got = 0;
            while (!vfsRomfsBuilderFailed(b) && R_SUCCEEDED(nupRawDirRead(&dir, &got, ents, 128)) && got > 0) {
                for (s64 i = 0; i < got; i++) {
                    const char* name = ents[i].name;
                    if (!name[0] || strcmp(name, ".") == 0 || strcmp(name, "..") == 0)
                        continue;
                    const u32 len = (u32)strlen(name);
                    char child[FS_MAX_PATH * 2];
                    snprintf(child, sizeof(child), "%s/%s", strcmp(it.path, "/") == 0 ? "" : it.path, name);
                    if (ents[i].type == FsDirEntryType_Dir) {
                        const u32 idx = vfsRomfsBuilderAddDir(b, it.idx, name, len, merge);
                        if (idx == VFS_ROMFS_NO_DIR)
                            break;
                        if (sp == cap) {
                            cap *= 2;
                            stack = (Item*)realloc(stack, cap * sizeof(Item));
                            if (!stack)
                                abort();
                        }
                        stack[sp++] = (Item){ idx, xstrdup(child), it.depth + 1 };
                    } else {
                        const u64 size = (u64)ents[i].file_size;
                        if (!vfsRomfsBuilderAddExtFile(b, it.idx, name, len, tree_token(t, child, size), size, merge))
                            break;
                    }
                }
            }
            serviceClose(&dir.s);
        }
        free(it.path);
    }
    while (sp)
        free(stack[--sp].path);
    free(stack);
    free(ents);
    return true;
}

static bool tree_walk(VfsRomfsBuilder* b, void* ctx) {
    return tree_walk_layer(b, (TreeBase*)ctx, false);
}

static Result tree_read(void* ctx, u32 token, u64 off, void* dst, u64 size) {
    TreeBase* t = (TreeBase*)ctx;
    t->reads++;
    if (token >= t->count || size == 0 || off > t->sizes[token] || size > t->sizes[token] - off) {
        t->bad_call = true;
        return RC_BAD;
    }
    if (token == t->fail_token)
        return RC_IO;
    char host[8192];
    snprintf(host, sizeof(host), "%s%s", g_root, t->paths[token]);
    const int fd = open(host, O_RDONLY);
    if (fd < 0) {
        t->bad_call = true;
        return RC_IO;
    }
    u64 done = 0;
    while (done < size) {
        const ssize_t n = pread(fd, (u8*)dst + done, (size_t)(size - done), (off_t)(off + done));
        if (n <= 0)
            break;
        done += (u64)n;
    }
    close(fd);
    if (done < size)
        memset((u8*)dst + done, 0, (size_t)(size - done));
    return 0;
}

// --- Finding the span of a RomFS path, through romfs_check's table-order callback ---

typedef struct {
    const char* want;
    u32 seen;
    u32 index;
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

static bool sd_span_is(const VfsRomfs* r, const VfsRomfsSpan* s, const char* sd_path) {
    return s && s->pad == VFS_SPAN_SRC_SD && s->path_off < r->path_used && strcmp(r->path_pool + s->path_off, sd_path) == 0;
}

// --- 1. RAW and EXT builds of the same tree agree ---

static void test_equivalence(const char* base, const char* const* ov, int nov) {
    VfsRomfs raw, ext;
    TreeBase t = { .sd_root = base, .fail_token = UINT32_MAX };
    const bool raw_ok = vfsRomfsBuildLayered(&raw, &g_sd, base, ov, nov);
    const bool ext_ok = vfsRomfsBuildLayeredEx(&ext, &g_sd, "ext:test", tree_walk, &t, tree_read, &t, ov, nov);
    CHECK(raw_ok && ext_ok);
    if (!raw_ok || !ext_ok)
        return;
    CHECK(raw.ext_read == NULL && raw.ext_ctx == NULL);
    CHECK(ext.ext_read == tree_read && ext.ext_ctx == &t);
    CHECK(raw.file_data_off == ext.file_data_off && raw.total_size == ext.total_size);
    CHECK(raw.span_count == ext.span_count);
    CHECK(memcmp(raw.meta_buf, ext.meta_buf, (size_t)raw.file_data_off) == 0);

    // Same place and size for every span. EXT where the base file survived, with the token of
    // that very file; SD, with the same path as the RAW build, where an overlay replaced it.
    const size_t blen = strcmp(base, "/") == 0 ? 0 : strlen(base);
    u32 n_ext = 0, n_sd = 0, bad = 0;
    for (u32 i = 0; i < raw.span_count && i < ext.span_count; i++) {
        const VfsRomfsSpan* a = &raw.spans[i];
        const VfsRomfsSpan* e = &ext.spans[i];
        const char* raw_path = raw.path_pool + a->path_off;
        const bool from_base = strncmp(raw_path, base, blen) == 0 && raw_path[blen] == '/';
        if (a->data_off != e->data_off || a->size != e->size || a->pad != VFS_SPAN_SRC_SD)
            bad++;
        else if (e->pad == VFS_SPAN_SRC_EXT) {
            n_ext++;
            if (!from_base || e->path_off >= t.count || strcmp(t.paths[e->path_off], raw_path) != 0)
                bad++;
        } else if (e->pad == VFS_SPAN_SRC_SD) {
            n_sd++;
            if (!sd_span_is(&ext, e, raw_path))
                bad++;
        } else {
            bad++;
        }
    }
    CHECK(bad == 0);
    if (nov == 0)
        CHECK(n_sd == 0 && ext.path_used == 0 && ext.path_pool == NULL);

    RomfsCheckStats sr, se;
    char* lr = romfsCheck(&raw, 0, NULL, NULL, &sr);
    const u32 reads_before = t.reads;
    char* le = romfsCheck(&ext, 0, NULL, NULL, &se);
    CHECK(sr.problems == 0 && se.problems == 0);
    CHECK(strcmp(lr, le) == 0);
    CHECK(!t.bad_call);
    CHECK(n_ext == 0 || t.reads > reads_before);
    FixtureModel m;
    CHECK(fixturesModel(g_root, base, ov, nov, &m));
    char* lm = fixturesListing(&m);
    CHECK(strcmp(lm, le) == 0);
    printf("  %-16s +%d overlay(s): %u spans (%u EXT, %u SD), %u files read back, %u ext_read calls\n",
           base, nov, ext.span_count, n_ext, n_sd, se.files, t.reads);
    free(lm);
    fixturesModelFree(&m);
    free(lr);
    free(le);
    vfsRomfsDestroy(&raw);
    vfsRomfsDestroy(&ext);
    tree_free(&t);
    CHECK(hostFsLiveObjects() == 1);
}

// SD overlays on an EXT base, file by file: replaced files read from SD, the rest from the base,
// deleted files are gone.
static void test_overlay_tags(void) {
    const char* ov[2] = { "/misc_a/romfs", "/misc_b/romfs" };
    VfsRomfs r;
    TreeBase t = { .sd_root = "/misc/romfs", .fail_token = UINT32_MAX };
    CHECK(vfsRomfsBuildLayeredEx(&r, &g_sd, "ext:misc", tree_walk, &t, tree_read, &t, ov, 2));
    const VfsRomfsSpan* s = span_of(&r, "/big4m.bin");
    CHECK(s && s->pad == VFS_SPAN_SRC_EXT && s->path_off < t.count &&
          strcmp(t.paths[s->path_off], "/misc/romfs/big4m.bin") == 0);
    CHECK(sd_span_is(&r, span_of(&r, "/dir/empty1"), "/misc_a/romfs/dir/empty1"));      // EXT replaced by SD
    CHECK(sd_span_is(&r, span_of(&r, "/align/s16"), "/misc_a/romfs/align/s16"));        // ... by an empty file
    CHECK(sd_span_is(&r, span_of(&r, "/to_delete.bin"), "/misc_b/romfs/to_delete.bin")); // deleted, re-added
    CHECK(sd_span_is(&r, span_of(&r, "/new.txt"), "/misc_b/romfs/new.txt"));
    CHECK(sd_span_is(&r, span_of(&r, "/日本語/新しい.bin"), "/misc_a/romfs/日本語/新しい.bin"));
    CHECK(span_of(&r, "/café.txt") == NULL);         // replaced by misc_a, then .stub-deleted by misc_b
    CHECK(span_of(&r, "/to_delete2.bin") == NULL);   // an EXT file deleted by an SD .stub
    CHECK(span_of(&r, "/x.bin") == NULL);
    s = span_of(&r, "/keep.stub");                   // misc_a's keep.stub deletes "keep", not itself
    CHECK(s && s->pad == VFS_SPAN_SRC_EXT);
    s = span_of(&r, "/日本語/ファイル.bin");
    CHECK(s && s->pad == VFS_SPAN_SRC_EXT);
    vfsRomfsDestroy(&r);
    tree_free(&t);
}

// --- 2. A synthetic EXT base: odd sizes, offsets past 4 GiB, tokens up to 0xFFFFFFFF ---

typedef struct {
    u64 size;
    u32 token;
    char path[48];
} SynthFile;

typedef struct {
    SynthFile* f;
    u32 count;
    u32 many;           // files in /many
    u32 calls;
    bool bad_call;
    u32 fail_token;
    u32 progress_calls;
} SynthBase;

static SynthBase* g_synth;

static u8 synth_byte(u32 token, u64 off) {
    u64 x = ((u64)token << 32) ^ off ^ 0x9e3779b97f4a7c15ull;
    x ^= x >> 33;
    x *= 0xff51afd7ed558ccdull;
    x ^= x >> 29;
    return (u8)x;
}

// Tokens count down from 0xFFFFFFFF, so nothing may treat a token as an index or a sentinel.
static u32 synth_token(u32 i) { return 0xFFFFFFFFu - i; }

static const SynthFile* synth_by_token(const SynthBase* s, u32 token) {
    const u32 i = 0xFFFFFFFFu - token;
    return i < s->count ? &s->f[i] : NULL;
}

static void synth_add(SynthBase* s, const char* path, u64 size) {
    SynthFile* f = &s->f[s->count];
    snprintf(f->path, sizeof(f->path), "%s", path);
    f->size = size;
    f->token = synth_token(s->count);
    s->count++;
}

static void synth_init(SynthBase* s, u32 many) {
    memset(s, 0, sizeof(*s));
    s->many = many;
    s->fail_token = 0;  // a token synth_token never hands out for small trees
    s->f = (SynthFile*)calloc(16u + many, sizeof(SynthFile));
    if (!s->f)
        abort();
    synth_add(s, "/a.bin", 1);
    synth_add(s, "/zero", 0);
    synth_add(s, "/b.bin", 15);
    synth_add(s, "/c.bin", 16);
    synth_add(s, "/d.bin", 17);
    synth_add(s, "/big/huge1.bin", 3ull << 30);
    synth_add(s, "/big/huge2.bin", (2ull << 30) + 7u);
    synth_add(s, "/big/after.bin", 4097);
    synth_add(s, "/big/zero2", 0);
    synth_add(s, "/sub/x/y/z.bin", 100);
    synth_add(s, "/chunk.bin", (4ull << 20) + 3u);
    for (u32 i = 0; i < many; i++) {
        char p[48];
        snprintf(p, sizeof(p), "/many/f%05u", i);
        synth_add(s, p, i % 33u);
    }
}

// Adds each file's parent chain with dedup, then the file, so one call per path builds the tree.
static bool synth_walk(VfsRomfsBuilder* b, void* ctx) {
    SynthBase* s = (SynthBase*)ctx;
    for (u32 i = 0; i < s->count; i++) {
        const char* p = s->f[i].path + 1;
        u32 parent = VFS_ROMFS_ROOT_DIR;
        for (const char* slash; (slash = strchr(p, '/')) != NULL; p = slash + 1) {
            parent = vfsRomfsBuilderAddDir(b, parent, p, (u32)(slash - p), true);
            if (parent == VFS_ROMFS_NO_DIR)
                return false;
        }
        if (vfsRomfsBuilderAddExtFile(b, parent, p, (u32)strlen(p), s->f[i].token, s->f[i].size, false) != VfsRomfsAdd_New)
            return false;
    }
    return true;
}

static Result synth_read(void* ctx, u32 token, u64 off, void* dst, u64 size) {
    SynthBase* s = (SynthBase*)ctx;
    s->calls++;
    const SynthFile* f = synth_by_token(s, token);
    if (!f || size == 0 || off > f->size || size > f->size - off) {
        s->bad_call = true;
        return RC_BAD;
    }
    if (token == s->fail_token)
        return RC_IO;
    for (u64 i = 0; i < size; i++)
        ((u8*)dst)[i] = synth_byte(token, off + i);
    return 0;
}

static void on_progress(u32 dirs, u32 files) {
    (void)dirs;
    (void)files;
    if (g_synth)
        g_synth->progress_calls++;
}

// Where the file table says each file's bytes are, sorted by data_off: the expected image is
// assembled from this and the tokens alone, without the span table vfsRomfsRead uses.
typedef struct {
    u64 data_off;
    u64 size;
    u32 token;
} Placed;

typedef struct {
    const SynthBase* s;
    Placed* v;
    u32 n;
    bool unknown_path;
} PlaceCtx;

static void place_cb(void* ctx, const char* path, uint32_t table_off, uint64_t data_off, uint64_t size) {
    (void)table_off;
    PlaceCtx* p = (PlaceCtx*)ctx;
    for (u32 i = 0; i < p->s->count; i++) {
        if (strcmp(p->s->f[i].path, path) == 0) {
            if (p->s->f[i].size != size)
                p->unknown_path = true;
            p->v[p->n++] = (Placed){ data_off, size, p->s->f[i].token };
            return;
        }
    }
    p->unknown_path = true;
}

static int cmp_placed(const void* a, const void* b) {
    const Placed* x = (const Placed*)a;
    const Placed* y = (const Placed*)b;
    if (x->data_off != y->data_off)
        return x->data_off < y->data_off ? -1 : 1;
    return (x->size > y->size) - (x->size < y->size);
}

// Compares got[0..len) with the expected image at off, one file or gap at a time.
static bool range_matches(const VfsRomfs* r, const Placed* v, u32 n, u64 off, const u8* got, u64 len) {
    const u64 end = off + len;
    u64 p = off;
    while (p < end) {
        if (p < r->file_data_off) {
            const u64 m = (end < r->file_data_off ? end : r->file_data_off) - p;
            if (memcmp(got + (p - off), r->meta_buf + p, (size_t)m) != 0)
                return false;
            p += m;
            continue;
        }
        const u64 rel = p - r->file_data_off;
        u32 lo = 0, hi = n;  // lo = first file that starts after rel
        while (lo < hi) {
            const u32 mid = lo + (hi - lo) / 2u;
            if (v[mid].data_off <= rel)
                lo = mid + 1u;
            else
                hi = mid;
        }
        const Placed* f = NULL;
        for (u32 i = lo; i-- > 0;) {
            if (v[i].size == 0)
                continue;
            if (v[i].data_off + v[i].size > rel)
                f = &v[i];
            break;  // files do not overlap: the last non-empty one at or before rel decides
        }
        u64 stop = f ? r->file_data_off + f->data_off + f->size
                     : (lo < n ? r->file_data_off + v[lo].data_off : r->total_size);
        if (stop > end)
            stop = end;
        for (u64 q = p; q < stop; q++) {
            const u8 want = f ? synth_byte(f->token, q - r->file_data_off - f->data_off) : 0;
            if (got[q - off] != want)
                return false;
        }
        p = stop;
    }
    return true;
}

static u64 rng_next(u64* x) {
    *x ^= *x << 13;
    *x ^= *x >> 7;
    *x ^= *x << 17;
    return *x;
}

static void test_synthetic(void) {
    SynthBase s;
    synth_init(&s, 20000);
    g_synth = &s;
    hostLogReset();
    vfsRomfsSetProgressCallback(on_progress);
    VfsRomfs r;
    const bool ok = vfsRomfsBuildLayeredEx(&r, NULL, "nup:0400380020056000", synth_walk, &s, synth_read, &s, NULL, 0);
    vfsRomfsSetProgressCallback(NULL);
    g_synth = NULL;
    CHECK(ok);
    if (!ok) {
        free(s.f);
        return;
    }
    CHECK(strstr(hostLogText(), "[romfs] virtual IStorage built for 'nup:0400380020056000': ") != NULL);
    CHECK(s.progress_calls == 3);  // at 8192 and 16384 EXT files, and once when the walk is done
    CHECK(r.span_count == s.count && r.path_pool == NULL && r.path_used == 0);
    CHECK(r.total_size > (5ull << 30));

    // Every span is EXT, with its own file's token, at the file table's place.
    Placed* v = (Placed*)calloc(s.count, sizeof(Placed));
    if (!v)
        abort();
    PlaceCtx pc = { .s = &s, .v = v };
    RomfsCheckStats st;
    char* listing = romfsCheck(&r, ROMFS_CHECK_NO_DATA, place_cb, &pc, &st);
    CHECK(st.problems == 0 && st.files == s.count && pc.n == s.count && !pc.unknown_path);
    u32 bad = 0;
    for (u32 i = 0; i < pc.n && i < r.span_count; i++) {
        const VfsRomfsSpan* sp = &r.spans[i];
        if (sp->pad != VFS_SPAN_SRC_EXT || sp->path_off != v[i].token || sp->data_off != v[i].data_off ||
            sp->size != v[i].size)
            bad++;
    }
    CHECK(bad == 0);
    free(listing);
    qsort(v, pc.n, sizeof(Placed), cmp_placed);

    // Random reads against the assembled image, aimed at the edges: the end of the metadata,
    // span starts and ends, alignment padding, 0-byte files, the 4 GiB line and the image end.
    u64 marks[64];
    u32 nm = 0;
    marks[nm++] = 0;
    marks[nm++] = r.file_data_off;
    marks[nm++] = r.total_size;
    marks[nm++] = 1ull << 32;
    for (u32 i = 0; i < pc.n && nm < 60; i++) {
        if (v[i].size == 0 || v[i].size > 4096 || i < 12)
            marks[nm++] = r.file_data_off + v[i].data_off;
    }
    u64 x = 0x1234567887654321ull;
    u8* got_buf = (u8*)malloc(6u << 20);
    if (!got_buf)
        abort();
    u32 mismatches = 0, short_reads = 0;
    for (u32 iter = 0; iter < 6000; iter++) {
        u64 off;
        const u64 pick = rng_next(&x) % 4u;
        if (pick == 0)
            off = rng_next(&x) % (r.total_size + 64u);
        else
            off = marks[rng_next(&x) % nm] + (rng_next(&x) % 41u) - 20u;
        if (off > r.total_size + 64u)
            off = 0;  // wrapped below 0
        u64 len = rng_next(&x) % 70000u;
        if (rng_next(&x) % 256u == 0)
            len = (5u << 20) + rng_next(&x) % 4096u;
        u64 got = ~0ull;
        const Result rc = vfsRomfsRead(&r, off, got_buf, len, &got);
        const u64 want = (len == 0 || off >= r.total_size) ? 0 : (len < r.total_size - off ? len : r.total_size - off);
        if (rc != 0 || got != want)
            short_reads++;
        else if (!range_matches(&r, v, pc.n, off, got_buf, got))
            mismatches++;
    }
    CHECK(short_reads == 0);
    CHECK(mismatches == 0);
    CHECK(!s.bad_call);
    printf("  synthetic: %u files, image 0x%llx bytes, 6000 random reads, %u ext_read calls\n", s.count,
           (unsigned long long)r.total_size, s.calls);

    // A failing ext_read: the error comes back with the bytes before that span counted.
    const Placed* mid = NULL;
    for (u32 i = 0; i < pc.n && !mid; i++) {
        if (v[i].data_off > 0 && v[i].size > 0 && v[i].data_off < (1u << 20))
            mid = &v[i];
    }
    CHECK(mid != NULL);
    if (mid) {
        s.fail_token = mid->token;
        u64 got = 0;
        const Result rc = vfsRomfsRead(&r, r.file_data_off, got_buf, mid->data_off + 64u, &got);
        CHECK(rc == RC_IO && got == mid->data_off);
        s.fail_token = 0;
    }

    // Without ext_read, metadata still reads and EXT data says why it cannot.
    r.ext_read = NULL;
    u64 got = 0;
    CHECK(vfsRomfsRead(&r, 0, got_buf, r.file_data_off, &got) == 0 && got == r.file_data_off);
    CHECK(vfsRomfsRead(&r, r.file_data_off - 8u, got_buf, 16, &got) == RC_NOT_INIT && got == 8);
    r.ext_read = synth_read;

    free(got_buf);
    free(v);
    vfsRomfsDestroy(&r);
    CHECK(r.ext_read == NULL && r.ext_ctx == NULL);
    CHECK(s.f != NULL && s.count == 11u + 20000u);  // ext_ctx is left alone
    free(s.f);
}

// --- 3. Layer semantics of the builder calls ---

typedef struct {
    int step;
    u32 dirs[4];
    VfsRomfsAddResult res[8];
} LayerCtx;

static bool layer_walk(VfsRomfsBuilder* b, void* ctx) {
    LayerCtx* c = (LayerCtx*)ctx;
    // Layer 0, as nup_romfs.c walks an archive's oldest RomFS: no dedup, no replace.
    c->dirs[0] = vfsRomfsBuilderAddDir(b, VFS_ROMFS_ROOT_DIR, "d", 1, false);
    c->res[0] = vfsRomfsBuilderAddExtFile(b, VFS_ROMFS_ROOT_DIR, "a", 1, 10, 5, false);
    c->res[1] = vfsRomfsBuilderAddExtFile(b, c->dirs[0], "in", 2, 11, 6, false);
    // Layer 1 (an update): merged dirs and newest-wins files.
    c->dirs[1] = vfsRomfsBuilderAddDir(b, VFS_ROMFS_ROOT_DIR, "d", 1, true);
    c->res[2] = vfsRomfsBuilderAddExtFile(b, VFS_ROMFS_ROOT_DIR, "a", 1, 20, 7, true);
    c->res[3] = vfsRomfsBuilderAddExtFile(b, c->dirs[1], "new", 3, 21, 8, true);
    c->dirs[2] = vfsRomfsBuilderAddDir(b, c->dirs[1], "e", 1, true);
    c->res[4] = vfsRomfsBuilderAddExtFile(b, c->dirs[2], "deep", 4, 22, 9, true);
    return !vfsRomfsBuilderFailed(b);
}

static Result layer_read(void* ctx, u32 token, u64 off, void* dst, u64 size) {
    (void)ctx;
    for (u64 i = 0; i < size; i++)
        ((u8*)dst)[i] = (u8)(token + off + i);
    return 0;
}

static void test_layers(void) {
    LayerCtx c = {};
    VfsRomfs r;
    CHECK(vfsRomfsBuildLayeredEx(&r, &g_sd, "ext:layers", layer_walk, &c, layer_read, &c, NULL, 0));
    CHECK(c.dirs[0] != VFS_ROMFS_NO_DIR && c.dirs[1] == c.dirs[0] && c.dirs[2] != VFS_ROMFS_NO_DIR);
    CHECK(c.res[0] == VfsRomfsAdd_New && c.res[1] == VfsRomfsAdd_New && c.res[2] == VfsRomfsAdd_Replaced &&
          c.res[3] == VfsRomfsAdd_New && c.res[4] == VfsRomfsAdd_New);
    const VfsRomfsSpan* s = span_of(&r, "/a");
    CHECK(s && s->pad == VFS_SPAN_SRC_EXT && s->path_off == 20 && s->size == 7);
    RomfsCheckStats st;
    char* listing = romfsCheck(&r, 0, NULL, NULL, &st);
    CHECK(st.problems == 0 && st.dirs == 3 && st.files == 4);
    CHECK(strstr(listing, "D /d\n") && strstr(listing, "D /d/e\n") && strstr(listing, "F /d/e/deep 9 "));
    free(listing);
    vfsRomfsDestroy(&r);
}

// --- 4. Bad input fails the build cleanly ---

typedef enum {
    BAD_WALK_FALSE,
    BAD_DIR_PARENT,
    BAD_FILE_PARENT,
    BAD_NAME_EMPTY,
    BAD_NAME_NULL,
    BAD_NAME_LONG,
    BAD_DATA_OVERFLOW,
    BAD_COUNT,
} BadKind;

typedef struct {
    BadKind kind;
    bool after_fail_ok;  // calls after the failure were refused
} BadCtx;

static bool bad_walk(VfsRomfsBuilder* b, void* ctx) {
    BadCtx* c = (BadCtx*)ctx;
    char longname[0x302];
    memset(longname, 'q', sizeof(longname));
    const u32 d = vfsRomfsBuilderAddDir(b, VFS_ROMFS_ROOT_DIR, "ok", 2, false);
    if (d == VFS_ROMFS_NO_DIR || !vfsRomfsBuilderAddExtFile(b, d, "f", 1, 1, 10, false))
        return true;
    // The longest name an FsDirectoryEntry can carry is fine.
    if (!vfsRomfsBuilderAddExtFile(b, d, longname, 0x300, 2, 1, false))
        return true;
    switch (c->kind) {
    case BAD_WALK_FALSE:
        return false;
    case BAD_DIR_PARENT:
        vfsRomfsBuilderAddDir(b, 2, "x", 1, false);  // only dirs 0 and 1 exist
        break;
    case BAD_FILE_PARENT:
        vfsRomfsBuilderAddExtFile(b, 0xFFFFFFFFu, "x", 1, 3, 1, false);
        break;
    case BAD_NAME_EMPTY:
        vfsRomfsBuilderAddExtFile(b, d, "x", 0, 3, 1, false);
        break;
    case BAD_NAME_NULL:
        vfsRomfsBuilderAddDir(b, d, NULL, 3, false);
        break;
    case BAD_NAME_LONG:
        vfsRomfsBuilderAddExtFile(b, d, longname, 0x301, 3, 1, false);
        break;
    case BAD_DATA_OVERFLOW:
        if (!vfsRomfsBuilderAddExtFile(b, d, "huge", 4, 3, (1ull << 62) - 11u, false))
            return true;  // exactly at the cap is still fine
        vfsRomfsBuilderAddExtFile(b, d, "one", 3, 4, 1, false);
        break;
    case BAD_COUNT:
        break;
    }
    c->after_fail_ok = vfsRomfsBuilderFailed(b) &&
                       vfsRomfsBuilderAddDir(b, VFS_ROMFS_ROOT_DIR, "later", 5, false) == VFS_ROMFS_NO_DIR &&
                       vfsRomfsBuilderAddExtFile(b, VFS_ROMFS_ROOT_DIR, "later", 5, 9, 1, false) == VfsRomfsAdd_Failed;
    return true;
}

static void test_bad_input(void) {
    for (int k = BAD_WALK_FALSE; k < BAD_COUNT; k++) {
        BadCtx c = { .kind = (BadKind)k };
        VfsRomfs r;
        hostLogReset();
        const bool ok = vfsRomfsBuildLayeredEx(&r, &g_sd, "ext:bad", bad_walk, &c, layer_read, &c, NULL, 0);
        CHECK(!ok);
        CHECK(!r.ready && vfsRomfsSize(&r) == 0 && !r.meta_buf && !r.spans && !r.path_pool && !r.ext_read);
        CHECK(k == BAD_WALK_FALSE || c.after_fail_ok);
        CHECK(strstr(hostLogText(), "virtual IStorage built") == NULL);
        u8 b[16];
        u64 got = 1;
        CHECK(vfsRomfsRead(&r, 0, b, sizeof(b), &got) == RC_BAD && got == 0);
        if (ok)
            vfsRomfsDestroy(&r);
    }
    // No walker at all.
    VfsRomfs r;
    CHECK(!vfsRomfsBuildLayeredEx(&r, &g_sd, "ext:none", NULL, NULL, layer_read, NULL, NULL, 0));
    CHECK(!r.ready && vfsRomfsSize(&r) == 0);
    CHECK(vfsRomfsBuilderFailed(NULL));
    CHECK(hostFsLiveObjects() == 1);
}

// --- 5. Without sd the overlays are skipped ---

static void test_no_sd(void) {
    SynthBase s;
    synth_init(&s, 3);
    const char* ov[1] = { "/misc_a/romfs" };
    VfsRomfs r;
    CHECK(vfsRomfsBuildLayeredEx(&r, NULL, "ext:nosd", synth_walk, &s, synth_read, &s, ov, 1));
    CHECK(r.ready && r.sd == NULL && r.span_count == s.count && r.path_used == 0);
    CHECK(span_of(&r, "/new.txt") == NULL);
    vfsRomfsDestroy(&r);
    free(s.f);
}

// --- 6. Layer merges through the merge index ---

// The [romfs] EXT layer merge line: the index's lookups and insertions and the slots they looked at.
static bool merge_stats(u64* ops, u64* probes) {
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

// Same-named entries in one dir, which only a crafted TOC lists (an SD dir cannot hold two): a
// lookup must find the newest of them, as her list walk does since the builder prepends.
typedef struct {
    u32 dirs[5];
    VfsRomfsAddResult res[16];
    int n;
} DupCtx;

static bool dup_walk(VfsRomfsBuilder* b, void* ctx) {
    DupCtx* c = (DupCtx*)ctx;
    const u32 root = VFS_ROMFS_ROOT_DIR;
#define ADD(parent, nm, tok, sz, merge) (c->res[c->n++] = vfsRomfsBuilderAddExtFile(b, parent, nm, (u32)strlen(nm), tok, sz, merge))
    // Layer 0, no merges: two x, two d.
    ADD(root, "x", 100, 1, false);
    ADD(root, "x", 101, 2, false);
    c->dirs[0] = vfsRomfsBuilderAddDir(b, root, "d", 1, false);
    c->dirs[1] = vfsRomfsBuilderAddDir(b, root, "d", 1, false);
    ADD(c->dirs[1], "z", 103, 4, false);
    ADD(c->dirs[0], "y", 102, 3, false);
    // Layer 1: x replaces the newer x, d is the newer d (which has no y), and the second w
    // replaces the first.
    ADD(root, "x", 104, 5, true);
    c->dirs[2] = vfsRomfsBuilderAddDir(b, root, "d", 1, true);
    ADD(root, "w", 106, 7, true);
    ADD(root, "w", 107, 8, true);
    ADD(c->dirs[2], "y", 105, 6, true);
    // Entries added without a lookup still become the newest of their names.
    c->dirs[3] = vfsRomfsBuilderAddDir(b, root, "d", 1, false);
    c->dirs[4] = vfsRomfsBuilderAddDir(b, root, "d", 1, true);
    ADD(c->dirs[4], "q", 108, 9, true);
    ADD(root, "x", 109, 10, true);
    ADD(root, "x", 110, 11, false);
    ADD(root, "x", 111, 12, true);
#undef ADD
    return !vfsRomfsBuilderFailed(b);
}

static int cmp_u32(const void* a, const void* b) {
    const u32 x = *(const u32*)a, y = *(const u32*)b;
    return (x > y) - (x < y);
}

static void test_merge_dups(void) {
    DupCtx c = {};
    VfsRomfs r;
    hostLogReset();
    CHECK(vfsRomfsBuildLayeredEx(&r, NULL, "ext:dups", dup_walk, &c, layer_read, &c, NULL, 0));
    static const VfsRomfsAddResult want_res[] = {
        VfsRomfsAdd_New, VfsRomfsAdd_New, VfsRomfsAdd_New, VfsRomfsAdd_New,
        VfsRomfsAdd_Replaced, VfsRomfsAdd_New, VfsRomfsAdd_Replaced, VfsRomfsAdd_New,
        VfsRomfsAdd_New, VfsRomfsAdd_Replaced, VfsRomfsAdd_New, VfsRomfsAdd_Replaced,
    };
    CHECK(c.n == (int)(sizeof(want_res) / sizeof(want_res[0])) && memcmp(c.res, want_res, sizeof(want_res)) == 0);
    CHECK(c.dirs[0] != c.dirs[1] && c.dirs[2] == c.dirs[1] && c.dirs[3] != c.dirs[1] && c.dirs[4] == c.dirs[3]);
    // What is left, by token: the older x (100), the newer x replaced twice (109), the last x
    // replaced (111), the second w (107), each d's own files.
    static const u32 want_tok[] = { 100, 102, 103, 105, 107, 108, 109, 111 };
    u32 tok[16];
    u32 n = 0, bad = 0;
    for (u32 i = 0; i < r.span_count && n < 16; i++) {
        const VfsRomfsSpan* s = &r.spans[i];
        // dup_walk gives token t a size of t - 99.
        if (s->pad != VFS_SPAN_SRC_EXT || s->path_off < 100u || s->path_off > 111u || s->size != s->path_off - 99u)
            bad++;
        tok[n++] = s->path_off;
    }
    qsort(tok, n, sizeof(u32), cmp_u32);
    CHECK(bad == 0 && r.span_count == 8 && n == 8 && memcmp(tok, want_tok, sizeof(want_tok)) == 0);
    CHECK(strstr(hostLogText(), "'ext:dups': dirs=4 files=8 ") != NULL);
    u64 ops = 0, probes = 0;
    CHECK(merge_stats(&ops, &probes) && ops > 0);
    vfsRomfsDestroy(&r);
}

// --- Generated trees: three layers merged through the EXT calls against the RAW build of the same
// trees, base and overlays (her list walks): the tables must be byte-identical. ---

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

static bool put_sized(const char* sd_path, u32 size) {
    char host[8192];
    snprintf(host, sizeof(host), "%s%s", g_root, sd_path);
    char* slash = strrchr(host, '/');
    *slash = '\0';
    const bool dir_ok = mkdirs(host);
    *slash = '/';
    if (!dir_ok)
        return false;
    const int fd = open(host, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0)
        return false;
    u8 buf[256];
    for (u32 i = 0; i < size && i < sizeof(buf); i++)
        buf[i] = (u8)(i * 7u + size);
    const bool ok = write(fd, buf, size < sizeof(buf) ? size : sizeof(buf)) == (ssize_t)(size < sizeof(buf) ? size : sizeof(buf));
    return close(fd) == 0 && ok;
}

#define MERGE_LAYERS 3

// Layer l under /merge/l<l>: a wide dir of 3,000 files whose names overlap the other layers' (the
// index grows through several sizes), 400 files on random paths of up to 3 dirs from a small
// vocabulary (most dirs and many files meet again in other layers), an empty dir, and a dir clash
// where the last layer has a file named like the first layer's dir sub.
static bool gen_merge_trees(void) {
    if (!put_sized("/merge/l0/clash/sub/f.bin", 9) || !put_sized("/merge/l1/clash/other.bin", 8) ||
        !put_sized("/merge/l2/clash/sub", 7))
        return false;
    u64 x = 0x5eed5eed5eed5eedull;
    static const char* const dn[5] = { "a", "b", "c", "d", "e" };
    for (u32 l = 0; l < MERGE_LAYERS; l++) {
        char p[256];
        const u32 lo = l == 0 ? 0u : l == 1 ? 1500u : 4000u;
        for (u32 i = 0; i < 3000u; i++) {
            const u32 k = l == 2 && i >= 1000u ? lo + i - 1000u : (l == 2 ? i : lo + i);
            snprintf(p, sizeof(p), "/merge/l%u/wide/w%04u", l, k);
            if (!put_sized(p, (k + l) % 50u))
                return false;
        }
        for (u32 i = 0; i < 400u; i++) {
            int o = snprintf(p, sizeof(p), "/merge/l%u", l);
            const u32 depth = (u32)(rng_next(&x) % 4u);
            for (u32 d = 0; d < depth; d++)
                o += snprintf(p + o, sizeof(p) - (size_t)o, "/%s", dn[rng_next(&x) % 5u]);
            snprintf(p + o, sizeof(p) - (size_t)o, "/x%02u", (unsigned)(rng_next(&x) % 30u));
            if (!put_sized(p, (u32)(rng_next(&x) % 200u)))
                return false;
        }
        char host[8192];
        snprintf(host, sizeof(host), "%s/merge/l%u/empty%u", g_root, l, l);
        if (!mkdirs(host))
            return false;
    }
    return true;
}

typedef struct {
    TreeBase* t;
    const char* const* roots;
    int n;
} MultiWalk;

static bool multi_walk(VfsRomfsBuilder* b, void* ctx) {
    MultiWalk* m = (MultiWalk*)ctx;
    for (int l = 0; l < m->n; l++) {
        m->t->sd_root = m->roots[l];
        if (!tree_walk_layer(b, m->t, l > 0) || vfsRomfsBuilderFailed(b))
            return false;
    }
    return true;
}

static void test_merge_trees(void) {
    CHECK(gen_merge_trees());
    const char* roots[MERGE_LAYERS] = { "/merge/l0", "/merge/l1", "/merge/l2" };
    VfsRomfs raw, ext;
    TreeBase t = { .fail_token = UINT32_MAX };
    MultiWalk m = { &t, roots, MERGE_LAYERS };
    hostLogReset();
    const bool raw_ok = vfsRomfsBuildLayered(&raw, &g_sd, roots[0], roots + 1, MERGE_LAYERS - 1);
    const bool ext_ok = vfsRomfsBuildLayeredEx(&ext, &g_sd, "ext:merge", multi_walk, &m, tree_read, &t, NULL, 0);
    CHECK(raw_ok && ext_ok);
    if (!raw_ok || !ext_ok)
        return;
    CHECK(raw.file_data_off == ext.file_data_off && raw.total_size == ext.total_size && raw.span_count == ext.span_count);
    CHECK(raw.file_data_off == ext.file_data_off && memcmp(raw.meta_buf, ext.meta_buf, (size_t)raw.file_data_off) == 0);
    // Every span EXT, naming the newest layer's file at the path the RAW span reads.
    u32 bad = 0;
    for (u32 i = 0; i < raw.span_count && i < ext.span_count; i++) {
        const VfsRomfsSpan* a = &raw.spans[i];
        const VfsRomfsSpan* e = &ext.spans[i];
        if (a->data_off != e->data_off || a->size != e->size || e->pad != VFS_SPAN_SRC_EXT || e->path_off >= t.count ||
            strcmp(t.paths[e->path_off], raw.path_pool + a->path_off) != 0)
            bad++;
    }
    CHECK(bad == 0);
    u64 ops = 0, probes = 0;
    const bool have = merge_stats(&ops, &probes);
    CHECK(have && ops > 0 && probes <= 3u * ops);
    RomfsCheckStats sr, se;
    char* lr = romfsCheck(&raw, 0, NULL, NULL, &sr);
    char* le = romfsCheck(&ext, 0, NULL, NULL, &se);
    CHECK(sr.problems == 0 && se.problems == 0 && strcmp(lr, le) == 0 && !t.bad_call);
    printf("  3 merged layers of generated trees: %u files, %u dirs, tables identical to the RAW overlays'; "
           "%llu index lookups and insertions looked at %llu slots\n",
           se.files, se.dirs, (unsigned long long)ops, (unsigned long long)probes);
    free(lr);
    free(le);
    vfsRomfsDestroy(&raw);
    vfsRomfsDestroy(&ext);
    tree_free(&t);
    CHECK(hostFsLiveObjects() == 1);
}

// --- Names crafted to collide in the merge index: the build stops early, with one log line ---

// vfs_romfs.c's ext_key_hash, so that names can be crafted against it: keep the two the same.
static u32 ix_hash(u32 parent, const char* name, u32 len) {
    u32 h = 2166136261u ^ parent;
    for (u32 i = 0; i < len; i++) {
        h ^= (u8)name[i];
        h *= 16777619u;
    }
    h ^= h >> 16;
    h *= 0x85ebca6bu;
    h ^= h >> 13;
    h *= 0xc2b2ae35u;
    h ^= h >> 16;
    return h;
}

#define COLLIDE_N 1200u

typedef struct {
    char (*names)[12];
    bool files;   // files (a base layer, then one replace) instead of dirs with dedup
    u32 added;    // calls that succeeded
} CollideCtx;

static bool collide_walk(VfsRomfsBuilder* b, void* ctx) {
    CollideCtx* c = (CollideCtx*)ctx;
    for (u32 i = 0; i < COLLIDE_N; i++) {
        const char* nm = c->names[i];
        const bool ok = c->files ? vfsRomfsBuilderAddExtFile(b, VFS_ROMFS_ROOT_DIR, nm, (u32)strlen(nm), i, 1, false) != 0
                                 : vfsRomfsBuilderAddDir(b, VFS_ROMFS_ROOT_DIR, nm, (u32)strlen(nm), true) != VFS_ROMFS_NO_DIR;
        if (!ok)
            return true;
        c->added++;
    }
    if (c->files) {  // the next layer's first file builds the file table from all of the above
        const char* nm = c->names[0];
        if (vfsRomfsBuilderAddExtFile(b, VFS_ROMFS_ROOT_DIR, nm, (u32)strlen(nm), COLLIDE_N, 2, true) != 0)
            c->added++;
    }
    return true;
}

static void test_merge_budget(void) {
    // Names whose hashes agree in their low 12 bits share their first slot in every table up to
    // 4,096 slots, which is as big as these grow: each insertion looks at all the earlier ones.
    char (*coll)[12] = (char (*)[12])calloc(COLLIDE_N, 12);
    char (*plain)[12] = (char (*)[12])calloc(COLLIDE_N, 12);
    if (!coll || !plain)
        abort();
    u32 found = 0;
    u32 target = 0;
    for (u32 i = 0; found < COLLIDE_N; i++) {
        char nm[12];
        snprintf(nm, sizeof(nm), "c%07u", i);
        const u32 h = ix_hash(VFS_ROMFS_ROOT_DIR, nm, (u32)strlen(nm)) & 0xFFFu;
        if (found == 0)
            target = h;
        if (h == target)
            memcpy(coll[found++], nm, sizeof(nm));
    }
    for (u32 i = 0; i < COLLIDE_N; i++)
        snprintf(plain[i], 12, "n%07u", i);
    for (int files = 0; files < 2; files++) {
        CollideCtx c = { .names = coll, .files = files != 0 };
        VfsRomfs r;
        hostLogReset();
        const bool ok = vfsRomfsBuildLayeredEx(&r, NULL, "ext:collide", collide_walk, &c, layer_read, &c, NULL, 0);
        CHECK(!ok && !r.ready);
        CHECK(count_substr(hostLogText(), "[romfs] EXT layer merge stopped: ") == 1);
        CHECK(strstr(hostLogText(), "virtual IStorage built") == NULL && strstr(hostLogText(), "names indexed") == NULL);
        // Dirs: stopped a few hundred in. Files: all of the base went in, and the replace stopped.
        CHECK(files ? c.added == COLLIDE_N : (c.added > 100u && c.added < COLLIDE_N));
        printf("  %u crafted %s names: stopped after %u calls: %s", COLLIDE_N, files ? "file" : "dir", c.added,
               strstr(hostLogText(), "[romfs] EXT layer merge stopped: ") ? strstr(hostLogText(), "[romfs] EXT") : "\n");
        // The same counts with plain names build.
        CollideCtx p = { .names = plain, .files = files != 0 };
        hostLogReset();
        const bool pok = vfsRomfsBuildLayeredEx(&r, NULL, "ext:plain", collide_walk, &p, layer_read, &p, NULL, 0);
        u64 ops = 0, probes = 0;
        CHECK(pok && p.added == COLLIDE_N + (files ? 1u : 0u) && merge_stats(&ops, &probes) && probes <= 3u * ops);
        if (pok)
            vfsRomfsDestroy(&r);
    }
    free(coll);
    free(plain);
    CHECK(hostFsLiveObjects() == 1);
}

int main(int argc, char** argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: %s <new fixture dir>\n", argv[0]);
        return 2;
    }
    g_root = argv[1];
    if (!fixturesCreate(g_root) || R_FAILED(hostFsMount(&g_sd, g_root))) {
        fprintf(stderr, "cannot create or mount fixtures in %s\n", g_root);
        return 2;
    }
    printf("RAW and EXT builds of the same trees:\n");
    test_equivalence("/misc/romfs", NULL, 0);
    test_equivalence("/deep/romfs", NULL, 0);
    test_equivalence("/wide/romfs", NULL, 0);
    test_equivalence("/empty/romfs", NULL, 0);
    test_equivalence("/onlydirs/romfs", NULL, 0);
    const char* misc_ab[2] = { "/misc_a/romfs", "/misc_b/romfs" };
    const char* misc_ba[2] = { "/misc_b/romfs", "/misc_a/romfs" };
    const char* deep_mod[1] = { "/deep_mod/romfs" };
    const char* wide_mod[1] = { "/wide_mod/romfs" };
    const char* empty_a[1] = { "/misc_a/romfs" };
    test_equivalence("/misc/romfs", misc_ab, 2);
    test_equivalence("/misc/romfs", misc_ba, 2);
    test_equivalence("/deep/romfs", deep_mod, 1);
    test_equivalence("/wide/romfs", wide_mod, 1);
    test_equivalence("/empty/romfs", empty_a, 1);
    test_equivalence("/", NULL, 0);
    test_overlay_tags();
    printf("EXT read path:\n");
    test_synthetic();
    test_layers();
    test_bad_input();
    test_no_sd();
    printf("Layer merges through the merge index:\n");
    test_merge_dups();
    test_merge_trees();
    test_merge_budget();
    fsFsClose(&g_sd);
    CHECK(hostFsLiveObjects() == 0);
    printf("vfs_romfs_ext_test: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}

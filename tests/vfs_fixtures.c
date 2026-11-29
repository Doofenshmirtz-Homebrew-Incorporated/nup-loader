// SPDX-License-Identifier: MIT
#define _POSIX_C_SOURCE 200809L
#include "vfs_fixtures.h"
#include "romfs_check.h"

#include <dirent.h>
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

static char g_root[4096];

static void* xcalloc(size_t n, size_t sz) {
    void* p = calloc(n ? n : 1, sz ? sz : 1);
    if (!p)
        abort();
    return p;
}

static char* xstrdup(const char* s) {
    const size_t n = strlen(s) + 1;
    char* p = (char*)xcalloc(n, 1);
    memcpy(p, s, n);
    return p;
}

static bool host_path(const char* sd_path, char* out, size_t out_sz) {
    const int w = snprintf(out, out_sz, "%s%s", g_root, strcmp(sd_path, "/") == 0 ? "" : sd_path);
    return w > 0 && (size_t)w < out_sz;
}

static bool mkdir_p(const char* sd_path) {
    char p[8192];
    if (!host_path(sd_path, p, sizeof(p)))
        return false;
    for (char* s = p + strlen(g_root) + 1; *s; s++) {
        if (*s != '/')
            continue;
        *s = '\0';
        if (mkdir(p, 0755) != 0 && errno != EEXIST)
            return false;
        *s = '/';
    }
    return mkdir(p, 0755) == 0 || errno == EEXIST;
}

// The bytes come from the file's own path, so a span that points at the wrong file shows up.
static bool put(const char* sd_path, uint64_t size) {
    char p[8192];
    if (!host_path(sd_path, p, sizeof(p)))
        return false;
    FILE* f = fopen(p, "wb");
    if (!f && errno == ENOENT) {
        char parent[8192];
        snprintf(parent, sizeof(parent), "%s", sd_path);
        char* slash = strrchr(parent, '/');
        if (!slash || slash == parent)
            return false;
        *slash = '\0';
        if (!mkdir_p(parent))
            return false;
        f = fopen(p, "wb");
    }
    if (!f)
        return false;
    uint64_t x = romfsFnv1a64(ROMFS_FNV_INIT, sd_path, strlen(sd_path)) | 1u;
    static uint8_t buf[65536];
    bool ok = true;
    while (size && ok) {
        const size_t n = size < sizeof(buf) ? (size_t)size : sizeof(buf);
        for (size_t i = 0; i < n; i++) {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            buf[i] = (uint8_t)(x >> 32);
        }
        ok = fwrite(buf, 1, n, f) == n;
        size -= n;
    }
    return fclose(f) == 0 && ok;
}

static bool putf(uint64_t size, const char* fmt, ...) __attribute__((format(printf, 2, 3)));
static bool putf(uint64_t size, const char* fmt, ...) {
    char p[4096];
    va_list ap;
    va_start(ap, fmt);
    const int w = vsnprintf(p, sizeof(p), fmt, ap);
    va_end(ap);
    return w > 0 && (size_t)w < sizeof(p) && put(p, size);
}

static void append_level(char* dir, size_t cap, int k) {
    const size_t n = strlen(dir);
    snprintf(dir + n, cap - n, "/l%02d", k);
}

bool fixturesCreate(const char* root) {
    if (snprintf(g_root, sizeof(g_root), "%s", root) >= (int)sizeof(g_root) || mkdir(root, 0755) != 0)
        return false;
    bool ok = true;

    // deep: the romfs root is level 0 and l40 is 40 levels down, so the walk's depth limit
    // (directories past 32 levels are listed but not read) falls inside the chain.
    char d[1024] = "/deep/romfs";
    for (int k = 0; k <= 40; k++) {
        if (k)
            append_level(d, sizeof(d), k);
        ok = ok && putf((uint64_t)k * 3u + 1u, "%s/f%02d.bin", d, k);
        if (k % 5 == 0)
            ok = ok && putf(0, "%s/zero%02d", d, k);
    }
    char m[1024] = "/deep_mod/romfs";
    for (int k = 0; k <= 35; k++) {
        if (k)
            append_level(m, sizeof(m), k);
        if (k == 5)
            ok = ok && putf(77, "%s/f05.bin", m);
        if (k == 10)
            ok = ok && putf(0, "%s/f10.bin.stub", m);
        if (k >= 31 && k <= 34)
            ok = ok && putf(9, "%s/new%02d.bin", m, k);
    }
    ok = ok && mkdir_p(m);

    // wide: one directory of 50,000 files; every 16th holds data, the rest are empty.
    ok = ok && putf(40, "/wide/romfs/top.txt");
    for (uint32_t i = 0; i < 50000u && ok; i++)
        ok = putf((i % 16u == 0) ? 1u + (i * 7919u) % 3000u : 0u, "/wide/romfs/big/f%05u.dat", i);
    ok = ok && putf(10, "/wide/romfs/small/a.bin") && putf(0, "/wide/romfs/small/b.bin");
    for (uint32_t j = 0; j < 260u && ok; j++)
        ok = putf(1u + (j * 192u) % 500u, "/wide_mod/romfs/big/f%05u.dat", j * 192u);
    for (uint32_t j = 0; j < 10u && ok; j++)
        ok = putf(5u + j, "/wide_mod/romfs/big/f%05u.dat", j * 192u + 3u);
    ok = ok && putf(0, "/wide_mod/romfs/big/f00008.dat.stub") && putf(0, "/wide_mod/romfs/big/f00024.dat.stub") &&
         putf(1, "/wide_mod/romfs/big/f40000.dat.stub") && putf(0, "/wide_mod/romfs/big/f49999.dat.stub") &&
         putf(5, "/wide_mod/romfs/big/f50000.dat") && putf(0, "/wide_mod/romfs/big/f50001.dat") &&
         putf(3, "/wide_mod/romfs/small/b.bin");

    // misc: names and sizes that stress the tables and the data alignment.
    static const uint32_t sizes[] = { 1, 15, 16, 17, 31, 32, 33, 4095, 4096, 4097, 65539 };
    ok = ok && putf(0, "/misc/romfs/empty0");
    for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]) && ok; i++)
        ok = putf(sizes[i], "/misc/romfs/align/s%u", sizes[i]);
    char longname[241];
    memset(longname, 'n', 240);
    longname[240] = '\0';
    ok = ok && putf(4u * 1024u * 1024u + 5u, "/misc/romfs/big4m.bin") &&
         putf(11, "/misc/romfs/café.txt") && putf(5, "/misc/romfs/Ünïcödé/ß.txt") &&
         putf(123, "/misc/romfs/日本語/ファイル.bin") && putf(0, "/misc/romfs/日本語/空.bin") &&
         putf(8, "/misc/romfs/emoji_🎮.dat") && putf(14, "/misc/romfs/with space.txt") &&
         putf(16, "/misc/romfs/[0100000000010000].bin") && putf(33, "/misc/romfs/%s.long", longname) &&
         putf(10, "/misc/romfs/collide") && putf(7, "/misc/romfs/keep.stub") && putf(5, "/misc/romfs/.stub") &&
         putf(0, "/misc/romfs/dir/empty1") && putf(300, "/misc/romfs/dir/data.bin") &&
         putf(50, "/misc/romfs/to_delete.bin") && putf(60, "/misc/romfs/to_delete2.bin") &&
         mkdir_p("/misc/romfs/onlydir/sub");

    // misc_a: replaces, adds, deletes; "collide" becomes a directory beside the base file of
    // that name; x.bin is added and deleted in the same layer; ".stub" alone is a plain name.
    ok = ok && putf(19, "/misc_a/romfs/café.txt") && putf(20, "/misc_a/romfs/dir/empty1") &&
         putf(12, "/misc_a/romfs/new.txt") && putf(44, "/misc_a/romfs/日本語/新しい.bin") &&
         putf(6, "/misc_a/romfs/added_dir/x.bin") && putf(0, "/misc_a/romfs/to_delete.bin.stub") &&
         putf(3, "/misc_a/romfs/missing.bin.stub") && putf(4, "/misc_a/romfs/collide/inner.txt") &&
         putf(5, "/misc_a/romfs/x.bin") && putf(0, "/misc_a/romfs/x.bin.stub") &&
         putf(9, "/misc_a/romfs/.stub") && putf(2, "/misc_a/romfs/keep.stub") &&
         putf(0, "/misc_a/romfs/align/s16") && putf(1, "/misc_a/romfs/onlydir/sub/deep.txt");

    // misc_b: re-adds a deleted file, replaces and deletes what misc_a added.
    ok = ok && putf(70, "/misc_b/romfs/to_delete.bin") && putf(13, "/misc_b/romfs/new.txt") &&
         putf(0, "/misc_b/romfs/café.txt.stub") && putf(0, "/misc_b/romfs/added_dir/x.bin.stub") &&
         putf(0, "/misc_b/romfs/to_delete2.bin.stub") && putf(17, "/misc_b/romfs/deeper/a/b/c.bin");

    ok = ok && putf(4, "/notadir") && mkdir_p("/empty/romfs") && mkdir_p("/onlydirs/romfs/a/b/c") &&
         mkdir_p("/onlydirs/romfs/d");
    return ok;
}

// --- The model ---

typedef struct {
    char* name;
    int layer;
    char* sd_path;
    uint64_t size;
} MFile;

typedef struct MDir MDir;
struct MDir {
    char* name;
    MDir** dirs;
    uint32_t ndirs, cdirs;
    MFile** files;
    uint32_t nfiles, cfiles;
};

typedef struct {
    char* name;
    bool is_dir;
    uint64_t size;
} HEnt;

static int cmp_hent(const void* a, const void* b) {
    return strcmp(((const HEnt*)a)->name, ((const HEnt*)b)->name);
}

// The listing order of host_fs.c, which is also the order the builder sees.
static HEnt* list_host(const char* sd_dir, size_t* out_n) {
    *out_n = 0;
    char p[8192];
    if (!host_path(sd_dir, p, sizeof(p)))
        return NULL;
    DIR* dir = opendir(p);
    if (!dir)
        return NULL;
    HEnt* v = NULL;
    size_t n = 0, cap = 0;
    struct dirent* de;
    while ((de = readdir(dir)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
            continue;
        struct stat st;
        if (fstatat(dirfd(dir), de->d_name, &st, 0) != 0 || !(S_ISDIR(st.st_mode) || S_ISREG(st.st_mode)))
            continue;
        if (n == cap) {
            cap = cap ? cap * 2 : 64;
            HEnt* nv = (HEnt*)realloc(v, cap * sizeof(HEnt));
            if (!nv)
                abort();
            v = nv;
        }
        v[n++] = (HEnt){ xstrdup(de->d_name), S_ISDIR(st.st_mode), S_ISDIR(st.st_mode) ? 0 : (uint64_t)st.st_size };
    }
    closedir(dir);
    if (n > 1)
        qsort(v, n, sizeof(HEnt), cmp_hent);
    *out_n = n;
    return v;
}

static bool sd_is_dir(const char* sd_path) {
    char p[8192];
    struct stat st;
    return host_path(sd_path, p, sizeof(p)) && stat(p, &st) == 0 && S_ISDIR(st.st_mode);
}

static MDir* add_dir(MDir* d, const char* name) {
    if (d->ndirs == d->cdirs) {
        d->cdirs = d->cdirs ? d->cdirs * 2 : 8;
        MDir** nv = (MDir**)realloc(d->dirs, d->cdirs * sizeof(MDir*));
        if (!nv)
            abort();
        d->dirs = nv;
    }
    MDir* c = (MDir*)xcalloc(1, sizeof(MDir));
    c->name = xstrdup(name);
    d->dirs[d->ndirs++] = c;
    return c;
}

static MDir* find_dir(MDir* d, const char* name) {
    for (uint32_t i = 0; i < d->ndirs; i++) {
        if (strcmp(d->dirs[i]->name, name) == 0)
            return d->dirs[i];
    }
    return NULL;
}

static uint32_t find_file(const MDir* d, const char* name, size_t len) {
    for (uint32_t i = 0; i < d->nfiles; i++) {
        if (strlen(d->files[i]->name) == len && memcmp(d->files[i]->name, name, len) == 0)
            return i;
    }
    return UINT32_MAX;
}

static void free_file(MFile* f) {
    free(f->name);
    free(f->sd_path);
    free(f);
}

static void walk(MDir* dir, const char* sd_dir, int depth, bool overlay, int layer) {
    if (depth > 32)
        return;
    size_t n = 0;
    HEnt* ents = list_host(sd_dir, &n);
    for (size_t i = 0; i < n; i++) {
        char child[8192];
        snprintf(child, sizeof(child), "%s/%s", strcmp(sd_dir, "/") == 0 ? "" : sd_dir, ents[i].name);
        const size_t len = strlen(ents[i].name);
        if (ents[i].is_dir) {
            MDir* c = overlay ? find_dir(dir, ents[i].name) : NULL;
            walk(c ? c : add_dir(dir, ents[i].name), child, depth + 1, overlay, layer);
        } else if (overlay && len > 5 && strcmp(ents[i].name + len - 5, ".stub") == 0) {
            const uint32_t at = find_file(dir, ents[i].name, len - 5);
            if (at != UINT32_MAX) {
                free_file(dir->files[at]);
                dir->files[at] = dir->files[--dir->nfiles];
            }
        } else {
            const uint32_t at = overlay ? find_file(dir, ents[i].name, len) : UINT32_MAX;
            MFile* f;
            if (at != UINT32_MAX) {
                f = dir->files[at];
                free(f->sd_path);
            } else {
                if (dir->nfiles == dir->cfiles) {
                    dir->cfiles = dir->cfiles ? dir->cfiles * 2 : 8;
                    MFile** nv = (MFile**)realloc(dir->files, dir->cfiles * sizeof(MFile*));
                    if (!nv)
                        abort();
                    dir->files = nv;
                }
                f = (MFile*)xcalloc(1, sizeof(MFile));
                f->name = xstrdup(ents[i].name);
                dir->files[dir->nfiles++] = f;
            }
            f->layer = layer;
            f->sd_path = xstrdup(child);
            f->size = ents[i].size;
        }
    }
    for (size_t i = 0; i < n; i++)
        free(ents[i].name);
    free(ents);
}

typedef struct {
    FixtureEntry* v;
    uint32_t count, cap;
} EntryVec;

static void push_entry(EntryVec* ev, FixtureEntry e) {
    if (ev->count == ev->cap) {
        ev->cap = ev->cap ? ev->cap * 2 : 256;
        FixtureEntry* nv = (FixtureEntry*)realloc(ev->v, ev->cap * sizeof(FixtureEntry));
        if (!nv)
            abort();
        ev->v = nv;
    }
    ev->v[ev->count++] = e;
}

static uint64_t hash_file(const char* sd_path) {
    char p[8192];
    uint64_t h = ROMFS_FNV_INIT;
    if (!host_path(sd_path, p, sizeof(p)))
        return 0;
    FILE* f = fopen(p, "rb");
    if (!f)
        return 0;
    static uint8_t buf[65536];
    size_t got;
    while ((got = fread(buf, 1, sizeof(buf), f)) > 0)
        h = romfsFnv1a64(h, buf, got);
    fclose(f);
    return h;
}

static void flatten(MDir* d, const char* path, EntryVec* ev) {
    for (uint32_t i = 0; i < d->nfiles; i++) {
        MFile* f = d->files[i];
        char* p = (char*)xcalloc(strlen(path) + strlen(f->name) + 2, 1);
        sprintf(p, "%s/%s", path, f->name);
        push_entry(ev, (FixtureEntry){ .path = p, .is_dir = false, .layer = f->layer,
                                       .sd_path = xstrdup(f->sd_path), .size = f->size,
                                       .fnv = hash_file(f->sd_path) });
        free_file(f);
    }
    for (uint32_t i = 0; i < d->ndirs; i++) {
        MDir* c = d->dirs[i];
        char* p = (char*)xcalloc(strlen(path) + strlen(c->name) + 2, 1);
        sprintf(p, "%s/%s", path, c->name);
        push_entry(ev, (FixtureEntry){ .path = p, .is_dir = true });
        flatten(c, p, ev);
        free(c->name);
        free(c);
    }
    free(d->files);
    free(d->dirs);
}

bool fixturesModel(const char* root, const char* base, const char* const* overlays, int n, FixtureModel* out) {
    memset(out, 0, sizeof(*out));
    snprintf(g_root, sizeof(g_root), "%s", root);
    if (!base || !base[0] || !sd_is_dir(base))
        return false;
    MDir top = {};
    walk(&top, base, 0, false, 0);
    for (int i = 0; i < n; i++) {
        const char* ov = overlays ? overlays[i] : NULL;
        if (ov && ov[0] && sd_is_dir(ov))
            walk(&top, ov, 0, true, i + 1);
    }
    EntryVec ev = {};
    flatten(&top, "", &ev);
    out->v = ev.v;
    out->count = ev.count;
    return true;
}

char* fixturesListing(const FixtureModel* m) {
    RomfsListing l = {};
    for (uint32_t i = 0; i < m->count; i++)
        romfsListingAdd(&l, m->v[i].is_dir, m->v[i].path, m->v[i].size, m->v[i].fnv);
    return romfsListingJoin(&l);
}

void fixturesModelFree(FixtureModel* m) {
    for (uint32_t i = 0; i < m->count; i++) {
        free(m->v[i].path);
        free(m->v[i].sd_path);
    }
    free(m->v);
    memset(m, 0, sizeof(*m));
}

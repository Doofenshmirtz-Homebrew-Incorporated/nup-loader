// SPDX-License-Identifier: MIT
#include "romfs_check.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NO_ENTRY 0xFFFFFFFFu
#define HDR_SIZE 0x50u
#define DIR_HDR  0x18u
#define FILE_HDR 0x20u
#define MAX_NAME 0x300u
#define READ_CHUNK (256u * 1024u)

uint64_t romfsFnv1a64(uint64_t h, const void* data, size_t len) {
    const uint8_t* p = (const uint8_t*)data;
    for (size_t i = 0; i < len; i++) {
        h ^= p[i];
        h *= 0x100000001b3ull;
    }
    return h;
}

static void* xmalloc(size_t n) {
    void* p = malloc(n ? n : 1);
    if (!p) {
        fprintf(stderr, "romfs_check: out of memory\n");
        abort();
    }
    return p;
}

void romfsListingAdd(RomfsListing* l, bool is_dir, const char* path, uint64_t size, uint64_t fnv) {
    const size_t plen = strlen(path);
    char* esc = (char*)xmalloc(plen * 4 + 1);
    size_t e = 0;
    for (size_t i = 0; i < plen; i++) {
        const unsigned char c = (unsigned char)path[i];
        if (c <= 0x20 || c == '\\' || c == 0x7f)
            e += (size_t)snprintf(esc + e, 5, "\\x%02x", c);
        else
            esc[e++] = (char)c;
    }
    esc[e] = '\0';
    const size_t cap = e + 64;
    char* line = (char*)xmalloc(cap);
    if (is_dir)
        snprintf(line, cap, "D %s", esc[0] ? esc : "/");
    else
        snprintf(line, cap, "F %s %llu %016llx", esc, (unsigned long long)size, (unsigned long long)fnv);
    free(esc);
    if (l->count == l->cap) {
        l->cap = l->cap ? l->cap * 2 : 256;
        char** nl = (char**)realloc(l->lines, (size_t)l->cap * sizeof(char*));
        if (!nl)
            abort();
        l->lines = nl;
    }
    l->lines[l->count++] = line;
}

static int cmp_line(const void* a, const void* b) {
    return strcmp(*(char* const*)a, *(char* const*)b);
}

char* romfsListingJoin(RomfsListing* l) {
    if (l->count > 1)
        qsort(l->lines, l->count, sizeof(char*), cmp_line);
    size_t total = 1;
    for (uint32_t i = 0; i < l->count; i++)
        total += strlen(l->lines[i]) + 1;
    char* out = (char*)xmalloc(total);
    size_t pos = 0;
    for (uint32_t i = 0; i < l->count; i++) {
        const size_t n = strlen(l->lines[i]);
        memcpy(out + pos, l->lines[i], n);
        out[pos + n] = '\n';
        pos += n + 1;
        free(l->lines[i]);
    }
    out[pos] = '\0';
    free(l->lines);
    memset(l, 0, sizeof(*l));
    return out;
}

static void problem(RomfsCheckStats* st, const char* fmt, ...) __attribute__((format(printf, 2, 3)));
static void problem(RomfsCheckStats* st, const char* fmt, ...) {
    if (++st->problems > 25)
        return;
    va_list ap;
    va_start(ap, fmt);
    fputs("romfs_check: ", stderr);
    vfprintf(stderr, fmt, ap);
    fputc('\n', stderr);
    va_end(ap);
}

static bool rd(VfsRomfs* r, uint64_t off, void* dst, uint64_t size, RomfsCheckStats* st, const char* what) {
    uint64_t got = 0;
    const Result rc = vfsRomfsRead(r, off, dst, size, &got);
    if (R_FAILED(rc) || got != size) {
        problem(st, "%s: read 0x%llx+0x%llx gave rc=0x%x got=0x%llx", what, (unsigned long long)off,
                (unsigned long long)size, rc, (unsigned long long)got);
        return false;
    }
    return true;
}

static uint32_t le32(const uint8_t* p) {
    uint32_t v;
    memcpy(&v, p, 4);
    return v;
}

static uint64_t le64(const uint8_t* p) {
    uint64_t v;
    memcpy(&v, p, 8);
    return v;
}

static uint32_t align4(uint32_t v) { return (v + 3u) & ~3u; }

// The RomFS path hash, written out again here rather than shared with the builder.
static uint32_t path_hash(uint32_t parent, const uint8_t* name, uint32_t len) {
    uint32_t h = parent ^ 123456789u;
    for (uint32_t i = 0; i < len; i++) {
        h = (h >> 5) | (h << 27);
        h ^= name[i];
    }
    return h;
}

typedef struct {
    uint8_t* dhash;
    uint8_t* dtab;
    uint8_t* fhash;
    uint8_t* ftab;
    uint64_t dhash_sz, dtab_sz, fhash_sz, ftab_sz;
} Tables;

typedef struct {
    uint32_t parent, sibling, child, file, hash_next, name_len;
    const uint8_t* name;
} DirEnt;

typedef struct {
    uint32_t parent, sibling, hash_next, name_len;
    uint64_t data_off, size;
    const uint8_t* name;
} FileEnt;

static bool get_dir(const Tables* t, uint32_t off, DirEnt* d) {
    if ((off & 3u) || (uint64_t)off + DIR_HDR > t->dtab_sz)
        return false;
    const uint8_t* p = t->dtab + off;
    d->parent = le32(p);
    d->sibling = le32(p + 0x04);
    d->child = le32(p + 0x08);
    d->file = le32(p + 0x0C);
    d->hash_next = le32(p + 0x10);
    d->name_len = le32(p + 0x14);
    d->name = p + DIR_HDR;
    return d->name_len <= MAX_NAME && (uint64_t)off + DIR_HDR + d->name_len <= t->dtab_sz;
}

static bool get_file(const Tables* t, uint32_t off, FileEnt* f) {
    if ((off & 3u) || (uint64_t)off + FILE_HDR > t->ftab_sz)
        return false;
    const uint8_t* p = t->ftab + off;
    f->parent = le32(p);
    f->sibling = le32(p + 0x04);
    f->data_off = le64(p + 0x08);
    f->size = le64(p + 0x10);
    f->hash_next = le32(p + 0x18);
    f->name_len = le32(p + 0x1C);
    f->name = p + FILE_HDR;
    return f->name_len <= MAX_NAME && (uint64_t)off + FILE_HDR + f->name_len <= t->ftab_sz;
}

typedef struct {
    bool is_dir;
    uint32_t off;
    char* path;
    uint64_t data_off;
    uint64_t size;
    uint64_t fnv;
} Ent;

typedef struct {
    Ent* v;
    uint32_t count;
    uint32_t cap;
} EntList;

static void ent_push(EntList* l, Ent e) {
    if (l->count == l->cap) {
        l->cap = l->cap ? l->cap * 2 : 1024;
        Ent* nv = (Ent*)realloc(l->v, (size_t)l->cap * sizeof(Ent));
        if (!nv)
            abort();
        l->v = nv;
    }
    l->v[l->count++] = e;
}

static char* join_path(const char* parent, const uint8_t* name, uint32_t len) {
    const size_t plen = strlen(parent);
    char* p = (char*)xmalloc(plen + 1 + len + 1);
    memcpy(p, parent, plen);
    p[plen] = '/';
    memcpy(p + plen + 1, name, len);
    p[plen + 1 + len] = '\0';
    return p;
}

// Resolves path one component at a time through the hash buckets, as the SDK does. Returns the
// table offset of the entry, or NO_ENTRY.
static uint32_t lookup(const Tables* t, const char* path, bool want_dir) {
    const uint32_t dbuckets = (uint32_t)(t->dhash_sz / 4u);
    const uint32_t fbuckets = (uint32_t)(t->fhash_sz / 4u);
    const uint64_t dir_guard = t->dtab_sz / DIR_HDR + 1u;
    const uint64_t file_guard = t->ftab_sz / FILE_HDR + 1u;
    uint32_t cur = 0;
    const char* p = path;
    while (*p == '/')
        p++;
    if (!*p)
        return want_dir ? 0u : NO_ENTRY;
    for (;;) {
        const char* slash = strchr(p, '/');
        const uint32_t len = (uint32_t)(slash ? (size_t)(slash - p) : strlen(p));
        const bool last = !slash;
        const bool in_files = last && !want_dir;
        const uint32_t h = path_hash(cur, (const uint8_t*)p, len) % (in_files ? fbuckets : dbuckets);
        uint32_t x = le32((in_files ? t->fhash : t->dhash) + 4u * h);
        uint64_t steps = 0;
        while (x != NO_ENTRY) {
            if (++steps > (in_files ? file_guard : dir_guard))
                return NO_ENTRY;
            if (in_files) {
                FileEnt f;
                if (!get_file(t, x, &f))
                    return NO_ENTRY;
                if (f.parent == cur && f.name_len == len && memcmp(f.name, p, len) == 0)
                    break;
                x = f.hash_next;
            } else {
                DirEnt d;
                if (!get_dir(t, x, &d))
                    return NO_ENTRY;
                if (d.parent == cur && d.name_len == len && memcmp(d.name, p, len) == 0)
                    break;
                x = d.hash_next;
            }
        }
        if (x == NO_ENTRY || last)
            return x;
        cur = x;
        p = slash + 1;
    }
}

static bool region_ok(uint64_t off, uint64_t size, uint64_t limit) {
    return off >= HDR_SIZE && off <= limit && size <= limit - off;
}

static int cmp_table_off(const void* a, const void* b) {
    const Ent* x = *(const Ent* const*)a;
    const Ent* y = *(const Ent* const*)b;
    return (x->off > y->off) - (x->off < y->off);
}

char* romfsCheck(VfsRomfs* r, uint32_t flags, RomfsCheckFileFn fn, void* ctx, RomfsCheckStats* st) {
    memset(st, 0, sizeof(*st));
    RomfsListing listing = {};
    Tables t = {};
    EntList ents = {};
    uint8_t* dvis = NULL;
    uint8_t* fvis = NULL;

    const uint64_t total = vfsRomfsSize(r);
    uint8_t hb[HDR_SIZE];
    if (total < HDR_SIZE || !rd(r, 0, hb, HDR_SIZE, st, "header")) {
        problem(st, "image of 0x%llx bytes has no header", (unsigned long long)total);
        return romfsListingJoin(&listing);
    }
    uint64_t h[10];
    for (int i = 0; i < 10; i++)
        h[i] = le64(hb + 8 * i);
    const uint64_t data_off = h[9];
    if (h[0] != HDR_SIZE)
        problem(st, "header_size 0x%llx", (unsigned long long)h[0]);
    if (data_off > total)
        problem(st, "file_data_off 0x%llx past the image (0x%llx)", (unsigned long long)data_off,
                (unsigned long long)total);
    const char* names[4] = { "dir hash", "dir table", "file hash", "file table" };
    for (int i = 0; i < 4; i++) {
        if (!region_ok(h[1 + 2 * i], h[2 + 2 * i], data_off))
            problem(st, "%s 0x%llx+0x%llx outside the metadata", names[i],
                    (unsigned long long)h[1 + 2 * i], (unsigned long long)h[2 + 2 * i]);
    }
    if (h[2] < 4 || (h[2] & 3u) || h[6] < 4 || (h[6] & 3u) || h[4] < DIR_HDR ||
        h[4] > 0xFFFFFFFFull || h[8] > 0xFFFFFFFFull)
        problem(st, "table sizes dir_hash=0x%llx dir=0x%llx file_hash=0x%llx file=0x%llx",
                (unsigned long long)h[2], (unsigned long long)h[4], (unsigned long long)h[6],
                (unsigned long long)h[8]);
    if (st->problems)
        return romfsListingJoin(&listing);

    t.dhash_sz = h[2];
    t.dtab_sz = h[4];
    t.fhash_sz = h[6];
    t.ftab_sz = h[8];
    t.dhash = (uint8_t*)xmalloc(t.dhash_sz);
    t.dtab = (uint8_t*)xmalloc(t.dtab_sz);
    t.fhash = (uint8_t*)xmalloc(t.fhash_sz);
    t.ftab = (uint8_t*)xmalloc(t.ftab_sz);
    if (!rd(r, h[1], t.dhash, t.dhash_sz, st, "dir hash") || !rd(r, h[3], t.dtab, t.dtab_sz, st, "dir table") ||
        !rd(r, h[5], t.fhash, t.fhash_sz, st, "file hash") || !rd(r, h[7], t.ftab, t.ftab_sz, st, "file table"))
        goto out;

    dvis = (uint8_t*)calloc(t.dtab_sz / 4u + 1u, 1);
    fvis = (uint8_t*)calloc(t.ftab_sz / 4u + 1u, 1);
    if (!dvis || !fvis)
        abort();

    DirEnt root;
    if (!get_dir(&t, 0, &root)) {
        problem(st, "no root directory entry");
        goto out;
    }
    if (root.parent != 0 || root.name_len != 0 || root.sibling != NO_ENTRY)
        problem(st, "root entry parent=0x%x name_len=%u sibling=0x%x", root.parent, root.name_len, root.sibling);
    dvis[0] = 1;
    st->dirs = 1;
    uint64_t dir_bytes = DIR_HDR + align4(root.name_len);
    uint64_t file_tab_bytes = 0;

    // Depth-first from the root. Every entry is visited at most once, so a cycle or a shared
    // child shows up as a problem instead of a hang.
    typedef struct {
        uint32_t off;
        uint32_t ent;  // index in ents of this dir, NO_ENTRY for the root
    } Work;
    uint32_t sp = 0, scap = 256;
    Work* stack = (Work*)xmalloc(scap * sizeof(Work));
    stack[sp++] = (Work){ 0, NO_ENTRY };
    while (sp) {
        const Work w = stack[--sp];
        DirEnt d;
        get_dir(&t, w.off, &d);
        const char* dpath = w.ent == NO_ENTRY ? "" : ents.v[w.ent].path;
        for (uint32_t c = d.child; c != NO_ENTRY;) {
            DirEnt cd;
            if (!get_dir(&t, c, &cd) || dvis[c / 4u]) {
                problem(st, "dir '%s': child 0x%x is out of range or already visited", dpath, c);
                break;
            }
            dvis[c / 4u] = 1;
            st->dirs++;
            dir_bytes += DIR_HDR + align4(cd.name_len);
            char* cpath = join_path(dpath, cd.name, cd.name_len);
            if (cd.parent != w.off)
                problem(st, "dir '%s': parent 0x%x, listed under 0x%x", cpath, cd.parent, w.off);
            ent_push(&ents, (Ent){ .is_dir = true, .off = c, .path = cpath });
            if (sp == scap) {
                scap *= 2;
                Work* ns = (Work*)realloc(stack, scap * sizeof(Work));
                if (!ns)
                    abort();
                stack = ns;
            }
            stack[sp++] = (Work){ c, ents.count - 1u };
            c = cd.sibling;
        }
        for (uint32_t f = d.file; f != NO_ENTRY;) {
            FileEnt fe;
            if (!get_file(&t, f, &fe) || fvis[f / 4u]) {
                problem(st, "dir '%s': file 0x%x is out of range or already visited", dpath, f);
                break;
            }
            fvis[f / 4u] = 1;
            st->files++;
            file_tab_bytes += FILE_HDR + align4(fe.name_len);
            char* fpath = join_path(dpath, fe.name, fe.name_len);
            if (fe.parent != w.off)
                problem(st, "file '%s': parent 0x%x, listed under 0x%x", fpath, fe.parent, w.off);
            if (fe.data_off > total - data_off || fe.size > total - data_off - fe.data_off)
                problem(st, "file '%s': data 0x%llx+0x%llx past the image", fpath,
                        (unsigned long long)fe.data_off, (unsigned long long)fe.size);
            ent_push(&ents, (Ent){ .is_dir = false, .off = f, .path = fpath,
                                   .data_off = fe.data_off, .size = fe.size });
            f = fe.sibling;
        }
    }
    free(stack);
    if (dir_bytes != t.dtab_sz)
        problem(st, "dir table: %llu of %llu bytes reachable", (unsigned long long)dir_bytes,
                (unsigned long long)t.dtab_sz);
    if (file_tab_bytes != t.ftab_sz)
        problem(st, "file table: %llu of %llu bytes reachable", (unsigned long long)file_tab_bytes,
                (unsigned long long)t.ftab_sz);

    for (uint32_t i = 0; i < ents.count; i++) {
        const uint32_t found = lookup(&t, ents.v[i].path, ents.v[i].is_dir);
        if (found != ents.v[i].off)
            problem(st, "lookup '%s' found 0x%x, entry is at 0x%x", ents.v[i].path, found, ents.v[i].off);
    }

    if (!(flags & ROMFS_CHECK_NO_DATA)) {
        uint8_t* buf = (uint8_t*)xmalloc(READ_CHUNK);
        for (uint32_t i = 0; i < ents.count; i++) {
            Ent* e = &ents.v[i];
            if (e->is_dir || e->data_off > total - data_off || e->size > total - data_off - e->data_off)
                continue;
            uint64_t hv = ROMFS_FNV_INIT, done = 0;
            while (done < e->size) {
                // An odd first chunk makes every later read start mid-span, as SDK reads do.
                uint64_t n = done == 0 ? 4093u : READ_CHUNK;
                if (n > e->size - done)
                    n = e->size - done;
                if (!rd(r, data_off + e->data_off + done, buf, n, st, e->path))
                    break;
                hv = romfsFnv1a64(hv, buf, (size_t)n);
                done += n;
            }
            e->fnv = hv;
            st->file_bytes += done;
        }
        free(buf);
    }

    if (fn) {
        Ent** files = (Ent**)xmalloc((size_t)st->files * sizeof(Ent*));
        uint32_t n = 0;
        for (uint32_t i = 0; i < ents.count; i++) {
            if (!ents.v[i].is_dir)
                files[n++] = &ents.v[i];
        }
        qsort(files, n, sizeof(Ent*), cmp_table_off);
        for (uint32_t i = 0; i < n; i++)
            fn(ctx, files[i]->path, files[i]->off, files[i]->data_off, files[i]->size);
        free(files);
    }

    for (uint32_t i = 0; i < ents.count; i++)
        romfsListingAdd(&listing, ents.v[i].is_dir, ents.v[i].path, ents.v[i].size, ents.v[i].fnv);

out:
    for (uint32_t i = 0; i < ents.count; i++)
        free(ents.v[i].path);
    free(ents.v);
    free(dvis);
    free(fvis);
    free(t.dhash);
    free(t.dtab);
    free(t.fhash);
    free(t.ftab);
    return romfsListingJoin(&listing);
}

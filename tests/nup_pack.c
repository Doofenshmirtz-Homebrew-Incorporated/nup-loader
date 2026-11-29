// SPDX-License-Identifier: MIT
#define _POSIX_C_SOURCE 200809L
#include "nup_pack.h"
#include "sha256_host.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define NO_DIR 0xFFFFFFFFu
#define BLOCK (64u * 1024u)

typedef struct {
    char* name;
    bool is_dir;
    uint32_t index;
} PChild;

typedef struct {
    char* name;
    PChild* kids;
    uint32_t nkids, ckids;
    uint32_t first_child;
    uint32_t name_off;
} PDir;

typedef struct {
    char* name;
    char* host_path;          // or blob
    const NupPackBlob* blob;
    uint64_t toc_size;        // the TOC's size field
    uint64_t stored;          // bytes in the archive
    uint8_t codec;
    uint64_t extent;
    uint32_t name_off;
} PFile;

typedef struct {
    PDir* dirs;
    uint32_t ndirs, cdirs;
    PFile* files;
    uint32_t nfiles, cfiles;
    bool failed;
} Plan;

static char* xstrdup(const char* s) {
    char* p = strdup(s);
    if (!p)
        abort();
    return p;
}

static void* grow(void* p, uint32_t* cap, uint32_t need, size_t elem) {
    if (need <= *cap)
        return p;
    uint32_t n = *cap ? *cap * 2u : 16u;
    while (n < need)
        n *= 2u;
    void* q = realloc(p, (size_t)n * elem);
    if (!q)
        abort();
    *cap = n;
    return q;
}

static uint32_t add_dir(Plan* p, const char* name) {
    p->dirs = (PDir*)grow(p->dirs, &p->cdirs, p->ndirs + 1u, sizeof(PDir));
    memset(&p->dirs[p->ndirs], 0, sizeof(PDir));
    p->dirs[p->ndirs].name = xstrdup(name);
    return p->ndirs++;
}

static uint32_t add_file(Plan* p, const char* name) {
    p->files = (PFile*)grow(p->files, &p->cfiles, p->nfiles + 1u, sizeof(PFile));
    memset(&p->files[p->nfiles], 0, sizeof(PFile));
    p->files[p->nfiles].name = xstrdup(name);
    return p->nfiles++;
}

static void add_child(Plan* p, uint32_t dir, bool is_dir, uint32_t index, const char* name) {
    PDir* d = &p->dirs[dir];
    d->kids = (PChild*)grow(d->kids, &d->ckids, d->nkids + 1u, sizeof(PChild));
    d->kids[d->nkids++] = (PChild){ xstrdup(name), is_dir, index };
}

static int cmp_child(const void* a, const void* b) {
    return strcmp(((const PChild*)a)->name, ((const PChild*)b)->name);
}

static int cmp_str(const void* a, const void* b) {
    return strcmp(*(char* const*)a, *(char* const*)b);
}

// Pre-order, as KaiDump's scan_directory numbers them; entries are taken in name order so the
// numbering is the same on every host.
static uint32_t scan_host(Plan* p, const char* host, const char* name) {
    const uint32_t di = add_dir(p, name);
    DIR* dir = opendir(host);
    if (!dir) {
        fprintf(stderr, "nup_pack: cannot open %s: %s\n", host, strerror(errno));
        p->failed = true;
        return di;
    }
    char** names = NULL;
    uint32_t n = 0, cap = 0;
    struct dirent* de;
    while ((de = readdir(dir)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
            continue;
        names = (char**)grow(names, &cap, n + 1u, sizeof(char*));
        names[n++] = xstrdup(de->d_name);
    }
    closedir(dir);
    if (n > 1)
        qsort(names, n, sizeof(char*), cmp_str);
    for (uint32_t i = 0; i < n && !p->failed; i++) {
        const size_t len = strlen(host) + strlen(names[i]) + 2;
        char* child = (char*)malloc(len);
        if (!child)
            abort();
        snprintf(child, len, "%s/%s", host, names[i]);
        struct stat st;
        if (stat(child, &st) != 0) {
            fprintf(stderr, "nup_pack: cannot stat %s\n", child);
            p->failed = true;
        } else if (S_ISDIR(st.st_mode)) {
            const uint32_t ci = scan_host(p, child, names[i]);
            add_child(p, di, true, ci, names[i]);
        } else if (S_ISREG(st.st_mode)) {
            const uint32_t fi = add_file(p, names[i]);
            p->files[fi].host_path = xstrdup(child);
            p->files[fi].toc_size = (uint64_t)st.st_size;
            p->files[fi].stored = (uint64_t)st.st_size;
            add_child(p, di, false, fi, names[i]);
        }
        free(child);
    }
    for (uint32_t i = 0; i < n; i++)
        free(names[i]);
    free(names);
    if (p->dirs[di].nkids > 1)
        qsort(p->dirs[di].kids, p->dirs[di].nkids, sizeof(PChild), cmp_child);
    return di;
}

static void wr32(uint8_t* b, uint64_t off, uint32_t v) { memcpy(b + off, &v, 4); }
static void wr64(uint8_t* b, uint64_t off, uint64_t v) { memcpy(b + off, &v, 8); }
static uint64_t align16(uint64_t v) { return (v + 15u) & ~15ull; }

static bool pwrite_all(int fd, const void* p, size_t n, uint64_t off) {
    const uint8_t* b = (const uint8_t*)p;
    while (n) {
        const ssize_t w = pwrite(fd, b, n, (off_t)off);
        if (w <= 0) {
            if (w < 0 && errno == EINTR)
                continue;
            return false;
        }
        b += w;
        n -= (size_t)w;
        off += (uint64_t)w;
    }
    return true;
}

static bool all_zero(const uint8_t* b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (b[i])
            return false;
    }
    return true;
}

static bool copy_host(int out, const char* host, uint64_t at, uint64_t size) {
    const int in = open(host, O_RDONLY);
    if (in < 0)
        return false;
    static uint8_t buf[BLOCK];
    uint64_t done = 0;
    bool ok = true;
    while (ok && done < size) {
        const size_t want = size - done < BLOCK ? (size_t)(size - done) : BLOCK;
        size_t got = 0;
        while (got < want) {
            const ssize_t r = pread(in, buf + got, want - got, (off_t)(done + got));
            if (r <= 0) {
                if (r < 0 && errno == EINTR)
                    continue;
                ok = false;
                break;
            }
            got += (size_t)r;
        }
        if (ok && !all_zero(buf, want))
            ok = pwrite_all(out, buf, want, at + done);
        done += want;
    }
    close(in);
    return ok;
}

static void free_plan(Plan* p) {
    for (uint32_t i = 0; i < p->ndirs; i++) {
        for (uint32_t k = 0; k < p->dirs[i].nkids; k++)
            free(p->dirs[i].kids[k].name);
        free(p->dirs[i].kids);
        free(p->dirs[i].name);
    }
    for (uint32_t i = 0; i < p->nfiles; i++) {
        free(p->files[i].name);
        free(p->files[i].host_path);
    }
    free(p->dirs);
    free(p->files);
}

bool nupPackWrite(const char* out_path, const NupPackPart* parts, uint32_t part_count, NupPackInfo* info) {
    Plan p = {};
    uint32_t* roots = (uint32_t*)calloc(part_count ? part_count : 1u, sizeof(uint32_t));
    uint32_t* exefs = (uint32_t*)calloc(part_count ? part_count : 1u, sizeof(uint32_t));
    uint32_t* romfs = (uint32_t*)calloc(part_count ? part_count : 1u, sizeof(uint32_t));
    if (!roots || !exefs || !romfs)
        abort();
    for (uint32_t pi = 0; pi < part_count && !p.failed; pi++) {
        const NupPackPart* pt = &parts[pi];
        roots[pi] = add_dir(&p, "");
        exefs[pi] = romfs[pi] = NO_DIR;
        if (pt->exefs) {
            exefs[pi] = add_dir(&p, "exefs");
            for (uint32_t i = 0; i < pt->exefs_count; i++) {
                const NupPackBlob* bl = &pt->exefs[i];
                const uint32_t fi = add_file(&p, bl->name);
                p.files[fi].blob = bl;
                p.files[fi].stored = bl->size;
                p.files[fi].codec = bl->codec;
                p.files[fi].toc_size = bl->codec ? bl->toc_size : bl->size;
                add_child(&p, exefs[pi], false, fi, bl->name);
            }
            if (p.dirs[exefs[pi]].nkids > 1)
                qsort(p.dirs[exefs[pi]].kids, p.dirs[exefs[pi]].nkids, sizeof(PChild), cmp_child);
            add_child(&p, roots[pi], true, exefs[pi], "exefs");
        }
        if (pt->romfs_host_dir) {
            romfs[pi] = scan_host(&p, pt->romfs_host_dir, "romfs");
            add_child(&p, roots[pi], true, romfs[pi], "romfs");
        }
        if (p.dirs[roots[pi]].nkids > 1)
            qsort(p.dirs[roots[pi]].kids, p.dirs[roots[pi]].nkids, sizeof(PChild), cmp_child);
    }
    if (p.failed) {
        free_plan(&p);
        free(roots);
        free(exefs);
        free(romfs);
        return false;
    }

    uint64_t nchildren = 0, strings = 0;
    for (uint32_t i = 0; i < p.ndirs; i++) {
        p.dirs[i].first_child = (uint32_t)nchildren;
        p.dirs[i].name_off = (uint32_t)strings;
        nchildren += p.dirs[i].nkids;
        strings += strlen(p.dirs[i].name);
    }
    for (uint32_t i = 0; i < p.nfiles; i++) {
        p.files[i].name_off = (uint32_t)strings;
        strings += strlen(p.files[i].name);
    }
    const uint64_t parts_at = 0x30;
    const uint64_t dirs_at = parts_at + (uint64_t)part_count * 0x40u;
    const uint64_t files_at = dirs_at + (uint64_t)p.ndirs * 0x18u;
    const uint64_t children_at = files_at + (uint64_t)p.nfiles * 0x50u;
    const uint64_t strings_at = children_at + nchildren * 4u;
    const uint64_t toc_size = strings_at + strings;
    const uint64_t blob_off = align16(0x80u + toc_size);

    uint64_t pos = blob_off;
    for (uint32_t i = 0; i < p.nfiles; i++) {
        if (p.files[i].stored)
            pos = align16(pos);
        p.files[i].extent = pos;
        pos += p.files[i].stored;
    }
    uint64_t* meta_at = (uint64_t*)calloc(part_count ? part_count : 1u, sizeof(uint64_t));
    if (!meta_at)
        abort();
    for (uint32_t pi = 0; pi < part_count; pi++) {
        if (parts[pi].meta && parts[pi].meta_size) {
            pos = align16(pos);
            meta_at[pi] = pos;
            pos += parts[pi].meta_size;
        }
    }
    const uint64_t archive_size = pos;

    uint8_t* prefix = (uint8_t*)calloc(1, (size_t)(0x80u + toc_size));
    if (!prefix)
        abort();
    uint8_t* toc = prefix + 0x80;
    memcpy(toc, "TOC\x01", 4);
    wr32(toc, 0x04, part_count);
    wr64(toc, 0x08, p.ndirs);
    wr64(toc, 0x10, p.nfiles);
    wr64(toc, 0x18, strings_at);
    wr64(toc, 0x20, strings);
    for (uint32_t pi = 0; pi < part_count; pi++) {
        const uint64_t o = parts_at + (uint64_t)pi * 0x40u;
        wr64(toc, o + 0x00, parts[pi].title_id);
        wr32(toc, o + 0x08, roots[pi]);
        wr32(toc, o + 0x0C, exefs[pi]);
        wr32(toc, o + 0x10, romfs[pi]);
        wr32(toc, o + 0x14, parts[pi].version);
        toc[o + 0x18] = parts[pi].kind;
        toc[o + 0x19] = parts[pi].flags;
        wr64(toc, o + 0x20, meta_at[pi]);
        wr32(toc, o + 0x28, meta_at[pi] ? parts[pi].meta_size : 0u);
    }
    uint64_t ci = 0;
    for (uint32_t i = 0; i < p.ndirs; i++) {
        const PDir* d = &p.dirs[i];
        const uint64_t o = dirs_at + (uint64_t)i * 0x18u;
        wr32(toc, o + 0x00, d->name_off);
        wr32(toc, o + 0x04, (uint32_t)strlen(d->name));
        wr32(toc, o + 0x08, d->first_child);
        wr32(toc, o + 0x0C, d->nkids);
        memcpy(toc + strings_at + d->name_off, d->name, strlen(d->name));
        for (uint32_t k = 0; k < d->nkids; k++)
            wr32(toc, children_at + 4u * ci++, d->kids[k].is_dir ? d->kids[k].index : p.ndirs + d->kids[k].index);
    }
    for (uint32_t i = 0; i < p.nfiles; i++) {
        const PFile* f = &p.files[i];
        const uint64_t o = files_at + (uint64_t)i * 0x50u;
        wr32(toc, o + 0x00, f->name_off);
        wr32(toc, o + 0x04, (uint32_t)strlen(f->name));
        wr64(toc, o + 0x08, f->toc_size);
        wr64(toc, o + 0x10, f->extent);
        wr64(toc, o + 0x18, f->stored);
        toc[o + 0x40] = f->codec;
        memcpy(toc + strings_at + f->name_off, f->name, strlen(f->name));
    }

    memcpy(prefix, "NUP\x01", 4);
    const uint16_t header_size = 0x80, header_version = 1;
    memcpy(prefix + 4, &header_size, 2);
    memcpy(prefix + 6, &header_version, 2);
    wr64(prefix, 0x08, 0x80);
    wr64(prefix, 0x10, toc_size);
    Sha256 s;
    sha256Init(&s);
    sha256Update(&s, toc, (size_t)toc_size);
    sha256Final(&s, prefix + 0x18);
    wr64(prefix, 0x38, blob_off);
    wr64(prefix, 0x40, archive_size);
    wr32(prefix, 0x48, part_count);

    bool ok = false;
    const int fd = open(out_path, O_WRONLY | O_CREAT | O_EXCL, 0644);
    if (fd < 0) {
        fprintf(stderr, "nup_pack: cannot create %s: %s\n", out_path, strerror(errno));
    } else {
        ok = pwrite_all(fd, prefix, (size_t)(0x80u + toc_size), 0);
        for (uint32_t i = 0; i < p.nfiles && ok; i++) {
            const PFile* f = &p.files[i];
            if (f->blob)
                ok = !f->stored || pwrite_all(fd, f->blob->data, (size_t)f->stored, f->extent);
            else if (f->stored)
                ok = copy_host(fd, f->host_path, f->extent, f->stored);
        }
        for (uint32_t pi = 0; pi < part_count && ok; pi++) {
            if (meta_at[pi])
                ok = pwrite_all(fd, parts[pi].meta, parts[pi].meta_size, meta_at[pi]);
        }
        ok = ok && ftruncate(fd, (off_t)archive_size) == 0;
        ok = (close(fd) == 0) && ok;
        if (!ok)
            fprintf(stderr, "nup_pack: writing %s failed\n", out_path);
    }
    if (info) {
        info->toc_off = 0x80;
        info->toc_size = toc_size;
        info->archive_size = archive_size;
        info->dirs = p.ndirs;
        info->files = p.nfiles;
        info->children = (uint32_t)nchildren;
    }
    free(prefix);
    free(meta_at);
    free_plan(&p);
    free(roots);
    free(exefs);
    free(romfs);
    return ok;
}

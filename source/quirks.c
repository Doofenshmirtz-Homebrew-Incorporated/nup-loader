#include "quirks.h"
#include "log.h"
#include "nup.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

NupQuirks g_quirks = {};

static u32 clamp_u32(unsigned long v, u32 lo, u32 hi) {
    if (v < lo) return lo;
    if (v > hi) return hi;
    return (u32)v;
}

static char* trim_ws(char* s) {
    while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n') s++;
    size_t len = strlen(s);
    while (len > 0 && (s[len - 1] == ' ' || s[len - 1] == '\t' ||
                       s[len - 1] == '\r' || s[len - 1] == '\n'))
        s[--len] = '\0';
    return s;
}

void nupQuirksLoad(FsFileSystem* sd, u64 title_id) {
    memset(&g_quirks, 0, sizeof(g_quirks));
    if (!sd || !title_id)
        return;

    char path[128];
    snprintf(path, sizeof(path), "/kaihen/config/quirks/%016llx.ini",
             (unsigned long long)title_id);
    FsFile f = {};
    if (R_FAILED(nupRawFsOpenFile(sd, path, FsOpenMode_Read, &f)))
        return;

    s64 sz = 0;
    if (R_FAILED(fsFileGetSize(&f, &sz)) || sz <= 0) {
        fsFileClose(&f);
        return;
    }
    if (sz > 4095) sz = 4095;
    char buf[4096];
    u64 got = 0;
    const Result rc = fsFileRead(&f, 0, buf, (u64)sz, FsReadOption_None, &got);
    fsFileClose(&f);
    if (R_FAILED(rc) || got == 0)
        return;
    buf[got] = '\0';
    g_quirks.loaded = true;

    char* save = NULL;
    for (char* line = strtok_r(buf, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
        char* p = trim_ws(line);
        if (!*p || *p == '#' || *p == ';')
            continue;
        char* eq = strchr(p, '=');
        if (!eq) continue;
        *eq = '\0';
        const char* key = trim_ws(p);
        const char* val = trim_ws(eq + 1);
        const unsigned long num = strtoul(val, NULL, 0);

        if (strcmp(key, "nv_init_heap") == 0)
            g_quirks.nv_init_heap = (num != 0);
        else if (strcmp(key, "hbl_exc_hook") == 0)
            g_quirks.hbl_exc_hook = (num != 0);
        else if (strcmp(key, "main_stack_mb") == 0)
            g_quirks.main_stack_mb = num ? clamp_u32(num, 1, 4) : 0;
        else if (strcmp(key, "tmem_reserve_mb") == 0)
            g_quirks.tmem_reserve_mb = num ? clamp_u32(num, 1, 32) : 0;
        else if (strcmp(key, "fast_trace_ms") == 0)
            g_quirks.fast_trace_ms = num ? clamp_u32(num, 5, 25) : 0;
    }

    nupLogf("[quirks] loaded %s: nv_init_heap=%d hbl_exc_hook=%d main_stack_mb=%u tmem_reserve_mb=%u fast_trace_ms=%u\n",
            path, g_quirks.nv_init_heap ? 1 : 0, g_quirks.hbl_exc_hook ? 1 : 0,
            g_quirks.main_stack_mb, g_quirks.tmem_reserve_mb, g_quirks.fast_trace_ms);
}

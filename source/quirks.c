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
    const Result orc = nupRawFsOpenFile(sd, path, FsOpenMode_Read, &f);
    if (R_FAILED(orc)) {
        // 0x202 = path not found: the normal case for a title without quirks.
        nupLogf("[quirks] none for %016llx (%s open rc=0x%x)\n",
                (unsigned long long)title_id, path, orc);
        return;
    }

    char buf[4096];
    u64 got = 0;
    const Result rc = nupRawFileRead(&f, 0, buf, sizeof(buf) - 1, &got);
    serviceClose(&f.s);
    if (R_FAILED(rc) || got == 0) {
        nupLogf("[quirks] %s unreadable (rc=0x%x got=%llu), ignored\n",
                path, rc, (unsigned long long)got);
        return;
    }
    buf[got] = '\0';
    g_quirks.loaded = true;

    // A UTF-8 BOM (Notepad and friends) would otherwise glue onto the first key.
    char* text = (got >= 3 && memcmp(buf, "\xEF\xBB\xBF", 3) == 0) ? buf + 3 : buf;
    char* save = NULL;
    for (char* line = strtok_r(text, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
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
            g_quirks.main_stack_mb = num ? clamp_u32(num, 1, 16) : 0;
        else if (strcmp(key, "tmem_reserve_mb") == 0)
            g_quirks.tmem_reserve_mb = num ? clamp_u32(num, 1, 32) : 0;
        else if (strcmp(key, "fast_trace_ms") == 0)
            g_quirks.fast_trace_ms = num ? clamp_u32(num, 5, 25) : 0;
        else if (strcmp(key, "dump_compat") == 0)
            g_quirks.dump_compat = (num != 0);
        else if (strcmp(key, "core_ctor") == 0) {
            g_quirks.core_ctor_set = true;
            g_quirks.core_ctor = (u32)num;
        } else if (strcmp(key, "crumb_fast_from_ms") == 0)
            g_quirks.crumb_fast_from_ms = (u32)num;
        else if (strcmp(key, "crumb_fast_to_ms") == 0)
            g_quirks.crumb_fast_to_ms = (u32)num;
        else if (strcmp(key, "test_fault") == 0)
            g_quirks.test_fault = (num != 0);
        else
            nupLogf("[quirks] %s: unknown key '%s' ignored\n", path, key);
    }

    nupLogf("[quirks] loaded %s: nv_init_heap=%d hbl_exc_hook=%d main_stack_mb=%u tmem_reserve_mb=%u fast_trace_ms=%u dump_compat=%d test_fault=%d core_ctor=%d crumb_fast=%u-%ums\n",
            path, g_quirks.nv_init_heap ? 1 : 0, g_quirks.hbl_exc_hook ? 1 : 0,
            g_quirks.main_stack_mb, g_quirks.tmem_reserve_mb, g_quirks.fast_trace_ms,
            g_quirks.dump_compat ? 1 : 0, g_quirks.test_fault ? 1 : 0,
            g_quirks.core_ctor_set ? (int)g_quirks.core_ctor : -1,
            g_quirks.crumb_fast_from_ms, g_quirks.crumb_fast_to_ms);
}

// SPDX-License-Identifier: MIT
// source/log.c for host tests: what the code under test logs is kept in memory, so a test can
// compare the exact lines (hostLogText). Set HOST_LOG_ECHO=1 to also see them on stderr.
#include "host_fs_shim.h"
#include "log.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>

static char* g_text;
static size_t g_len;
static size_t g_cap;

static void append_v(const char* fmt, va_list ap) {
    va_list ap2;
    va_copy(ap2, ap);
    const int n = vsnprintf(NULL, 0, fmt, ap2);
    va_end(ap2);
    if (n <= 0)
        return;
    if (g_len + (size_t)n + 1 > g_cap) {
        size_t ncap = g_cap ? g_cap : 4096;
        while (ncap < g_len + (size_t)n + 1)
            ncap *= 2;
        char* nb = (char*)realloc(g_text, ncap);
        if (!nb)
            abort();
        g_text = nb;
        g_cap = ncap;
    }
    vsnprintf(g_text + g_len, g_cap - g_len, fmt, ap);
    if (getenv("HOST_LOG_ECHO"))
        fputs(g_text + g_len, stderr);
    g_len += (size_t)n;
}

void nupLogInit(FsFileSystem* sd, const char* path) {
    (void)sd;
    (void)path;
}

void nupLogSetPersistentHandle(bool keep_open) { (void)keep_open; }

void nupLogf(const char* fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    append_v(fmt, ap);
    va_end(ap);
}

void nupLogBufferedf(const char* fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    append_v(fmt, ap);
    va_end(ap);
}

void nupLogFlush(void) {}
void nupLogClose(void) {}

const char* hostLogText(void) { return g_text ? g_text : ""; }

void hostLogReset(void) {
    g_len = 0;
    if (g_text)
        g_text[0] = '\0';
}

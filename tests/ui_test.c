// SPDX-License-Identifier: MIT
// Host tests for source/ui.c (run with tests/run_ui_test.sh): the menu scan, the autolaunch.txt
// and argv parsers, and the menu, on SD trees with RAW folders and .nup archives.
//   ui_test --gen <dir>       create <dir>/raw (RAW folders only, long names among them),
//                             <dir>/empty (no games) and <dir>/mixed (the RAW folders, plus .nup
//                             archives, a broken one and look-alikes)
//   ui_test --ab-raw <sd>     A/B golden: print everything the RAW calls return, the fsp-srv
//   ui_test --ab-mixed <sd>   calls they make included. Built against the A/B base's ui.c (c7bdee6
//                             unless AB_BASE says otherwise) and today's, the output must be the
//                             same; --ab-mixed leaves out the scan's calls and today's .nup
//                             entries, which the base skips
//   ui_test --ab-menu <sd>    A/B of the menu: scan <sd>, then print every line nupUiDrawMenu
//                             draws for it, with several cursors, statuses and notes. The runner
//                             lets the two builds differ only by the accepted differences
//   ui_test --nup <sd>        today's ui.c only (UI_TEST_NUP): the .nup entries, parsers and rows
// ui.c is built with opendir renamed to ui_host_opendir, which maps an SD path onto the tree.
#define _POSIX_C_SOURCE 200809L
#include "host_fs_shim.h"
#include "nup_pack.h"
#include "ui.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static const char* g_root;  // host directory playing the SD root
static FsFileSystem g_sd;

// --- What ui.c needs from the console ---------------------------------------------------------

DIR* ui_host_opendir(const char* sd_path);
DIR* ui_host_opendir(const char* sd_path) {
    char host[8192];
    snprintf(host, sizeof(host), "%s%s", g_root, strcmp(sd_path, "/") == 0 ? "" : sd_path);
    return opendir(host);
}

// Set while draw_menu captures stdout, so the text shows where the menu called these two.
static bool g_capturing;

void consoleClear(void) {
    if (g_capturing)
        fputs("\x01" "C", stdout);
}
void consoleUpdate(PrintConsole* console) {
    (void)console;
    if (g_capturing)
        fputs("\x01" "U", stdout);
}

// --- Fixtures ----------------------------------------------------------------------------------

#define TID_A       0x0100000000001000ull
#define TID_B       0x0100000000002000ull
#define TID_C       0x0100000000003000ull
#define TID_C_P1    0x0400000000003000ull
#define TID_FOLDER  0x0100000000004000ull
#define TID_SPACES  0x0100000000005000ull
#define TID_RAIDERS 0x0400380020056000ull
#define TID_MKW     0x0400c3f00006e000ull
#define TID_OTHER   0x0100000000006000ull
#define TID_MM_TOC  0x0100000000aaa000ull  // Mismatch.nup: its TOC title
#define TID_MM_ACI  0x0100000000aaa800ull  // and its main.npdm's (what the menu shows)
#define TID_NONPDM  0x0100000000bbb000ull
#define SYSRES_RAIDERS 0x1f00000u
#define SYSRES_MKW     0x4200000u
#define SYSRES_OTHER   0x200000u

#define RAIDERS_NUP "/switch/KaiDump/dumps/Splatoon Raiders [0400380020056000].nup"

// Long RAW folder names, for the menu. With a one-digit exefs count a row is 32 columns plus the
// label at c7bdee6 and 38 plus the label with today's "[RAW] " tag, so on the 80-column console
// a 42-character label still fits and a 43-character one wraps (48 and 49 at c7bdee6). The scan
// cuts labels at 54 bytes.
#define NAME_42 "Long Title Exactly Forty-Two Characters ok"
#define NAME_43 "Long Title Exactly Forty-Three Characters x"
#define NAME_48 "Long Title Of Exactly Forty-Eight Characters abc"
#define NAME_49 "Long Title Of Exactly Forty-Nine Characters abcde"
#define NAME_70 "A Root Folder Name Of Seventy Characters That Menu Labels Cut At 54 xx"
// Labels "%.54s", "%.42s [Switch 2]" and "%.38s [Switch 2 P2]", and 12 exefs files.
#define NAME_MULTI "Multi Program Edition With A Long Name [0100abcdef020000] xy"
// 78 bytes of UTF-8, which the 54-byte cut ends inside a three-byte character.
#define NAME_UTF8 "Kaiju 2 テスト用のとても長いゲームタイトル デラックス版"
// The menu prints a label with %s, never as a format.
#define NAME_PERCENT "Percent 100% %s %n %x Test"
// Hex letters in the ids, as real ones have, so the menu A/B sees how the id is printed.
#define TID_42       0x010000000042a000ull
#define TID_43       0x010000000043b000ull
#define TID_48       0x010000000048c000ull
#define TID_49       0x010000000049d000ull
#define TID_70       0x010000000070e000ull
#define TID_MULTI    0x0100abcdef020000ull
#define TID_MULTI_P1 0x0400abcdef020001ull
#define TID_MULTI_P2 0x0400abcdef020002ull
#define TID_UTF8     0x010000000080f000ull
#define TID_PERCENT  0x0100000000090000ull
#define RAW_GAMES 17  // entries a scan lists for gen_raw's tree
_Static_assert(sizeof(NAME_42) == 43 && sizeof(NAME_43) == 44 && sizeof(NAME_48) == 49 &&
               sizeof(NAME_49) == 50 && sizeof(NAME_70) == 71 && sizeof(NAME_MULTI) == 61 &&
               sizeof(NAME_UTF8) == 79, "a long name is not the length its use needs");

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

static bool put(const char* root, const char* sd_path, const void* data, size_t n) {
    char host[8192];
    snprintf(host, sizeof(host), "%s%s", root, sd_path);
    char dir[8192];
    snprintf(dir, sizeof(dir), "%s", host);
    char* slash = strrchr(dir, '/');
    if (slash && slash != dir) {
        *slash = '\0';
        if (!mkdirs(dir))
            return false;
    }
    FILE* f = fopen(host, "wb");
    if (!f)
        return false;
    const bool ok = fwrite(data, 1, n, f) == n;
    return fclose(f) == 0 && ok;
}

typedef struct {
    u8 main[0x40];
    u8 npdm[0x100];
} Exefs;

// main.npdm as nupProbeRaw, nupProbe and read_target_sysres read it: META with the system
// resource size at +0x14, and ACI0 with the program id at +0x10.
static void exefs_init(Exefs* e, u64 aci_id, u32 sysres) {
    for (size_t i = 0; i < sizeof(e->main); i++)
        e->main[i] = (u8)(aci_id >> ((i & 7u) * 8u)) ^ (u8)i;
    memset(e->npdm, 0, sizeof(e->npdm));
    memcpy(e->npdm, "META", 4);
    memcpy(e->npdm + 0x14, &sysres, 4);
    memcpy(e->npdm + 0x80, "ACI0", 4);
    memcpy(e->npdm + 0x90, &aci_id, 8);
}

static bool put_raw_game(const char* root, const char* exefs_dir, u64 aci_id) {
    Exefs e;
    exefs_init(&e, aci_id, 0);
    char p[1024];
    snprintf(p, sizeof(p), "%s/main", exefs_dir);
    if (!put(root, p, e.main, sizeof(e.main)))
        return false;
    snprintf(p, sizeof(p), "%s/main.npdm", exefs_dir);
    return put(root, p, e.npdm, sizeof(e.npdm));
}

// with_npdm false: the ExeFS holds main and rtld only, so the title comes from the TOC.
static bool put_nup(const char* root, const char* sd_path, u64 toc_tid, u64 aci_id, u32 sysres, bool with_npdm) {
    Exefs e;
    exefs_init(&e, aci_id, sysres);
    static const u8 rtld[16] = { 'r', 't', 'l', 'd' };
    const NupPackBlob blobs[2] = {
        { "main", e.main, sizeof(e.main), 0, 0 },
        with_npdm ? (NupPackBlob){ "main.npdm", e.npdm, sizeof(e.npdm), 0, 0 }
                  : (NupPackBlob){ "rtld", rtld, sizeof(rtld), 0, 0 },
    };
    char romfs[8192];
    snprintf(romfs, sizeof(romfs), "%s/../romfs_src", root);
    const NupPackPart part = { .title_id = toc_tid, .version = 0, .kind = 0, .exefs = blobs,
                               .exefs_count = 2, .romfs_host_dir = romfs };
    char host[8192];
    snprintf(host, sizeof(host), "%s%s", root, sd_path);
    char dir[8192];
    snprintf(dir, sizeof(dir), "%s", host);
    *strrchr(dir, '/') = '\0';
    return mkdirs(dir) && nupPackWrite(host, &part, 1, NULL);
}

static bool gen_raw(const char* root) {
    static const char readme[] = "not a game\n";
    char kaihen[8192];
    snprintf(kaihen, sizeof(kaihen), "%s/kaihen", root);
    if (!(mkdirs(root) && mkdirs(kaihen) &&
          put_raw_game(root, "/switch/KaiDump/dumps/Game A/game/exefs", TID_A) &&
          put(root, "/switch/KaiDump/dumps/Game A/game/romfs/a.bin", "a", 1) &&
          put_raw_game(root, "/switch/KaiDump/dumps/Game B/exefs", TID_B) &&
          put_raw_game(root, "/switch/KaiDump/dumps/Game C [0100000000003000]/game/exefs", TID_C) &&
          put_raw_game(root, "/switch/KaiDump/dumps/Game C [0100000000003000]/game/program1/exefs", TID_C_P1) &&
          put_raw_game(root, "/backups/Folder.nup/exefs", TID_FOLDER) &&
          put(root, "/games/notagame/readme.txt", readme, sizeof(readme) - 1) &&
          put(root, "/games/readme.txt", readme, sizeof(readme) - 1) &&
          put_raw_game(root, "/NUX/Spaces And [Brackets]/exefs", TID_SPACES) &&
          // Long names, for the menu
          put_raw_game(root, "/games/" NAME_42 "/exefs", TID_42) &&
          put_raw_game(root, "/games/" NAME_43 "/game/exefs", TID_43) &&
          put_raw_game(root, "/switch/KaiDump/dumps/" NAME_48 "/exefs", TID_48) &&
          put_raw_game(root, "/backups/" NAME_49 "/exefs", TID_49) &&
          put_raw_game(root, "/" NAME_70 "/exefs", TID_70) &&
          put_raw_game(root, "/switch/KaiDump/dumps/" NAME_MULTI "/game/exefs", TID_MULTI) &&
          put_raw_game(root, "/switch/KaiDump/dumps/" NAME_MULTI "/game/program1/exefs", TID_MULTI_P1) &&
          put_raw_game(root, "/switch/KaiDump/dumps/" NAME_MULTI "/game/program2/exefs", TID_MULTI_P2) &&
          put_raw_game(root, "/NUX/" NAME_UTF8 "/exefs", TID_UTF8) &&
          put_raw_game(root, "/backups/" NAME_PERCENT "/exefs", TID_PERCENT) &&
          // No main.npdm: listed with title id 0 and one exefs file
          put(root, "/games/No Npdm Game/exefs/main", "main", 4)))
        return false;
    // A two-digit exefs count: 10 more files beside main and main.npdm
    static const char* const more[] = { "rtld", "sdk", "subsdk0", "subsdk1", "subsdk2",
                                        "subsdk3", "subsdk4", "subsdk5", "subsdk6", "subsdk7" };
    for (size_t i = 0; i < sizeof(more) / sizeof(more[0]); i++) {
        char p[1024];
        snprintf(p, sizeof(p), "/switch/KaiDump/dumps/" NAME_MULTI "/game/exefs/%s", more[i]);
        if (!put(root, p, more[i], strlen(more[i])))
            return false;
    }
    return true;
}

// An SD with no games: folders the scan looks in, none of them holding a game.
static bool gen_empty(const char* root) {
    static const char readme[] = "not a game\n";
    char p[8192];
    snprintf(p, sizeof(p), "%s/switch/KaiDump/dumps", root);
    if (!mkdirs(p))
        return false;
    snprintf(p, sizeof(p), "%s/kaihen", root);
    return mkdirs(p) && put(root, "/games/readme.txt", readme, sizeof(readme) - 1) &&
           put(root, "/backups/Not A Game/readme.txt", readme, sizeof(readme) - 1);
}

static bool gen(const char* dir) {
    if (mkdir(dir, 0755) != 0)
        return false;
    char raw[8192], empty[8192], mixed[8192], romfs[8192];
    snprintf(raw, sizeof(raw), "%s/raw", dir);
    snprintf(empty, sizeof(empty), "%s/empty", dir);
    snprintf(mixed, sizeof(mixed), "%s/mixed", dir);
    snprintf(romfs, sizeof(romfs), "%s/romfs_src", dir);
    static const u8 broken[0x100] = { 0 };
    return gen_raw(raw) && gen_empty(empty) && gen_raw(mixed) &&
           put(romfs, "/data/a.txt", "hello", 5) && put(romfs, "/b.bin", "x", 1) &&
           put_nup(mixed, RAIDERS_NUP, TID_RAIDERS, TID_RAIDERS, SYSRES_RAIDERS, true) &&
           put_nup(mixed, "/switch/KaiDump/dumps/MKW.NUP", TID_MKW, TID_MKW, SYSRES_MKW, true) &&
           put(mixed, "/backups/broken.nup", broken, sizeof(broken)) &&
           put_nup(mixed, "/nup/A.NuP", TID_OTHER, TID_OTHER, SYSRES_OTHER, true) &&
           put_nup(mixed, "/nup/a.nup", TID_OTHER + 0x100, TID_OTHER + 0x100, SYSRES_OTHER, true) &&
           put_nup(mixed, "/nup/.hidden.nup", TID_OTHER + 0x200, TID_OTHER + 0x200, SYSRES_OTHER, true) &&
           put_nup(mixed, "/nup/x.nupx", TID_OTHER + 0x300, TID_OTHER + 0x300, SYSRES_OTHER, true) &&
           put_nup(mixed, "/nup/nup", TID_OTHER + 0x400, TID_OTHER + 0x400, SYSRES_OTHER, true) &&
           put_nup(mixed, "/nup/Mismatch.nup", TID_MM_TOC, TID_MM_ACI, SYSRES_OTHER, true) &&
           put_nup(mixed, "/nup/NoNpdm.nup", TID_NONPDM, 0, 0, false) &&
           put_nup(mixed, "/rootgame.nup", TID_OTHER + 0x500, TID_OTHER + 0x500, SYSRES_OTHER, true);
}

// --- Helpers -----------------------------------------------------------------------------------

static void set_autolaunch(const char* text) {
    char host[8192];
    snprintf(host, sizeof(host), "%s/kaihen/autolaunch.txt", g_root);
    unlink(host);
    if (text) {
        FILE* f = fopen(host, "wb");
        if (!f || fwrite(text, 1, strlen(text), f) != strlen(text) || fclose(f) != 0) {
            fprintf(stderr, "cannot write %s\n", host);
            exit(2);
        }
    }
}

static bool autolaunch_exists(void) {
    char host[8192];
    snprintf(host, sizeof(host), "%s/kaihen/autolaunch.txt", g_root);
    struct stat st;
    return stat(host, &st) == 0;
}

// A line with the bytes of s made visible (\r, \n, \t), for printing parser inputs.
static const char* shown(const char* s) {
    static char buf[4][512];
    static int slot;
    char* o = buf[slot++ & 3];
    size_t n = 0;
    for (; *s && n + 3 < sizeof(buf[0]); s++) {
        if (*s == '\n' || *s == '\r' || *s == '\t') {
            o[n++] = '\\';
            o[n++] = *s == '\n' ? 'n' : *s == '\r' ? 'r' : 't';
        } else {
            o[n++] = *s;
        }
    }
    o[n] = '\0';
    return o;
}

static void print_entry(const char* tag, bool ok, const NupEntry* e) {
    printf("%s ok=%d label='%s' path='%s' tid=%016llx exefs=%u\n", tag, ok ? 1 : 0, e->label, e->path,
           (unsigned long long)e->title_id, e->exefs_count);
}

// What nupUiDrawMenu prints, through a temporary stdout (a file beside the SD tree), with "\1C"
// and "\1U" where it called consoleClear and consoleUpdate.
static char* draw_menu(const NupEntry* ents, int n, int cursor, const char* status, const char* note) {
    char path[8192];
    snprintf(path, sizeof(path), "%s/../menu.XXXXXX", g_root);
    const int fd = mkstemp(path);
    if (fd < 0)
        abort();
    unlink(path);
    FILE* tmp = fdopen(fd, "w+");
    fflush(stdout);
    const int saved = dup(STDOUT_FILENO);
    if (saved < 0 || !tmp || dup2(fileno(tmp), STDOUT_FILENO) < 0)
        abort();
    g_capturing = true;
    nupUiDrawMenu(ents, n, cursor, status, note);
    g_capturing = false;
    fflush(stdout);
    dup2(saved, STDOUT_FILENO);
    close(saved);
    const long len = ftell(tmp);
    char* text = (char*)calloc(1, (size_t)len + 1);
    rewind(tmp);
    if (!text || fread(text, 1, (size_t)len, tmp) != (size_t)len)
        abort();
    fclose(tmp);
    return text;
}

// --- A/B golden (both builds) ------------------------------------------------------------------

static const char* const g_raw_autolaunch[] = {
    "/switch/KaiDump/dumps/Game A\n",
    "trace:/switch/KaiDump/dumps/Game B/",
    "once:trace:sdmc:/NUX/Spaces And [Brackets]\r\n",
    "  once: /backups/Folder.nup//  \n",
    "once:/switch/KaiDump/dumps/Game C [0100000000003000]/game/program1",
    "  /games/notagame  ",
    "",
    "once:",
    "sdmc:/does/not/exist\n",
    "\n\n/switch/KaiDump/dumps/Game A\nsecond line\n",
};

static void ab_autolaunch(void) {
    for (size_t i = 0; i < sizeof(g_raw_autolaunch) / sizeof(g_raw_autolaunch[0]); i++) {
        set_autolaunch(g_raw_autolaunch[i]);
        printf("autolaunch \"%s\"\n", shown(g_raw_autolaunch[i]));
        NupEntry e;
        memset(&e, 0xA5, sizeof(e));  // the parser must clear what it returns
        bool trace = true, once = true;
        hostFsTrace(stdout);
        const bool ok = nupUiReadAutolaunch(&g_sd, &e, &trace, &once);
        hostFsTrace(NULL);
        if (ok)
            print_entry("  ->", ok, &e);
        else
            printf("  -> ok=0\n");
        printf("  trace=%d once=%d file_left=%d\n", trace ? 1 : 0, once ? 1 : 0, autolaunch_exists() ? 1 : 0);
    }
    set_autolaunch(NULL);
    printf("autolaunch (no file)\n");
    NupEntry e = {};
    bool trace = true, once = true;
    hostFsTrace(stdout);
    const bool ok = nupUiReadAutolaunch(&g_sd, &e, &trace, &once);
    hostFsTrace(NULL);
    printf("  -> ok=%d trace=%d once=%d\n", ok ? 1 : 0, trace ? 1 : 0, once ? 1 : 0);
}

typedef struct {
    int argc;
    const char* argv[4];
} ArgvCase;

static const ArgvCase g_raw_argv[] = {
    { 2, { "sdmc:/switch/nup-loader.nro", "/switch/KaiDump/dumps/Game A" } },
    { 3, { "sdmc:/switch/nup-loader.nro", "--trace", "sdmc:/switch/KaiDump/dumps/Game B//" } },
    { 2, { "sdmc:/switch/nup-loader.nro", "trace:sdmc: /NUX/Spaces And [Brackets]" } },
    { 1, { "sdmc:/switch/nup-loader.nro" } },
    { 2, { "sdmc:/switch/nup-loader.nro", "-t" } },
    { 3, { "sdmc:/switch/nup-loader.nro", "", "/backups/Folder.nup" } },
    { 2, { "sdmc:/switch/nup-loader.nro", "/games/notagame" } },
    { 3, { "sdmc:/switch/nup-loader.nro", "/switch/KaiDump/dumps/Game B", "/switch/KaiDump/dumps/Game A" } },
};

static void run_argv(const ArgvCase* c, bool print_ipc, NupEntry* out, bool* ok, bool* trace) {
    char* argv[4] = { NULL, NULL, NULL, NULL };
    for (int i = 0; i < c->argc; i++)
        argv[i] = (char*)c->argv[i];
    memset(out, 0xA5, sizeof(*out));
    *trace = true;
    if (print_ipc)
        hostFsTrace(stdout);
    *ok = nupUiProbeArgv(&g_sd, c->argc, argv, out, trace);
    hostFsTrace(NULL);
}

static void ab_argv(void) {
    for (size_t i = 0; i < sizeof(g_raw_argv) / sizeof(g_raw_argv[0]); i++) {
        const ArgvCase* c = &g_raw_argv[i];
        printf("argv");
        for (int k = 1; k < c->argc; k++)
            printf(" \"%s\"", c->argv[k]);
        printf("\n");
        NupEntry e;
        bool ok, trace;
        run_argv(c, true, &e, &ok, &trace);
        if (ok)
            print_entry("  ->", ok, &e);
        else
            printf("  -> ok=0\n");
        printf("  trace=%d\n", trace ? 1 : 0);
    }
}

static int ab(bool raw_only) {
    static NupEntry ents[MAX_NUP_ENTRIES];
    int n = -1;
    char note[256] = "untouched";
    if (raw_only) {
        printf("scan\n");
        hostFsTrace(stdout);
    }
    nupUiScanAll(&g_sd, ents, &n, note, sizeof(note));
    hostFsTrace(NULL);
    if (raw_only)
        printf("  count=%d note='%s'\n", n, note);
    for (int i = 0; i < n; i++) {
#ifdef UI_TEST_NUP
        if (ents[i].is_nup)
            continue;  // the A/B base does not list .nup archives
#endif
        print_entry("  entry", true, &ents[i]);
    }
    ab_autolaunch();
    ab_argv();
    printf("live sessions: %ld\n", hostFsLiveObjects());
    return 0;
}

// --- A/B of the menu (both builds) -------------------------------------------------------------

static const char* quoted(const char* s, char* buf, size_t sz) {
    if (!s)
        return "NULL";
    snprintf(buf, sz, "'%s'", s);
    return buf;
}

// One draw: what this test passed in, then each line nupUiDrawMenu printed, after a '|', and an
// '@' line where it called consoleClear or consoleUpdate.
static void ab_draw(const char* what, const NupEntry* ents, int n, int cursor, const char* status,
                    const char* note) {
    static int k;
    char qs[0x120], qn[0x120];
    printf("draw %d count=%d cursor=%d status=%s note=%s (%s)\n", ++k, n, cursor,
           quoted(status, qs, sizeof(qs)), quoted(note, qn, sizeof(qn)), what);
    char* text = draw_menu(ents, n, cursor, status, note);
    for (const char* s = text; *s;) {
        const size_t len = strcspn(s, "\n\x01");
        if (s[len] == '\n') {
            printf("|%.*s\n", (int)len, s);
            s += len + 1;
            continue;
        }
        if (len)  // text that does not end its line
            printf("|%.*s\\ (no newline)\n", (int)len, s);
        s += len;
        if (*s) {  // "\1C" or "\1U"
            printf("@%s\n", s[1] == 'C' ? "consoleClear" : s[1] == 'U' ? "consoleUpdate" : "console?");
            s += s[1] ? 2 : 1;
        }
    }
    free(text);
}

// The draws main.c makes for this SD: start-up, the cursor moving, X rescan, R, a failed launch
// (with c7bdee6 main.c's status texts). Then two it never makes: NULL status and note, and a [!]
// note, which only a skipped .nup sets.
static int ab_menu(void) {
    static NupEntry ents[MAX_NUP_ENTRIES];
    int n = -1;
    char note[256] = "untouched";
    nupUiScanAll(&g_sd, ents, &n, note, sizeof(note));
    printf("scan count=%d note='%s'\n", n, note);
    char status[0x100];
    ab_draw("start-up", ents, n, 0, "", note);
    if (n > 0) {
        ab_draw("Down twice", ents, n, 2 % n, "", note);
        snprintf(status, sizeof(status), "rescanned (%d found)", n);
        ab_draw("X rescan, cursor on the last game", ents, n, n - 1, status, note);
        ab_draw("R", ents, n, n / 2, "Packing /kaihen/bin/game/next.nsp for Native Loader Boot...", note);
        ab_draw("A, launch failed", ents, n, 1 % n, "launch failed: 0x202 (press any key)", note);
    } else {
        snprintf(status, sizeof(status), "rescanned (%d found)", n);
        ab_draw("X rescan", ents, n, 0, status, note);
        ab_draw("SD not opened", ents, n, 0, "failed to open SD filesystem", note);
    }
    ab_draw("NULL status and note", ents, n, 0, NULL, NULL);
    ab_draw("a [!] note", ents, n, 0, "", "Skipped broken.nup: bad magic 00000000");
    printf("live sessions: %ld\n", hostFsLiveObjects());
    return 0;
}

// --- Today's ui.c: .nup entries ----------------------------------------------------------------

#ifdef UI_TEST_NUP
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

static const NupEntry* find(const NupEntry* ents, int n, const char* path) {
    for (int i = 0; i < n; i++) {
        if (strcmp(ents[i].path, path) == 0)
            return &ents[i];
    }
    return NULL;
}

static bool is_nup_entry(const NupEntry* e, const char* label, u64 tid, u32 sysres) {
    return e && e->is_nup && strcmp(e->label, label) == 0 && e->title_id == tid && e->exefs_count == 2 &&
           e->npdm_sysres == sysres;
}

static bool is_raw_entry(const NupEntry* e, const char* label, u64 tid) {
    return e && !e->is_nup && e->npdm_sysres == 0 && strcmp(e->label, label) == 0 && e->title_id == tid &&
           e->exefs_count == 2;
}

// A RAW entry whose label is the first `keep` bytes of `name`, then `tag`.
static bool has_label(const NupEntry* e, const char* name, size_t keep, const char* tag, u64 tid, u32 exefs) {
    char want[sizeof(e->label)];
    snprintf(want, sizeof(want), "%.*s%s", (int)keep, name, tag);
    return e && !e->is_nup && e->npdm_sysres == 0 && strcmp(e->label, want) == 0 && e->title_id == tid &&
           e->exefs_count == exefs;
}

static void test_scan_and_menu(void) {
    static NupEntry ents[MAX_NUP_ENTRIES];
    int n = 0;
    char note[256] = "untouched";
    nupUiScanAll(&g_sd, ents, &n, note, sizeof(note));

    CHECK(is_nup_entry(find(ents, n, RAIDERS_NUP), "Splatoon Raiders [0400380020056000].nup", TID_RAIDERS,
                       SYSRES_RAIDERS));
    CHECK(is_nup_entry(find(ents, n, "/switch/KaiDump/dumps/MKW.NUP"), "MKW.NUP", TID_MKW, SYSRES_MKW));
    CHECK(is_nup_entry(find(ents, n, "/nup/A.NuP"), "A.NuP", TID_OTHER, SYSRES_OTHER));
    CHECK(is_nup_entry(find(ents, n, "/nup/a.nup"), "a.nup", TID_OTHER + 0x100, SYSRES_OTHER));
    CHECK(is_nup_entry(find(ents, n, "/rootgame.nup"), "rootgame.nup", TID_OTHER + 0x500, SYSRES_OTHER));
    // The menu shows main.npdm's id; the launch keeps saves under the TOC's (nupOpenFull).
    CHECK(is_nup_entry(find(ents, n, "/nup/Mismatch.nup"), "Mismatch.nup", TID_MM_ACI, SYSRES_OTHER));
    // No main.npdm stored: the TOC title, and no sysres.
    CHECK(is_nup_entry(find(ents, n, "/nup/NoNpdm.nup"), "NoNpdm.nup", TID_NONPDM, 0));
    // Hidden, and look-alike extensions, are not .nup archives.
    CHECK(!find(ents, n, "/nup/.hidden.nup"));
    CHECK(!find(ents, n, "/nup/x.nupx"));
    CHECK(!find(ents, n, "/nup/nup"));
    // An archive that does not probe is left out, and the menu says why.
    CHECK(!find(ents, n, "/backups/broken.nup"));
    CHECK(strcmp(note, "Skipped broken.nup: bad magic 00000000") == 0);
    // A folder named *.nup is a RAW dump, as before.
    CHECK(is_raw_entry(find(ents, n, "/backups/Folder.nup"), "Folder.nup", TID_FOLDER));
    CHECK(is_raw_entry(find(ents, n, "/switch/KaiDump/dumps/Game A"), "Game A", TID_A));
    CHECK(is_raw_entry(find(ents, n, "/switch/KaiDump/dumps/Game C [0100000000003000]/game/program1"),
                       "Game C [0100000000003000] [Switch 2]", TID_C_P1));
    // The long names the menu A/B draws: the scan keeps 54 bytes of a folder name, or 42 before
    // " [Switch 2]" and 38 before " [Switch 2 P2]".
    CHECK(has_label(find(ents, n, "/games/" NAME_42), NAME_42, 42, "", TID_42, 2));
    CHECK(has_label(find(ents, n, "/games/" NAME_43), NAME_43, 43, "", TID_43, 2));
    CHECK(has_label(find(ents, n, "/switch/KaiDump/dumps/" NAME_48), NAME_48, 48, "", TID_48, 2));
    CHECK(has_label(find(ents, n, "/backups/" NAME_49), NAME_49, 49, "", TID_49, 2));
    CHECK(has_label(find(ents, n, "/" NAME_70), NAME_70, 54, "", TID_70, 2));
    CHECK(has_label(find(ents, n, "/switch/KaiDump/dumps/" NAME_MULTI), NAME_MULTI, 54, "", TID_MULTI, 12));
    CHECK(has_label(find(ents, n, "/switch/KaiDump/dumps/" NAME_MULTI "/game/program1"), NAME_MULTI, 42,
                    " [Switch 2]", TID_MULTI_P1, 2));
    CHECK(has_label(find(ents, n, "/switch/KaiDump/dumps/" NAME_MULTI "/game/program2"), NAME_MULTI, 38,
                    " [Switch 2 P2]", TID_MULTI_P2, 2));
    CHECK(has_label(find(ents, n, "/NUX/" NAME_UTF8), NAME_UTF8, 54, "", TID_UTF8, 2));
    CHECK(((unsigned char)NAME_UTF8[54] & 0xC0u) == 0x80u);  // the cut is inside a character
    CHECK(has_label(find(ents, n, "/backups/" NAME_PERCENT), NAME_PERCENT, sizeof(NAME_PERCENT) - 1, "",
                    TID_PERCENT, 2));
    CHECK(has_label(find(ents, n, "/games/No Npdm Game"), "No Npdm Game", 12, "", 0, 1));
    int nups = 0;
    for (int i = 0; i < n; i++)
        nups += ents[i].is_nup ? 1 : 0;
    CHECK(nups == 7);
    CHECK(n == nups + RAW_GAMES);
    CHECK(hostFsLiveObjects() == 1);

    char* menu = draw_menu(ents, n, 1, "status line", note);
    // The A/B base's header and underline, here too (the A/B covers SDs without a .nup)
    static const char head[] = "\x01" "C" "  kaiHEN Raw Game Loader (In-Process)\n"
                               "  ===================================\n\n";
    CHECK(strncmp(menu, head, sizeof(head) - 1) == 0);
    for (int i = 0; i < n; i++) {
        char row[0x600];
        snprintf(row, sizeof(row), "  %s [%s] %016llx  %s (%u exefs)\n", i == 1 ? ">" : " ",
                 ents[i].is_nup ? "NUP" : "RAW", (unsigned long long)ents[i].title_id, ents[i].label,
                 ents[i].exefs_count);
        CHECK(strstr(menu, row) != NULL);
    }
    CHECK(strstr(menu, "  [!] Skipped broken.nup: bad magic 00000000\n") != NULL);
    CHECK(strstr(menu, "  status line\n") != NULL);
    free(menu);
    menu = draw_menu(ents, 0, 0, NULL, NULL);
    CHECK(strstr(menu, "No .nup archives or unpacked game folders found.") != NULL);
    CHECK(strstr(menu, "Place a .nup or <App Name>/game/exefs+romfs in") != NULL);
    free(menu);
}

typedef struct {
    const char* text;
    bool ok;
    bool trace;
    bool once;
    const char* path;
    const char* label;
    u64 tid;
    bool is_nup;
    u32 sysres;
} AutoCase;

static const AutoCase g_nup_autolaunch[] = {
    // As written by the test plan, and as nupUiWriteAutolaunchOnce writes it for a donor pivot.
    { "once:trace:sdmc:" RAIDERS_NUP "\n", true, true, true, RAIDERS_NUP,
      "Splatoon Raiders [0400380020056000].nup", TID_RAIDERS, true, SYSRES_RAIDERS },
    { "once:trace:" RAIDERS_NUP "\n", true, true, true, RAIDERS_NUP,
      "Splatoon Raiders [0400380020056000].nup", TID_RAIDERS, true, SYSRES_RAIDERS },
    { "once:" RAIDERS_NUP "\n", true, false, true, RAIDERS_NUP,
      "Splatoon Raiders [0400380020056000].nup", TID_RAIDERS, true, SYSRES_RAIDERS },
    { "  /switch/KaiDump/dumps/MKW.NUP  \r\n", true, false, false, "/switch/KaiDump/dumps/MKW.NUP", "MKW.NUP",
      TID_MKW, true, SYSRES_MKW },
    { "trace: /nup/NoNpdm.nup", true, true, false, "/nup/NoNpdm.nup", "NoNpdm.nup", TID_NONPDM, true, 0 },
    { "/backups/Folder.nup/", true, false, false, "/backups/Folder.nup", "Folder.nup", TID_FOLDER, false, 0 },
    { "/switch/KaiDump/dumps/Game A", true, false, false, "/switch/KaiDump/dumps/Game A", "Game A", TID_A, false,
      0 },
    { "/backups/broken.nup", false, false, false, NULL, NULL, 0, false, 0 },
    { "once:/nup/missing.nup", false, false, true, NULL, NULL, 0, false, 0 },
    { "/nup/x.nupx", false, false, false, NULL, NULL, 0, false, 0 },
};

static void test_autolaunch(void) {
    for (size_t i = 0; i < sizeof(g_nup_autolaunch) / sizeof(g_nup_autolaunch[0]); i++) {
        const AutoCase* c = &g_nup_autolaunch[i];
        set_autolaunch(c->text);
        NupEntry e;
        memset(&e, 0xA5, sizeof(e));
        bool trace = !c->trace, once = !c->once;
        const bool ok = nupUiReadAutolaunch(&g_sd, &e, &trace, &once);
        CHECK(ok == c->ok);
        CHECK(trace == c->trace);
        CHECK(once == c->once);
        CHECK(autolaunch_exists() == !c->once);  // a once: line is used up even when it fails
        if (!ok || !c->ok)
            continue;
        CHECK(strcmp(e.path, c->path) == 0);
        CHECK(strcmp(e.label, c->label) == 0);
        CHECK(e.title_id == c->tid);
        CHECK(e.exefs_count == 2);
        CHECK(e.is_nup == c->is_nup);
        CHECK(e.npdm_sysres == c->sysres);
    }
    set_autolaunch(NULL);
}

static void test_argv(void) {
    static const struct {
        ArgvCase in;
        bool ok;
        bool trace;
        const char* path;
        const char* label;
        u64 tid;
        bool is_nup;
    } cases[] = {
        { { 2, { "sdmc:/switch/nup-loader.nro", "sdmc:" RAIDERS_NUP } }, true, false, RAIDERS_NUP,
          "Splatoon Raiders [0400380020056000].nup", TID_RAIDERS, true },
        { { 3, { "sdmc:/switch/nup-loader.nro", "--trace", "/rootgame.nup" } }, true, true, "/rootgame.nup",
          "rootgame.nup", TID_OTHER + 0x500, true },
        { { 2, { "sdmc:/switch/nup-loader.nro", "trace:sdmc:/nup/A.NuP" } }, true, true, "/nup/A.NuP", "A.NuP",
          TID_OTHER, true },
        { { 2, { "sdmc:/switch/nup-loader.nro", "/backups/Folder.nup/" } }, true, false, "/backups/Folder.nup",
          "Folder.nup", TID_FOLDER, false },
        { { 2, { "sdmc:/switch/nup-loader.nro", "/backups/broken.nup" } }, false, false, NULL, NULL, 0, false },
        { { 2, { "sdmc:/switch/nup-loader.nro", "/nup/.hidden.nup" } }, true, false, "/nup/.hidden.nup",
          ".hidden.nup", TID_OTHER + 0x200, true },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        NupEntry e;
        bool ok, trace;
        run_argv(&cases[i].in, false, &e, &ok, &trace);
        CHECK(ok == cases[i].ok);
        CHECK(trace == cases[i].trace);
        if (!ok || !cases[i].ok)
            continue;
        CHECK(strcmp(e.path, cases[i].path) == 0);
        CHECK(strcmp(e.label, cases[i].label) == 0);
        CHECK(e.title_id == cases[i].tid);
        CHECK(e.is_nup == cases[i].is_nup);
        CHECK(e.exefs_count == 2);
    }
}

static int test_nup(void) {
    test_scan_and_menu();
    test_autolaunch();
    test_argv();
    CHECK(hostFsLiveObjects() == 1);
    printf("ui_test: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
#endif

int main(int argc, char** argv) {
    if (argc == 3 && strcmp(argv[1], "--gen") == 0)
        return gen(argv[2]) ? 0 : 2;
    if (argc != 3) {
        fprintf(stderr, "usage: %s --gen <dir> | --ab-raw <sd> | --ab-mixed <sd> | --ab-menu <sd> | --nup <sd>\n",
                argv[0]);
        return 2;
    }
    g_root = argv[2];
    if (R_FAILED(hostFsMount(&g_sd, g_root)))
        return 2;
    hostFsAllowDeletes(true);  // only /kaihen/autolaunch.txt, which the cases write
    int rc = 2;
    if (strcmp(argv[1], "--ab-raw") == 0)
        rc = ab(true);
    else if (strcmp(argv[1], "--ab-mixed") == 0)
        rc = ab(false);
    else if (strcmp(argv[1], "--ab-menu") == 0)
        rc = ab_menu();
#ifdef UI_TEST_NUP
    else if (strcmp(argv[1], "--nup") == 0)
        rc = test_nup();
#endif
    fsFsClose(&g_sd);
    return rc;
}

#!/bin/sh
# Host tests for source/ui.c (system compiler, sanitizers on). The A/B goldens build
# tests/ui_test.c against the A/B base's untouched ui.c/ui.h and against today's (both with
# today's nup.c, whose RAW half run_nup_raw_golden.sh covers) and run both on the same SD trees:
#  - the RAW calls: what every scan, autolaunch and argv call returned, and the fsp-srv calls it
#    made, must be the same;
#  - the menu, for a RAW-only SD (17 games, long names among them) and for one with no games:
#    today's must draw the base's lines with exactly the accepted differences below. The runner
#    prints them: they are what a RAW user sees change (console test C).
# Then today's build checks the .nup entries, the autolaunch/argv parsers and the menu rows.
# The base is AB_BASE, c7bdee6 (her main) when unset.
# UI_TEST_SRC=<dir> tests <dir>/ui.c and ui.h instead of source/'s (mutation checks on a copy).
# When git cannot read the base's files (in a copy without .git, say), the runner prints
# "A/B NOT RUN: <why>" and fails, unless ALLOW_AB_SKIP=1.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
src=$here/../source
new_src=${UI_TEST_SRC:-$src}
base_rev=${AB_BASE:-c7bdee6}
work=$(mktemp -d "${TMPDIR:-/tmp}/ui_test.XXXXXX")
trap 'rm -rf "$work"' EXIT INT TERM

# ab_why <path>...: why git cannot read these files of $base_rev, or nothing when it can.
ab_why() {
    if ! command -v git >/dev/null 2>&1; then
        echo "git is not installed"
    elif ! ab_msg=$(git -C "$here/.." rev-parse --git-dir 2>&1 >/dev/null); then
        echo "$(cd "$here/.." && pwd) is not in a git checkout ($(printf '%s\n' "$ab_msg" | head -n 1))"
    elif ! git -C "$here/.." cat-file -e "$base_rev^{commit}" 2>/dev/null; then
        echo "commit $base_rev is not in the repository at $(git -C "$here/.." rev-parse --show-toplevel)"
    else
        for ab_path in "$@"; do
            if ! git -C "$here/.." cat-file -e "$base_rev:$ab_path" 2>/dev/null; then
                echo "commit $base_rev has no $ab_path"
                break
            fi
        done
    fi
}
# ab_not_run <why> <what>: says which A/B did not run and why. That fails the run, unless
# ALLOW_AB_SKIP=1.
ab_not_run() {
    echo "A/B NOT RUN: $1"
    echo "  skipped: $2"
    if [ "${ALLOW_AB_SKIP:-0}" = 1 ]; then
        echo "  ALLOW_AB_SKIP=1: not counted as a failure"
    else
        echo "  that fails the run (ALLOW_AB_SKIP=1 accepts a run without it)"
        rc=1
    fi
}

# The menu changes a RAW-only SD shows (design step 7). Today's menu must be the base's with
# exactly these edits, which menu_expect.awk makes, and nothing else:
#  1. MENU_TAG after the cursor column of every game row (lines 4 to 3+count of a draw);
#  2. the hint when no game is found (lines 4 and 5 of a draw with count=0).
MENU_TAG='[RAW] '
MENU_OLD_HINT1='  No unpacked game folders found.'
MENU_OLD_HINT2='  Place <App Name>/game/exefs+romfs in /switch/KaiDump/dumps, /backups, /games, /NUX, or /.'
MENU_NEW_HINT1='  No .nup archives or unpacked game folders found.'
MENU_NEW_HINT2='  Place a .nup or <App Name>/game/exefs+romfs in /switch/KaiDump/dumps, /backups, /games, /NUX, or /.'
MENU_SUMMARY=$work/menu_summary.txt
MENU_BASE=$base_rev
export MENU_TAG MENU_OLD_HINT1 MENU_OLD_HINT2 MENU_NEW_HINT1 MENU_NEW_HINT2 MENU_SUMMARY MENU_BASE

# Reads the base's menu transcript (ui_test --ab-menu) and writes what today's must be: the same,
# with the accepted differences applied. Writes a summary of them to $MENU_SUMMARY, and fails if
# the base's transcript lacks the lines they edit. Run it with LC_ALL=C: a column is a byte.
cat > "$work/menu_expect.awk" <<'EOF'
function fail(msg) {
    printf "%s menu transcript line %d: %s\n", base, NR, msg > "/dev/stderr"
    bad = 1
}
# "  > " or "    ", then 16 hex digits and two spaces: how the base starts a game row
function is_row(s,    id) {
    id = substr(s, 5, 16)
    return substr(s, 1, 2) == "  " && (substr(s, 3, 1) == ">" || substr(s, 3, 1) == " ") &&
           substr(s, 4, 1) == " " && length(id) == 16 && id !~ /[^0-9a-f]/ && substr(s, 21, 2) == "  "
}
BEGIN {
    base = ENVIRON["MENU_BASE"]
    tag = ENVIRON["MENU_TAG"]
    oh1 = ENVIRON["MENU_OLD_HINT1"]; oh2 = ENVIRON["MENU_OLD_HINT2"]
    nh1 = ENVIRON["MENU_NEW_HINT1"]; nh2 = ENVIRON["MENU_NEW_HINT2"]
}
$1 == "draw" {
    n = ($3 ~ /^count=[0-9][0-9]*$/) ? substr($3, 7) + 0 : -1
    if (n < 0)
        fail("a draw line without count=")
    if (n > 0)
        row_draws++
    else
        empty_draws++
    li = 0
    print
    next
}
/^[|]/ {
    li++
    s = substr($0, 2)
    if (n > 0 && li >= 4 && li <= 3 + n) {
        if (!is_row(s))
            fail("line " li " of a draw of " n " games is not a game row")
        t = substr(s, 1, 4) tag substr(s, 5)
        rows++
        if (length(s) > 80)
            wide_old++
        if (length(t) > 80)
            wide_new++
        if (rows == 1) {
            ex_old = s
            ex_new = t
        }
        print "|" t
        next
    }
    if (n == 0 && (li == 4 || li == 5)) {
        if (s != (li == 4 ? oh1 : oh2))
            fail("line " li " of a draw of no games is not " base "'s hint")
        print "|" (li == 4 ? nh1 : nh2)
        next
    }
}
{ print }
END {
    if (!rows || !empty_draws)
        fail("no game rows, or no draw of an empty list")
    out = ENVIRON["MENU_SUMMARY"]
    printf "  What a RAW user sees change in the menu (the accepted differences, design step 7):\n" > out
    printf "  1. Every game row has \"%s\" after the cursor column, %d columns wider (%d rows in %d draws):\n",
           tag, length(tag), rows, row_draws > out
    printf "       %-8s \"%s\"\n       now:     \"%s\"\n", base ":", ex_old, ex_new > out
    printf "     Rows wider than the 80-column console (consoleInit(NULL)) wrap onto a second line:\n" > out
    printf "     %d of these rows at %s, %d now.\n", wide_old + 0, base, wide_new + 0 > out
    printf "  2. With no games found, the hint names .nup (%d draws):\n", empty_draws > out
    printf "       %-8s \"%s\"\n                \"%s\" (%d columns)\n", base ":", oh1, oh2, length(oh2) > out
    printf "       now:     \"%s\"\n                \"%s\" (%d columns)\n", nh1, nh2, length(nh2) > out
    printf "  Nothing else differs: the header and its underline, the blank lines, the key legend, the status\n" > out
    printf "  and [!] lines, and where the menu calls consoleClear and consoleUpdate.\n" > out
    exit bad
}
EOF

cflags="-std=gnu11 -O1 -g -Wall -Wextra -Wno-format-truncation -fsanitize=address,undefined -fno-sanitize-recover=undefined -fno-omit-frame-pointer"
# zstd is third-party and slow to build under the sanitizers; nothing in it is under test here.
cc -std=gnu11 -O1 -w -D_GNU_SOURCE -c -o "$work/zbic.o" "$src/zbic.c"
build() { # <out> <dir holding ui.c and ui.h> [cflags...]
    out=$1 dir=$2
    shift 2
    # ui.c scans SD paths with opendir; the test maps them onto the fixture tree.
    # shellcheck disable=SC2086
    cc $cflags "$@" -Dopendir=ui_host_opendir -I "$here/host_fs_shim" -I "$dir" -I "$src" \
       -c -o "$out.ui.o" "$dir/ui.c"
    # shellcheck disable=SC2086
    cc $cflags "$@" -I "$here/host_fs_shim" -I "$dir" -I "$src" -o "$out" \
       "$here/ui_test.c" "$out.ui.o" "$here/nup_pack.c" "$here/sha256_host.c" \
       "$here/host_fs_shim/host_fs.c" "$here/host_fs_shim/log_stub.c" "$here/host_fs_shim/host_crypto.c" \
       "$src/nup.c" "$work/zbic.o"
}

if [ -n "${UI_TEST_SRC:-}" ]; then
    echo "NOTE testing $new_src/ui.c and ui.h, not source/'s"
fi
mkdir "$work/new"
cp "$new_src/ui.c" "$new_src/ui.h" "$work/new/"
build "$work/new_ui" "$work/new" -DUI_TEST_NUP
have_base=0
why=$(ab_why source/ui.c source/ui.h)
if [ -z "$why" ]; then
    have_base=1
    mkdir "$work/base"
    for f in ui.c ui.h; do
        git -C "$here/.." show "$base_rev:source/$f" > "$work/base/$f"
    done
    build "$work/base_ui" "$work/base"
fi
"$work/new_ui" --gen "$work/sd"

rc=0
if [ $have_base = 1 ]; then
    for t in raw mixed; do
        "$work/base_ui" --ab-$t "$work/sd/$t" > "$work/base_$t.txt"
        "$work/new_ui" --ab-$t "$work/sd/$t" > "$work/new_$t.txt" || rc=1
        # Accepted differences:
        #  - autolaunch.txt is now sized (GetSize, ipc file 4) and read up to 0x41f bytes,
        #    where the base read a fixed 0x3ff;
        #  - a failed argv parse (-> ok=0) no longer sets trace (ba023ff).
        awk -v open="    ipc sd 8 '/kaihen/autolaunch.txt'" '
            prev == open && $0 == "    ipc file 0 0x0+0x3ff" {
                print "    ipc file 4"; print "    ipc file 0 0x0+0x41f"; prev = $0; next }
            prev == "  -> ok=0" && $0 == "  trace=1" { print "  trace=0"; prev = $0; next }
            { print; prev = $0 }' "$work/base_$t.txt" > "$work/expect_$t.txt"
        if diff -u "$work/expect_$t.txt" "$work/new_$t.txt"; then
            echo "PASS $base_rev A/B (ui.c RAW, $t SD): $(grep -c '' "$work/new_$t.txt") lines the same" \
                 "but for the accepted differences, $(grep -c ' ipc ' "$work/new_$t.txt") fsp-srv calls among them"
        else
            echo "FAIL $base_rev A/B (ui.c RAW, $t SD)"
            rc=1
        fi
    done

    : > "$work/base_menu.txt"
    : > "$work/new_menu.txt"
    for t in raw empty; do
        "$work/base_ui" --ab-menu "$work/sd/$t" >> "$work/base_menu.txt"
        "$work/new_ui" --ab-menu "$work/sd/$t" >> "$work/new_menu.txt" || rc=1
    done
    if ! LC_ALL=C awk -f "$work/menu_expect.awk" "$work/base_menu.txt" > "$work/expect_menu.txt"; then
        echo "FAIL $base_rev A/B (ui.c menu, RAW SD): $base_rev's menu lacks the lines the accepted differences edit"
        rc=1
    elif cmp -s "$work/expect_menu.txt" "$work/new_menu.txt"; then
        echo "PASS $base_rev A/B (ui.c menu, RAW SD): $(grep -c '^draw ' "$work/new_menu.txt") draws," \
             "$(grep -c '^[|]' "$work/new_menu.txt") lines, the same as $base_rev's but for the accepted differences"
        cat "$MENU_SUMMARY"
    else
        echo "Today's menu (+) against $base_rev's with the accepted differences made (-):"
        diff -u "$work/expect_menu.txt" "$work/new_menu.txt" > "$work/menu.diff" || true
        sed -n '1,150p' "$work/menu.diff"
        lines=$(grep -c '' "$work/menu.diff")
        [ "$lines" -le 150 ] || echo "(the first 150 of $lines diff lines)"
        echo "FAIL $base_rev A/B (ui.c menu, RAW SD): today's menu differs from $base_rev's by more than the accepted differences"
        rc=1
    fi
fi
"$work/new_ui" --nup "$work/sd/mixed" || rc=1
if [ $have_base = 0 ]; then
    ab_not_run "$why" "the $base_rev A/Bs (ui.c RAW on the raw and mixed SDs, ui.c menu on a RAW SD); the .nup checks above ran"
fi
exit $rc

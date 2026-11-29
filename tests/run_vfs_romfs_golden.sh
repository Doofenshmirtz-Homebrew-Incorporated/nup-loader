#!/bin/sh
# RAW golden for source/vfs_romfs.c (system compiler, sanitizers on). Builds the fixture trees
# once, runs tests/vfs_romfs_golden.c against today's vfs_romfs.c in both flavours (the loader's,
# and the nupvfs plugin's -DNUPVFS_PLUGIN) and diffs the output with tests/golden/. With git it
# also rebuilds the A/B base's untouched vfs_romfs.c and compares the raw meta_buf, spans and
# path_pool dumps byte for byte. The base is AB_BASE, c7bdee6 (her main) when unset.
# UPDATE_GOLDEN=1 rewrites tests/golden/ from the base, never from the working tree. When git
# cannot read the base's files (in a copy without .git, say), the runner prints
# "A/B NOT RUN: <why>" and fails, unless ALLOW_AB_SKIP=1.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
src=$here/../source
base_rev=${AB_BASE:-c7bdee6}
work=$(mktemp -d "${TMPDIR:-/tmp}/vfs_romfs_golden.XXXXXX")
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

build() { # <out> <dir holding vfs_romfs.c, vfs_romfs.h, nup.h, log.h> [cflags...]
    out=$1 dir=$2
    shift 2
    cc -std=gnu11 -O1 -g -Wall -Wextra -Wno-unused-parameter -fsanitize=address,undefined \
       -fno-sanitize-recover=undefined -fno-omit-frame-pointer "$@" \
       -I "$here/host_fs_shim" -I "$dir" -o "$out" \
       "$here/vfs_romfs_golden.c" "$here/romfs_check.c" "$here/vfs_fixtures.c" "$here/sha256_host.c" \
       "$here/host_fs_shim/host_fs.c" "$here/host_fs_shim/log_stub.c" "$dir/vfs_romfs.c"
}

have_base=0
why=$(ab_why source/vfs_romfs.c source/vfs_romfs.h source/nup.h source/log.h)
if [ -z "$why" ]; then
    have_base=1
    mkdir "$work/base"
    for f in vfs_romfs.c vfs_romfs.h nup.h log.h; do
        git -C "$here/.." show "$base_rev:source/$f" > "$work/base/$f"
    done
fi
if [ "${UPDATE_GOLDEN:-0}" = 1 ] && [ $have_base = 0 ]; then
    echo "UPDATE_GOLDEN=1 needs commit $base_rev's files: $why" >&2
    exit 2
fi

for flavor in loader plugin; do
    if [ $flavor = plugin ]; then set -- -DNUPVFS_PLUGIN; else set --; fi
    build "$work/new_$flavor" "$src" "$@"
    if [ $have_base = 1 ]; then build "$work/base_$flavor" "$work/base" "$@"; fi
done
"$work/new_loader" --gen "$work/sd"

rc=0
for flavor in loader plugin; do
    golden=$here/golden/vfs_romfs_raw_$flavor.txt
    if [ "${UPDATE_GOLDEN:-0}" = 1 ]; then
        mkdir -p "$here/golden"
        "$work/base_$flavor" "$work/sd" > "$work/golden.txt"
        mv "$work/golden.txt" "$golden"
        echo "wrote $golden from $base_rev"
        continue
    fi
    mkdir "$work/dump_new_$flavor"
    "$work/new_$flavor" "$work/sd" "$work/dump_new_$flavor" > "$work/new_$flavor.txt" || rc=1
    if diff -u "$golden" "$work/new_$flavor.txt"; then
        echo "PASS golden ($flavor): output identical to tests/golden/vfs_romfs_raw_$flavor.txt"
    else
        echo "FAIL golden ($flavor)"
        rc=1
    fi
    if [ $have_base = 1 ]; then
        mkdir "$work/dump_base_$flavor"
        "$work/base_$flavor" "$work/sd" "$work/dump_base_$flavor" > "$work/base_$flavor.txt" || rc=1
        bad=0
        n=0
        for f in "$work/dump_base_$flavor"/*; do
            b=$(basename "$f")
            n=$((n + 1))
            if ! cmp "$f" "$work/dump_new_$flavor/$b"; then bad=1; fi
        done
        if [ "$(ls "$work/dump_base_$flavor" | wc -l)" != "$(ls "$work/dump_new_$flavor" | wc -l)" ]; then bad=1; fi
        if ! diff -u "$work/base_$flavor.txt" "$work/new_$flavor.txt"; then bad=1; fi
        if [ $bad = 0 ]; then
            echo "PASS $base_rev A/B ($flavor): $n raw dumps byte-identical"
        else
            echo "FAIL $base_rev A/B ($flavor)"
            rc=1
        fi
    fi
done
if [ $have_base = 0 ]; then
    ab_not_run "$why" "the $base_rev A/B (loader and plugin: raw dumps against $base_rev's vfs_romfs.c); the tests/golden/ comparison above ran"
fi
exit $rc

#!/bin/sh
# A/B golden for the RAW half of source/nup.c (system compiler, sanitizers on): builds
# tests/nup_raw_golden.c against the A/B base's untouched nup.c/nup.h and against today's, runs
# both on the same RAW folders and diffs what every call returned and the fsp-srv traffic it made.
# The base is AB_BASE, c7bdee6 (her main) when unset. It reads the base's files with git. When it
# cannot (in a copy without .git, say), it prints "A/B NOT RUN: <why>" and fails, unless
# ALLOW_AB_SKIP=1.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
src=$here/../source
base_rev=${AB_BASE:-c7bdee6}
work=$(mktemp -d "${TMPDIR:-/tmp}/nup_raw_golden.XXXXXX")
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

rc=0
why=$(ab_why source/nup.c source/nup.h source/log.h)
if [ -n "$why" ]; then
    ab_not_run "$why" "the $base_rev A/B (nup.c RAW), all that this runner does"
    exit $rc
fi
mkdir "$work/base"
for f in nup.c nup.h log.h; do
    git -C "$here/.." show "$base_rev:source/$f" > "$work/base/$f"
done

cflags="-std=gnu11 -O1 -g -Wall -Wextra -Wno-format-truncation -fsanitize=address,undefined -fno-sanitize-recover=undefined -fno-omit-frame-pointer"
# shellcheck disable=SC2086
cc $cflags -I "$here/host_fs_shim" -I "$work/base" -o "$work/base_golden" \
   "$here/nup_raw_golden.c" "$here/host_fs_shim/host_fs.c" "$work/base/nup.c"
# Today's nup.c also links the logger, the SHA-256 and zstd it uses for .nup archives.
cc -std=gnu11 -O1 -w -D_GNU_SOURCE -c -o "$work/zbic.o" "$src/zbic.c"
# shellcheck disable=SC2086
cc $cflags -I "$here/host_fs_shim" -I "$src" -o "$work/new_golden" \
   "$here/nup_raw_golden.c" "$here/host_fs_shim/host_fs.c" "$here/host_fs_shim/log_stub.c" \
   "$here/host_fs_shim/host_crypto.c" "$here/sha256_host.c" "$src/nup.c" "$work/zbic.o"

"$work/new_golden" --gen "$work/sd"
"$work/base_golden" "$work/sd" > "$work/base.txt"
"$work/new_golden" "$work/sd" > "$work/new.txt" || rc=1
# Accepted difference: nupOpenRaw now rejects an empty path (BadInput, archive left zeroed),
# where the base opened it. Only the "== " (empty path) folder's block changes.
awk '
    /^==/ { empty = ($0 == "== ") }
    empty && $0 == "  open: rc=0x0" { print "  open: rc=0x1759"; next }
    empty && /^  after (open|close): / { sub(/open=1/, "open=0"); sub(/sd=1/, "sd=0") }
    empty && $0 ~ /^    read .not_there. \+0 len 4: rc=0x202 / { sub(/rc=0x202/, "rc=0x1759") }
    { print }' "$work/base.txt" > "$work/expect.txt"
if diff -u "$work/expect.txt" "$work/new.txt"; then
    echo "PASS $base_rev A/B (nup.c RAW): $(grep -c '' "$work/new.txt") lines the same but for the" \
         "accepted empty-path rejection, $(grep -c '^==' "$work/new.txt") folders"
else
    echo "FAIL $base_rev A/B (nup.c RAW)"
    rc=1
fi
exit $rc

#!/bin/sh
# Build and run the .nup reader and RomFS bridge host tests (system compiler, sanitizers on):
# source/nup.c, source/nup_romfs.c and source/vfs_romfs.c on archives packed from the vfs_romfs
# fixture trees, then tests/nup_census.py over the same archives and the crafted TOCs whose child
# ranges share slots or not: the valid ones must pass, the malformed ones must fail, as in
# nupOpenFull.
#   BUILD_NUP_PY=<path to build_nup.py>  also pack the trees with that packer and test those
#   NUP_SCALE_FILE=<archive.nup>         also open, validate and build a real archive, with and
#                                        without sanitizers (timings and peak RSS from the latter)
set -eu
here=$(cd "$(dirname "$0")" && pwd)
src=$here/../source
work=$(mktemp -d "${TMPDIR:-/tmp}/nup_romfs_test.XXXXXX")
trap 'rm -rf "$work"' EXIT INT TERM

# zstd is third-party and slow to build under the sanitizers; nothing in it is under test here.
cc -std=gnu11 -O1 -w -D_GNU_SOURCE -c -o "$work/zbic.o" "$src/zbic.c"
build() { # <out> [cflags...]
    out=$1
    shift
    cc -std=gnu11 "$@" -I "$here/host_fs_shim" -I "$src" -o "$out" \
       "$here/nup_romfs_test.c" "$here/nup_pack.c" "$here/romfs_check.c" "$here/vfs_fixtures.c" \
       "$here/sha256_host.c" "$here/host_fs_shim/host_fs.c" "$here/host_fs_shim/log_stub.c" \
       "$here/host_fs_shim/host_crypto.c" "$src/vfs_romfs.c" "$src/nup.c" "$src/nup_romfs.c" "$work/zbic.o"
}
build "$work/nup_test" -O1 -g -Wall -Wextra -fsanitize=address,undefined -fno-sanitize-recover=undefined \
      -fno-omit-frame-pointer

"$work/nup_test" --gen "$work/sd"

py_dir=
if [ -n "${BUILD_NUP_PY:-}" ] && [ -f "$BUILD_NUP_PY" ] && command -v python3 >/dev/null 2>&1; then
    mkdir "$work/sd/py"
    for t in misc deep wide empty onlydirs; do
        python3 -I "$BUILD_NUP_PY" "$work/sd/nupsrc/exefs" "$work/sd/$t/romfs" "$work/sd/py/$t.nup" \
            --tid 0400000000000000 >/dev/null
    done
    py_dir=/py
    echo "packed the trees with $(basename "$BUILD_NUP_PY") too"
else
    echo "SKIP build_nup.py archives (set BUILD_NUP_PY to its path)"
fi

rc=0
if [ -n "$py_dir" ]; then
    "$work/nup_test" "$work/sd" "$py_dir" || rc=1
else
    "$work/nup_test" "$work/sd" || rc=1
fi

if command -v python3 >/dev/null 2>&1; then
    census() { python3 -I "$here/nup_census.py" "$@"; }
    good=0
    bad=0
    shared=0
    repeats=0
    # toc/disjoint_*: the crafted 1,000 dirs whose ranges split 10,000 slots, which nupOpenFull opens.
    # merge/norepeat.nup: a 3-part layered archive whose parts each name their own RomFS dir. (The
    # larger merge/l*_n*.nup archives are deleted by nup_romfs_test before this runs.)
    norepeats=0
    for f in "$work"/sd/nups/*.nup "$work"/sd/nups/bad/warn_*.nup "$work"/sd/nups/toc/disjoint_*.nup \
             "$work"/sd/nups/merge/norepeat.nup "$work"/sd/py/*.nup; do
        [ -f "$f" ] || continue
        case "$f" in */fuzz_work.nup) continue ;; esac
        if census "$f" >"$work/census.txt" 2>&1; then
            good=$((good + 1))
            case "$f" in */merge/norepeat.nup) norepeats=$((norepeats + 1)) ;; esac
        else
            echo "FAIL census rejects a valid archive: $(basename "$f")"
            cat "$work/census.txt"
            rc=1
        fi
    done
    # Every archive nupOpenFull refuses must fail the census. Those whose child ranges share a slot
    # (bad/fail_overlap_*, and the crafted toc/overlap_*, 1,000 dirs on the same 10,000 slots among
    # them) must fail for that, with nupOpenFull's message, before the census walks the dir graph.
    for f in "$work"/sd/nups/bad/fail_*.nup "$work"/sd/nups/toc/overlap_*.nup "$work"/sd/nups/merge/repeat.nup; do
        [ -f "$f" ] || continue
        st=0
        census "$f" >"$work/census.txt" 2>&1 || st=$?
        case $(basename "$f") in
        repeat.nup)
            # two parts naming one RomFS dir: nupOpenFull's "part 2: romfs dir 1 is part 0's too"
            if [ "$st" = 1 ] && grep -qF "  FAIL part 2: romfs dir 1 is part 0's too" "$work/census.txt"; then
                repeats=$((repeats + 1))
                bad=$((bad + 1))
            else
                echo "FAIL census exit $st for repeat.nup: want 1, for two parts naming one RomFS dir"
                cat "$work/census.txt"
                rc=1
            fi
            ;;
        fail_overlap_* | overlap_*)
            if [ "$st" = 1 ] && grep -qF "  FAIL no children[] slot in two dirs' child ranges (dir " "$work/census.txt" &&
               grep -q '^graph: not walked' "$work/census.txt"; then
                shared=$((shared + 1))
                bad=$((bad + 1))
            else
                echo "FAIL census exit $st for $(basename "$f"): want 1, for child ranges sharing a slot," \
                     "before any walk"
                cat "$work/census.txt"
                rc=1
            fi
            ;;
        *)
            if [ "$st" = 1 ]; then
                bad=$((bad + 1))
            else
                echo "FAIL census exit $st (want 1) for $(basename "$f")"
                cat "$work/census.txt"
                rc=1
            fi
            ;;
        esac
    done
    echo "census: $good valid archives pass, $bad malformed ones fail ($shared of them for child ranges sharing a slot," \
         "$repeats for two parts naming one RomFS dir)"
    if [ "$shared" = 0 ]; then
        echo "FAIL census: no archive with child ranges sharing a slot was checked (bad/fail_overlap_*, toc/overlap_*)"
        rc=1
    fi
    if [ "$repeats" = 0 ]; then
        echo "FAIL census: no archive with two parts naming one RomFS dir was checked (merge/repeat.nup)"
        rc=1
    fi
    if [ "$norepeats" = 0 ]; then
        echo "FAIL census: the layered archive whose parts name their own RomFS dirs was not checked (merge/norepeat.nup)"
        rc=1
    fi
else
    echo "SKIP census (no python3)"
fi

if [ -n "${NUP_SCALE_FILE:-}" ]; then
    "$work/nup_test" --scale "$NUP_SCALE_FILE" || rc=1
    build "$work/nup_scale" -O2 -w
    echo "without sanitizers:"
    "$work/nup_scale" --scale "$NUP_SCALE_FILE" || rc=1
fi
exit $rc

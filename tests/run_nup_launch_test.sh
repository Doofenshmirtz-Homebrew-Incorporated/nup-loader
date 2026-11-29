#!/bin/sh
# Build and run the host tests for nupRomfsScan, the pre-launch check main.c's launch_nup runs
# before it maps anything (system compiler, sanitizers on): source/nup_romfs.c against its own
# nupRomfsBuild, on archives tests/nup_pack.c writes, with codecs patched into their TOCs.
#   NUP_SCALE_FILE=<archive.nup>  also scan a real archive (read only) and compare with its build,
#                                 with and without sanitizers (timings from the latter)
set -eu
here=$(cd "$(dirname "$0")" && pwd)
src=$here/../source
work=$(mktemp -d "${TMPDIR:-/tmp}/nup_launch_test.XXXXXX")
trap 'rm -rf "$work"' EXIT INT TERM

# zstd is third-party and slow to build under the sanitizers; nothing in it is under test here.
cc -std=gnu11 -O1 -w -D_GNU_SOURCE -c -o "$work/zbic.o" "$src/zbic.c"
build() { # <out> [cflags...]
    out=$1
    shift
    cc -std=gnu11 "$@" -I "$here/host_fs_shim" -I "$src" -o "$out" \
       "$here/nup_launch_test.c" "$here/nup_pack.c" "$here/sha256_host.c" \
       "$here/host_fs_shim/host_fs.c" "$here/host_fs_shim/log_stub.c" "$here/host_fs_shim/host_crypto.c" \
       "$src/vfs_romfs.c" "$src/nup.c" "$src/nup_romfs.c" "$work/zbic.o"
}
build "$work/launch_test" -O1 -g -Wall -Wextra -fsanitize=address,undefined -fno-sanitize-recover=undefined \
      -fno-omit-frame-pointer

mkdir "$work/fx"
rc=0
"$work/launch_test" "$work/fx" || rc=1

if [ -n "${NUP_SCALE_FILE:-}" ]; then
    "$work/launch_test" --scale "$NUP_SCALE_FILE" || rc=1
    build "$work/launch_scale" -O2 -w
    echo "without sanitizers:"
    "$work/launch_scale" --scale "$NUP_SCALE_FILE" || rc=1
fi
exit $rc

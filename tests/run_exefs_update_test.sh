#!/bin/sh
# RAW exefs_update/ in source/nup.c (system compiler, sanitizers on): see tests/exefs_update_test.c.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
src=$here/../source
work=$(mktemp -d "${TMPDIR:-/tmp}/exefs_update_test.XXXXXX")
trap 'rm -rf "$work"' EXIT INT TERM

cflags="-std=gnu11 -O1 -g -Wall -Wextra -Wno-format-truncation -fsanitize=address,undefined -fno-sanitize-recover=undefined -fno-omit-frame-pointer"
cc -std=gnu11 -O1 -w -D_GNU_SOURCE -c -o "$work/zbic.o" "$src/zbic.c"
# shellcheck disable=SC2086
cc $cflags -I "$here/host_fs_shim" -I "$src" -o "$work/exefs_update_test" \
   "$here/exefs_update_test.c" "$here/host_fs_shim/host_fs.c" "$here/host_fs_shim/log_stub.c" \
   "$here/host_fs_shim/host_crypto.c" "$here/sha256_host.c" "$src/nup.c" "$work/zbic.o"
mkdir "$work/sd"
"$work/exefs_update_test" "$work/sd"

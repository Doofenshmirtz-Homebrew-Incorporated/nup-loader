#!/bin/sh
# Build and run the vfs_romfs EXT base-layer host tests (system compiler, sanitizers on), on the
# same fixture trees as the RAW golden.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/vfs_romfs_ext_test.XXXXXX")
trap 'rm -rf "$work"' EXIT INT TERM
cc -std=gnu11 -O1 -g -Wall -Wextra -fsanitize=address,undefined -fno-sanitize-recover=undefined \
   -fno-omit-frame-pointer -I "$here/host_fs_shim" -I "$here/../source" -o "$work/ext_test" \
   "$here/vfs_romfs_ext_test.c" "$here/romfs_check.c" "$here/vfs_fixtures.c" \
   "$here/host_fs_shim/host_fs.c" "$here/host_fs_shim/log_stub.c" "$here/../source/vfs_romfs.c"
"$work/ext_test" "$work/sd"

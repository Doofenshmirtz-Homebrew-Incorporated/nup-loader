#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="/tmp/home_forwarder_pkg_test"
OUT_NSP="/tmp/nup_home_fwd_test.nsp"

cc -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -g \
   -I"$ROOT/source" -I"$ROOT/tests" \
   "$ROOT/tests/home_forwarder_pkg_test.c" \
   "$ROOT/source/home_forwarder_pkg.c" \
   "$ROOT/tests/sha256_host.c" \
   -o "$BIN"

"$BIN" "$OUT_NSP"

if [ -f /tmp/sw2-nro-forwarder/verify_nsp.py ]; then
    python3 /tmp/sw2-nro-forwarder/verify_nsp.py "$OUT_NSP"
fi

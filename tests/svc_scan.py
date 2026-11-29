#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Lists the SVC numbers in the code of an NRO, an NSO or a raw AArch64 file, and flags kernel
debug SVCs: an `svc` whose immediate has a low byte of 0x60-0x6d (the kernel may take the id from
that byte, so svc #0x160 counts too).

- NRO: its .text segment. NSO: its .text, LZ4-decompressed when compressed. Anything else: the
  whole file.
- Every NSO0 image embedded anywhere in the file (nup-loader carries native boot's
  romfs-subsdk.nso in its data) is found, its .text decompressed and checked against the NSO's
  own SHA-256, and scanned too.

    python3 tests/svc_scan.py nup-loader.nro [more files...]

Exit status: 0 when no file and no embedded NSO holds a debug SVC, 1 otherwise.
"""
import hashlib
import struct
import sys


def lz4_block(src, size):
    out, i = bytearray(), 0
    while i < len(src):
        tok = src[i]
        i += 1
        n = tok >> 4
        if n == 15:
            while True:
                b = src[i]
                i += 1
                n += b
                if b != 255:
                    break
        out += src[i:i + n]
        i += n
        if i >= len(src):
            break
        off = src[i] | src[i + 1] << 8
        i += 2
        m = tok & 15
        if m == 15:
            while True:
                b = src[i]
                i += 1
                m += b
                if b != 255:
                    break
        m += 4
        for _ in range(m):
            out.append(out[-off])
    if len(out) != size:
        raise ValueError(f"LZ4 block gave {len(out)} bytes, expected {size}")
    return bytes(out)


def nso_text(d, at=0):
    """(.text, hash_ok) of the NSO0 image at offset `at` in d."""
    flags, = struct.unpack_from("<I", d, at + 0xC)
    foff, _moff, size = struct.unpack_from("<III", d, at + 0x10)
    fsize, = struct.unpack_from("<I", d, at + 0x60)
    raw = d[at + foff:at + foff + fsize]
    if not 0 < size < (1 << 28) or len(raw) != fsize:
        raise ValueError("not an NSO image")
    text = lz4_block(raw, size) if flags & 1 else raw[:size]
    return text, hashlib.sha256(text).digest() == d[at + 0xA0:at + 0xC0]


def text_of(d):
    if d[:4] == b"NSO0":
        return "NSO .text", nso_text(d)[0]
    if d[0x10:0x14] == b"NRO0":
        toff, tsize = struct.unpack_from("<II", d, 0x20)
        return "NRO .text", d[toff:toff + tsize]
    return "whole file", d


def svc_ids(code):
    return sorted({(w >> 5) & 0xFFFF for (w,) in struct.iter_unpack("<I", code[:len(code) // 4 * 4])
                   if w & 0xFFE0001F == 0xD4000001})


def debug_ids(ids):
    return [s for s in ids if 0x60 <= (s & 0xFF) <= 0x6D]


def embedded_nsos(d, skip_at0):
    at = d.find(b"NSO0")
    while at >= 0:
        if not (skip_at0 and at == 0):
            try:
                text, ok = nso_text(d, at)
                yield at, text, ok
            except (ValueError, IndexError, struct.error):
                pass  # the magic was just bytes, not an NSO header
        at = d.find(b"NSO0", at + 4)


def main(paths):
    bad = 0
    for path in paths:
        d = open(path, "rb").read()
        kind, code = text_of(d)
        ids = svc_ids(code)
        dbg = debug_ids(ids)
        bad += bool(dbg)
        print(f"{path}: {kind}, {len(ids)} SVC ids, debug: {' '.join(f'0x{s:x}' for s in dbg) or 'none'}")
        for at, text, ok in embedded_nsos(d, d[:4] == b"NSO0"):
            eids = svc_ids(text)
            edbg = debug_ids(eids)
            bad += bool(edbg) or not ok
            print(f"  embedded NSO at 0x{at:x}: {len(eids)} SVC ids, debug: "
                  f"{' '.join(f'0x{s:x}' for s in edbg) or 'none'}, .text hash {'ok' if ok else 'MISMATCH'}")
    return 1 if bad else 0


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    sys.exit(main(sys.argv[1:]))

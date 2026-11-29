#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Census of .nup archives: what the header and the TOC hold, read-only.

Reads the 0x80-byte header, the TOC, and the TLV headers of each part's metadata (plus its
type-4 version string); never any file data. Prints what the archive holds, checks it against
the rules nupOpenFull enforces (source/nup.c, nup_toc_validate), and gives the gate for serving
its RomFS from the archive (source/nup_romfs.c): every RomFS file stored (codec 0), and the dir
graph a forest. As in nupOpenFull, two dirs' child ranges sharing a slot end the checks before
any walk of the dir graph, so the census's own work stays linear in the TOC's size.

    python3 -I tests/nup_census.py <archive.nup> [<archive.nup> ...]

Exit status: 0 when every archive passes every check and the gate, 1 when one does not, 2 on a
usage or read error. Local files only.
"""
import argparse
import hashlib
import os
import struct
import sys
from collections import Counter

HDR_SIZE = 0x80
TOC_HDR = 0x30
PART_SZ = 0x40
DIR_SZ = 0x18
FILE_SZ = 0x50
NO_DIR = 0xFFFFFFFF
MAX_NAME = 0x300          # NUP_MAX_ENTRY_NAME
TOC_MIN = 0x80            # NUP_TOC_MIN
TOC_MAX = 0x10000000      # NUP_TOC_MAX
MAX_PARTS = 128
ROMFS_MAX_DEPTH = 32      # NUP_ROMFS_MAX_DEPTH: deeper dirs are added but not read
META_TYPES = {1: "npdm", 2: "nacp", 3: "icon", 4: "version", 5: "name", 6: "publisher"}
CODEC_NAMES = {0: "stored", 1: "zbic"}


class ReadError(Exception):
    pass


class Archive:
    def __init__(self, path):
        self.path = path
        self.f = open(path, "rb")
        self.size = os.fstat(self.f.fileno()).st_size

    def read(self, off, n):
        if off < 0 or n < 0 or off > self.size or n > self.size - off:
            raise ReadError(f"read 0x{off:x}+0x{n:x} past the end of the {self.size}-byte file")
        self.f.seek(off)
        data = self.f.read(n)
        if len(data) != n:
            raise ReadError(f"short read at 0x{off:x}")
        return data

    def close(self):
        self.f.close()


class Census:
    def __init__(self):
        self.rules = []      # (ok, text): what nupOpenFull enforces
        self.notes = []

    def rule(self, ok, text):
        self.rules.append((bool(ok), text))
        return bool(ok)

    def note(self, text):
        self.notes.append(text)


def esc(b):
    s = b.decode("utf-8", "backslashreplace")
    return "".join(c if c.isprintable() else f"\\x{ord(c):02x}" for c in s)


def human(n):
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if n < 1024 or unit == "TiB":
            return f"{n:.1f} {unit}" if unit != "B" else f"{n} B"
        n /= 1024.0
    return f"{n} B"


def read_meta(ar, off, size):
    """The TLV list {u32 type, u32 size, data} of a part's metadata, as the fork's
    GetDisplayVersion hook reads it: types with sizes, and the type-4 string."""
    out = []
    end = off + size
    cur = off
    for _ in range(64):
        if cur + 8 > end:
            break
        t, n = struct.unpack("<II", ar.read(cur, 8))
        data = cur + 8
        if n > end - data:
            out.append(f"{t}:truncated(0x{n:x})")
            break
        label = META_TYPES.get(t, "?")
        if t == 4 and n:
            v = ar.read(data, min(n, 16)).split(b"\0", 1)[0]
            out.append(f"{t}:{label}={esc(v)!r}")
        else:
            out.append(f"{t}:{label}(0x{n:x})")
        cur = data + n
    if cur < end and cur + 8 > end:
        out.append(f"+{end - cur} trailing bytes")
    return out


def census(path, verbose):
    c = Census()
    ar = Archive(path)
    try:
        return run(ar, c, verbose)
    finally:
        ar.close()


def run(ar, c, verbose):
    p = print
    p(f"== {ar.path}")
    p(f"file: {ar.size} bytes ({human(ar.size)})")
    if not c.rule(ar.size >= HDR_SIZE, f"a 0x{HDR_SIZE:x}-byte header (file is {ar.size} bytes)"):
        return report(c)
    hdr = ar.read(0, HDR_SIZE)
    magic = hdr[0:4]
    header_size, header_version = struct.unpack_from("<HH", hdr, 4)
    toc_off, toc_size = struct.unpack_from("<QQ", hdr, 8)
    toc_hash = hdr[0x18:0x38]
    blob_off, file_size, package_count, flags = struct.unpack_from("<QQII", hdr, 0x38)
    p(f"header: magic={magic!r} header_size=0x{header_size:x} header_version={header_version} "
      f"toc=0x{toc_off:x}+0x{toc_size:x} ({toc_size} bytes)")
    if header_version >= 1:
        p(f"        blob_off=0x{blob_off:x} file_size={file_size} packages={package_count} flags=0x{flags:x} "
          f"uuid={hdr[0x50:0x60].hex()}")
        if file_size != ar.size:
            c.note(f"header file_size {file_size} != actual size {ar.size}")
    if not c.rule(magic == b"NUP\x01", "header magic NUP\\x01"):
        return report(c)
    if not c.rule(TOC_MIN <= toc_size <= TOC_MAX, f"toc_size in 0x{TOC_MIN:x}..0x{TOC_MAX:x}"):
        return report(c)
    if not c.rule(toc_off <= ar.size and toc_size <= ar.size - toc_off, "TOC inside the file"):
        return report(c)
    toc = ar.read(toc_off, toc_size)
    if not c.rule(toc[0:4] == b"TOC\x01", "TOC magic TOC\\x01"):
        return report(c)

    if header_version >= 1 and any(toc_hash):
        digest = hashlib.sha256(toc).digest()
        hash_state = "matches the header" if digest == toc_hash else f"MISMATCH (header {toc_hash.hex()}, TOC {digest.hex()})"
    else:
        hash_state = f"not stored (header v{header_version})"
    p(f"toc hash: {hash_state}")

    part_count, = struct.unpack_from("<I", toc, 4)
    dir_count, file_count, str_off, str_size = struct.unpack_from("<QQQQ", toc, 8)
    if not c.rule(1 <= part_count <= MAX_PARTS and dir_count >= 2,
                  f"counts p={part_count} (1..{MAX_PARTS}) d={dir_count} (>= 2)"):
        return report(c)
    at = TOC_HDR
    regions = {}
    for name, count, elem in (("parts", part_count, PART_SZ), ("dirs", dir_count, DIR_SZ), ("files", file_count, FILE_SZ)):
        fits = at <= toc_size and count <= (toc_size - at) // elem
        if not c.rule(fits, f"{count} {name} fit in the TOC"):
            return report(c)
        regions[name] = at
        at += count * elem
    child_rel = at
    if not c.rule(child_rel <= str_off <= toc_size and str_size <= toc_size - str_off,
                  f"string pool 0x{str_off:x}+0x{str_size:x} between the tables (0x{child_rel:x}) and the TOC end"):
        return report(c)
    child_count = (str_off - child_rel) // 4
    if (str_off - child_rel) % 4:
        c.note(f"{(str_off - child_rel) % 4} bytes between children[] and the string pool")
    if str_off + str_size != toc_size:
        c.note(f"{toc_size - str_off - str_size} bytes after the string pool")
    nodes = dir_count + file_count
    pool = toc[str_off:str_off + str_size]
    p(f"toc: parts={part_count} dirs={dir_count} files={file_count} children={child_count} "
      f"strings={str_size} bytes (pool NUL-terminated: {'yes' if pool[-1:] == b'\0' else 'no'})")

    parts = []
    for i in range(part_count):
        (tid, root, exefs, romfs, version, kind, pflags, meta_off, meta_size) = struct.unpack_from(
            "<QIIIIBB6xQI4x16x", toc, regions["parts"] + i * PART_SZ)
        parts.append(dict(tid=tid, root=root, exefs=exefs, romfs=romfs, version=version, kind=kind,
                          flags=pflags, meta_off=meta_off, meta_size=meta_size))
    dirs = list(struct.iter_unpack("<IIIIII", toc[regions["dirs"]:regions["dirs"] + dir_count * DIR_SZ]))
    files = list(struct.iter_unpack("<IIQQQ32sB15x", toc[regions["files"]:regions["files"] + file_count * FILE_SZ]))
    children = struct.unpack_from(f"<{child_count}I", toc, child_rel) if child_count else ()

    def name_ok(off, n):
        return n <= MAX_NAME and off + n <= str_size

    def dname(i):
        return pool[dirs[i][0]:dirs[i][0] + dirs[i][1]]

    def fname(i):
        return pool[files[i][0]:files[i][0] + files[i][1]]

    bad = [i for i, d in enumerate(dirs) if not name_ok(d[0], d[1])]
    c.rule(not bad, f"every dir name inside the pool and <= {MAX_NAME} bytes" + (f" (first bad: dir {bad[0]})" if bad else ""))
    bad = [i for i, d in enumerate(dirs) if d[2] + d[3] > child_count]
    c.rule(not bad, "every dir's child range inside children[]" + (f" (first bad: dir {bad[0]})" if bad else ""))
    names_ok = all(name_ok(d[0], d[1]) for d in dirs) and all(name_ok(f[0], f[1]) for f in files)
    bad = [i for i, f in enumerate(files) if not name_ok(f[0], f[1])]
    c.rule(not bad, f"every file name inside the pool and <= {MAX_NAME} bytes" + (f" (first bad: file {bad[0]})" if bad else ""))

    codecs = Counter(f[6] for f in files)
    ext_ne = sum(1 for f in files if f[4] != f[2])
    past_eof = []
    misaligned = 0
    for i, (no, nl, size, data_off, comp, sha, codec) in enumerate(files):
        stored = comp if (codec == 1 and comp) else size
        if stored and (data_off > ar.size or stored > ar.size - data_off):
            past_eof.append((i, codec))
        if size and data_off % 16:
            misaligned += 1
    c.rule(not [i for i, codec in past_eof if codec <= 1],
           "every stored extent inside the archive" + (f" (first bad: file {past_eof[0][0]})" if past_eof else ""))
    hashed = sum(1 for f in files if any(f[5]))
    largest = max(range(file_count), key=lambda i: files[i][2]) if file_count else None

    romfs_owner = {}  # romfs dir -> the first part naming it (nupOpenFull refuses a second one)
    for i, pt in enumerate(parts):
        ok = all(v == NO_DIR or v < dir_count for v in (pt["exefs"], pt["romfs"]))
        c.rule(ok, f"part {i}: exefs/romfs dir valid or absent")
        r = pt["romfs"]
        if r != NO_DIR and r < dir_count:
            j = romfs_owner.setdefault(r, i)
            c.rule(j == i, f"part {i}: romfs dir {r} is part {j}'s too" if j != i
                   else f"part {i}: romfs dir {r} named by no earlier part")
        if pt["meta_size"]:
            c.rule(pt["meta_off"] <= ar.size and pt["meta_size"] <= ar.size - pt["meta_off"],
                   f"part {i}: metadata inside the archive")

    # No slot of children[] in two dirs' child ranges, a 0-count range claiming none. Checked as
    # nup_toc_validate does, and reported as it does: dir by dir, each marking its slots, until one
    # finds a slot already taken. Up to there the ranges are disjoint, so this reads child_count
    # slots at most. Every walk below reads each dir's range, which on shared ranges would cost dirs
    # x slots, so a TOC that fails this stops here. A range that runs past children[] has failed
    # the "child range inside children[]" rule already; it is skipped here, as in the walks.
    taken = bytearray(child_count)
    shared = ""
    for i, d in enumerate(dirs):
        first, n = d[2], d[3]
        if n == 0 or first + n > child_count:
            continue
        slot = taken.find(1, first, first + n)
        if slot >= 0:
            o = next(j for j in range(i) if 0 < dirs[j][3] and dirs[j][2] <= slot < dirs[j][2] + dirs[j][3]
                     and dirs[j][2] + dirs[j][3] <= child_count)
            shared = (f" (dir {i}: children {first}+{n} overlap dir {o}'s {dirs[o][2]}+{dirs[o][3]} "
                      f"at slot {slot})")
            break
        taken[first:first + n] = b"\x01" * n
    del taken
    if not c.rule(not shared, "no children[] slot in two dirs' child ranges" + shared):
        p("graph: not walked, since two dirs' child ranges share a slot")
        return report(c)

    # The dir graph, with the same rules nup_toc_validate applies, but every violation counted.
    parent = [None] * dir_count
    indeg = [0] * dir_count
    file_refs = [0] * file_count
    bad_ids = empty_names = root_refs = 0
    max_children = (0, 0)
    child_ranges_ok = all(d[2] + d[3] <= child_count for d in dirs)
    for i, d in enumerate(dirs):
        if d[2] + d[3] > child_count:
            continue
        if d[3] > max_children[0]:
            max_children = (d[3], i)
        for cid in children[d[2]:d[2] + d[3]]:
            if cid >= nodes:
                bad_ids += 1
                continue
            nlen = dirs[cid][1] if cid < dir_count else files[cid - dir_count][1]
            if nlen == 0:
                empty_names += 1
            if cid < dir_count:
                if cid == 0:
                    root_refs += 1
                indeg[cid] += 1
                if parent[cid] is None:
                    parent[cid] = i
            else:
                file_refs[cid - dir_count] += 1
    twice = sum(1 for v in indeg if v > 1)
    c.rule(bad_ids == 0, f"every child id below dir_count + file_count ({bad_ids} bad)")
    c.rule(empty_names == 0, f"every child has a name ({empty_names} empty)")
    c.rule(root_refs == 0, f"the root dir is nobody's child ({root_refs} references)")
    c.rule(twice == 0, f"each dir is a child of one dir at most ({twice} have more)")
    reached = [False] * dir_count
    stack = [i for i in range(dir_count) if indeg[i] == 0]
    for i in stack:
        reached[i] = True
    while stack:
        i = stack.pop()
        d = dirs[i]
        if d[2] + d[3] > child_count:
            continue
        for cid in children[d[2]:d[2] + d[3]]:
            if cid < dir_count and not reached[cid]:
                reached[cid] = True
                stack.append(cid)
    on_cycle = dir_count - sum(reached)
    forest = bad_ids == 0 and root_refs == 0 and twice == 0 and on_cycle == 0 and child_ranges_ok
    c.rule(on_cycle == 0, f"no dir on or below a cycle ({on_cycle} are)")

    def dpath(i, limit=64):
        out = []
        while i is not None and limit:
            out.append(esc(dname(i)) if names_ok else f"#{i}")
            i = parent[i] if i != 0 else None
            limit -= 1
        return "/".join(reversed(out)) or "/"

    roots = [i for i in range(dir_count) if indeg[i] == 0]
    part_roots = {pt["root"] for pt in parts}
    stray = [i for i in roots if i not in part_roots]
    p(f"graph: {'a forest' if forest else 'NOT a forest'}; {len(roots)} parentless dirs ({len(stray)} not a part's root), "
      f"{sum(1 for v in file_refs if v > 1)} files listed twice, {sum(1 for v in file_refs if v == 0)} files in no dir")
    if max_children[0]:
        p(f"most children in one dir: {max_children[0]} in {dpath(max_children[1]) if forest else '#%d' % max_children[1]}")
    p("codecs: " + ", ".join(f"{k} ({CODEC_NAMES.get(k, 'unknown')}): {v}" for k, v in sorted(codecs.items())))
    p(f"extent_size != size: {ext_ne}; extents past EOF: {len(past_eof)}; data not 16-aligned: {misaligned}; "
      f"files with a stored sha256: {hashed}")
    if largest is not None:
        p(f"largest file: {files[largest][2]} bytes ({human(files[largest][2])}), "
          f"'{esc(fname(largest)) if names_ok else '#%d' % largest}' (file {largest})")

    # Each part: its ExeFS listing, its RomFS shape. Only walked on a forest (with names in range).
    gate_ok = forest and names_ok
    for i, pt in enumerate(parts):
        meta = ""
        if pt["meta_size"]:
            try:
                meta = " meta=[" + ", ".join(read_meta(ar, pt["meta_off"], pt["meta_size"])) + "]"
            except ReadError as e:
                meta = f" meta=(unreadable: {e})"
        p(f"part[{i}]: tid={pt['tid']:016x} kind={pt['kind']} flags=0x{pt['flags']:x} version={pt['version']} "
          f"root={pt['root']} exefs={fmt_dir(pt['exefs'])} romfs={fmt_dir(pt['romfs'])}{meta}")
        if not (forest and names_ok):
            continue
        if pt["exefs"] != NO_DIR and pt["exefs"] < dir_count:
            d = dirs[pt["exefs"]]
            names = []
            for cid in children[d[2]:d[2] + d[3]]:
                if cid >= dir_count:
                    f = files[cid - dir_count]
                    names.append(f"{esc(fname(cid - dir_count))}({f[2]}{'' if f[6] == 0 else ', codec %d' % f[6]})")
            p(f"  exefs: {len(names)} files: " + " ".join(names))
        if pt["romfs"] != NO_DIR and pt["romfs"] < dir_count:
            st = walk_romfs(dirs, files, children, dir_count, pool, pt["romfs"])
            p(f"  romfs: {st['dirs']} dirs, {st['files']} files, {st['bytes']} bytes ({human(st['bytes'])}), "
              f"max depth {st['depth']}" + (f" (dirs past {ROMFS_MAX_DEPTH} levels are not read)" if st["depth"] > ROMFS_MAX_DEPTH else "")
              + ", codecs " + ", ".join(f"{k}: {v}" for k, v in sorted(st["codecs"].items())))
            if st["dot_names"]:
                c.note(f"part {i}: {st['dot_names']} entries named '.' or '..' (skipped by the walk)")
            if st["dup_names"]:
                c.note(f"part {i}: {st['dup_names']} names repeated within a dir")
            if any(k != 0 for k in st["codecs"]):
                gate_ok = False
    if verbose:
        for i, d in enumerate(dirs[:32]):
            p(f"  dir[{i}] '{esc(dname(i)) if names_ok else '?'}' children {d[2]}+{d[3]}")
    return report(c, gate_ok)


def fmt_dir(v):
    return "none" if v == NO_DIR else str(v)


def walk_romfs(dirs, files, children, dir_count, pool, root):
    st = dict(dirs=0, files=0, bytes=0, depth=0, codecs=Counter(), dot_names=0, dup_names=0)
    stack = [(root, 0)]
    while stack:
        i, depth = stack.pop()
        st["depth"] = max(st["depth"], depth)
        d = dirs[i]
        seen = set()
        for cid in children[d[2]:d[2] + d[3]]:
            if cid < dir_count:
                nm = pool[dirs[cid][0]:dirs[cid][0] + dirs[cid][1]]
                key = (0, nm)
                st["dirs"] += 1
                stack.append((cid, depth + 1))
            else:
                f = files[cid - dir_count]
                nm = pool[f[0]:f[0] + f[1]]
                key = (1, nm)
                st["files"] += 1
                st["bytes"] += f[2]
                st["codecs"][f[6]] += 1
            if nm in (b".", b".."):
                st["dot_names"] += 1
            if key in seen:
                st["dup_names"] += 1
            seen.add(key)
    return st


def report(c, gate_ok=False):
    failed = [t for ok, t in c.rules if not ok]
    print(f"checks nupOpenFull makes: {len(c.rules) - len(failed)} of {len(c.rules)} pass")
    for t in failed:
        print(f"  FAIL {t}")
    for t in c.notes:
        print(f"  note: {t}")
    gate = gate_ok and not failed
    print(f"gate for serving the RomFS (every RomFS file codec 0, dir graph a forest): {'PASS' if gate else 'FAIL'}")
    return 0 if gate else 1


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("archives", nargs="+")
    ap.add_argument("-v", "--verbose", action="store_true", help="also list the first 32 dirs")
    a = ap.parse_args()
    rc = 0
    for path in a.archives:
        try:
            r = census(path, a.verbose)
        except (OSError, ReadError) as e:
            print(f"{path}: {e}", file=sys.stderr)
            return 2
        rc = max(rc, r)
    return rc


if __name__ == "__main__":
    sys.exit(main())

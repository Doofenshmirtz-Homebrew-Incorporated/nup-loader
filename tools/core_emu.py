#!/usr/bin/env python3
"""Replay a function from a nup-loader core snapshot (core.bin) in Unicorn.

The loader writes the snapshot with the `core_ctor=N` quirk right before compat2's
DT_INIT_ARRAY[N] (nupDiagCoreSnapshot, source/diag.c). On the console a CPU fault in
that process never reaches an in-process handler, so this replays the same call here
and reports the first faulting instruction, unmapped access or SVC.

    python3 tools/core_emu.py core.bin [--max-insns N] [--svc-continue] [--trace N]

Needs: pip install unicorn capstone
"""
import argparse
import struct
import sys

from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs
from unicorn import (UC_ARCH_ARM64, UC_HOOK_BLOCK, UC_HOOK_CODE, UC_HOOK_INTR, UC_HOOK_MEM_FETCH_UNMAPPED,
                     UC_HOOK_MEM_READ_UNMAPPED, UC_HOOK_MEM_WRITE_UNMAPPED,
                     UC_HOOK_MEM_FETCH_PROT, UC_HOOK_MEM_WRITE_PROT, UC_HOOK_MEM_READ_PROT,
                     UC_MODE_ARM, UC_PROT_ALL, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE, Uc,
                     UcError)
from unicorn import unicorn_const as ucc
from unicorn.arm64_const import (UC_ARM64_REG_LR, UC_ARM64_REG_PC, UC_ARM64_REG_SP,
                                 UC_ARM64_REG_TPIDR_EL0, UC_ARM64_REG_TPIDRRO_EL0,
                                 UC_ARM64_REG_X0, UC_ARM64_REG_X29, UC_CPU_ARM64_MAX)

PAGE = 0x1000
REGION_FLAG = 0x80000000
SENTINEL = 0x7ff0000000  # return address: reaching it means the function returned


def load(path):
    b = open(path, "rb").read()
    if b[:8] != b"NUPCORE1":
        sys.exit("not a NUPCORE1 snapshot")
    entry, sp, fp, lr, tpidr, tpidrro = struct.unpack_from("<6Q", b, 8)
    off = 8 + 48
    (count,) = struct.unpack_from("<I", b, off)
    off += 4
    mods = []
    for _ in range(count):
        name = b[off:off + 32].split(b"\0")[0].decode()
        base, size = struct.unpack_from("<QQ", b, off + 32)
        mods.append((name, base, size))
        off += 48
    regions, runs = [], []
    while True:
        addr, length, perm, typ = struct.unpack_from("<QQII", b, off)
        off += 24
        if addr == 0 and length == 0:
            break
        if perm & REGION_FLAG:
            regions.append((addr, length, perm & ~REGION_FLAG, typ))
        else:
            runs.append((addr, b[off:off + length]))
            off += length
    regs = dict(entry=entry, sp=sp, fp=fp, lr=lr, tpidr=tpidr, tpidrro=tpidrro)
    return regs, mods, regions, runs


def symbolize(mods, addr):
    for name, base, size in mods:
        if base <= addr < base + size:
            return "%s+0x%x" % (name, addr - base)
    return hex(addr)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("core")
    ap.add_argument("--max-insns", type=int, default=50_000_000)
    ap.add_argument("--svc-continue", action="store_true",
                    help="treat SVCs as returning 0 instead of stopping")
    ap.add_argument("--trace", type=int, default=40, help="basic blocks to show before a stop")
    ap.add_argument("--alloc", action="append", default=[], metavar="FN=MODULE+OFF",
                    help="replace an allocator function (malloc, free, calloc, realloc, "
                         "aligned_alloc) with a bump allocator, e.g. malloc=main+0x116d790")
    args = ap.parse_args()

    regs, mods, regions, runs = load(args.core)
    print("entry %s  sp=%#x tpidr_el0=%#x tpidrro_el0=%#x" % (
        symbolize(mods, regs["entry"]), regs["sp"], regs["tpidr"], regs["tpidrro"]))

    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM, cpu=UC_CPU_ARM64_MAX)
    for addr, length, perm, _typ in regions:
        prot = (UC_PROT_READ if perm & 1 else 0) | (UC_PROT_WRITE if perm & 2 else 0) | \
               (UC_PROT_EXEC if perm & 4 else 0)
        uc.mem_map(addr, length, prot or UC_PROT_READ)
    for addr, data in runs:
        uc.mem_write(addr, data)
    uc.mem_map(SENTINEL, PAGE, UC_PROT_ALL)

    uc.reg_write(UC_ARM64_REG_PC, regs["entry"])
    uc.reg_write(UC_ARM64_REG_SP, (regs["sp"] - 0x400) & ~0xf)  # below the snapshot's frame
    uc.reg_write(UC_ARM64_REG_X29, 0)
    uc.reg_write(UC_ARM64_REG_LR, SENTINEL)
    uc.reg_write(UC_ARM64_REG_TPIDR_EL0, regs["tpidr"])
    uc.reg_write(UC_ARM64_REG_TPIDRRO_EL0, regs["tpidrro"])

    # Bump allocator standing in for allocator functions (--alloc).
    heap = {"base": 0x7ff1000000, "next": 0x7ff1000000, "size": 0x10000000}
    uc.mem_map(heap["base"], heap["size"], UC_PROT_READ | UC_PROT_WRITE)
    stubs = {}
    for spec in args.alloc:
        fn, where = spec.split("=")
        mod, off = where.split("+")
        base = next(b for n, b, _s in mods if n == mod)
        stubs[base + int(off, 16)] = fn

    def bump(n, align=16):
        p = (heap["next"] + align - 1) & ~(align - 1)
        heap["next"] = p + max(n, 1)
        return p

    def on_code(u, addr, size, _):
        fn = stubs.get(addr)
        if not fn:
            return
        x0, x1 = u.reg_read(UC_ARM64_REG_X0), u.reg_read(UC_ARM64_REG_X0 + 1)
        if fn == "malloc":
            r = bump(x0)
        elif fn == "calloc":
            r = bump(x0 * x1)  # fresh mapping is zeroed
        elif fn == "aligned_alloc":
            r = bump(x1, max(x0, 16))
        elif fn == "realloc":
            r = bump(x1)
            if x0:
                u.mem_write(r, bytes(u.mem_read(x0, min(x1, heap["next"] - x0))))
        else:  # free
            r = 0
        print("  %s(%#x, %#x) -> %#x  [from %s]" % (fn, x0, x1, r,
              symbolize(mods, u.reg_read(UC_ARM64_REG_LR))))
        u.reg_write(UC_ARM64_REG_X0, r)
        u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))

    cs = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    blocks = []
    state = {"stop": None}

    def on_block(u, addr, size, _):
        blocks.append(addr)
        if len(blocks) > args.trace:
            blocks.pop(0)
        if addr == SENTINEL:
            state["stop"] = "function returned (x0=%#x)" % u.reg_read(UC_ARM64_REG_X0)
            u.emu_stop()

    def on_bad_mem(u, access, addr, size, value, _):
        pc = u.reg_read(UC_ARM64_REG_PC)
        kind = {ucc.UC_MEM_READ_UNMAPPED: "read", ucc.UC_MEM_WRITE_UNMAPPED: "write",
                ucc.UC_MEM_FETCH_UNMAPPED: "fetch", ucc.UC_MEM_READ_PROT: "read(prot)",
                ucc.UC_MEM_WRITE_PROT: "write(prot)", ucc.UC_MEM_FETCH_PROT: "fetch(prot)"}
        state["stop"] = "FAULT: %s of %d byte(s) at %#x (%s) by pc=%s" % (
            kind.get(access, str(access)), size, addr, symbolize(mods, addr),
            symbolize(mods, pc))
        return False

    def on_intr(u, intno, _):
        pc = u.reg_read(UC_ARM64_REG_PC) - 4
        insn = int.from_bytes(u.mem_read(pc, 4), "little")
        if (insn & 0xFFE0001F) == 0xD4000001:
            imm = (insn >> 5) & 0xFFFF
            if args.svc_continue:
                print("  svc #%#x at %s -> faked 0" % (imm, symbolize(mods, pc)))
                u.reg_write(UC_ARM64_REG_X0, 0)
                return
            state["stop"] = "SVC #%#x at %s (rerun with --svc-continue to fake it)" % (
                imm, symbolize(mods, pc))
        else:
            state["stop"] = "exception %d at %s (insn %08x)" % (intno, symbolize(mods, pc), insn)
        u.emu_stop()

    uc.hook_add(UC_HOOK_BLOCK, on_block)
    uc.hook_add(UC_HOOK_MEM_READ_UNMAPPED | UC_HOOK_MEM_WRITE_UNMAPPED |
                UC_HOOK_MEM_FETCH_UNMAPPED | UC_HOOK_MEM_READ_PROT |
                UC_HOOK_MEM_WRITE_PROT | UC_HOOK_MEM_FETCH_PROT, on_bad_mem)
    uc.hook_add(UC_HOOK_INTR, on_intr)
    for a in stubs:
        uc.hook_add(UC_HOOK_CODE, on_code, begin=a, end=a)

    try:
        uc.emu_start(regs["entry"], SENTINEL, count=args.max_insns)
    except UcError as e:
        if not state["stop"]:
            state["stop"] = "unicorn error %s at pc=%s" % (
                e, symbolize(mods, uc.reg_read(UC_ARM64_REG_PC)))
    if not state["stop"] and uc.reg_read(UC_ARM64_REG_PC) == SENTINEL:
        state["stop"] = "function returned (x0=%#x)" % uc.reg_read(UC_ARM64_REG_X0)
    if not state["stop"]:
        state["stop"] = "instruction limit reached at pc=%s" % symbolize(
            mods, uc.reg_read(UC_ARM64_REG_PC))

    print("last %d basic blocks:" % len(blocks))
    for a in blocks:
        print("  " + symbolize(mods, a))
    pc = uc.reg_read(UC_ARM64_REG_PC)
    try:
        code = bytes(uc.mem_read(pc, 4))
        for i in cs.disasm(code, pc):
            print("at pc: %s  %s %s" % (symbolize(mods, pc), i.mnemonic, i.op_str))
    except UcError:
        pass
    gprs = [uc.reg_read(UC_ARM64_REG_X0 + k) for k in range(29)]  # x0..x28 are contiguous
    gprs += [uc.reg_read(UC_ARM64_REG_X29), uc.reg_read(UC_ARM64_REG_LR)]
    for r in range(0, 31, 4):
        print("  " + "  ".join("x%-2d=%016x" % (k, gprs[k]) for k in range(r, min(r + 4, 31))))
    print(state["stop"])


if __name__ == "__main__":
    main()

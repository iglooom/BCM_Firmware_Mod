#!/usr/bin/env python3
"""Assemble and round-trip the three ignition-off/output-hold VLE caves.

Target: JV6T-14C094-AD only.  Every hook is guarded against exact OEM bytes and
every proposed cave byte is required to be 0xFF in flash_merged.bin.
"""
import json
import os
import sys
import traceback

os.environ["GHIDRA_INSTALL_DIR"] = "/opt/ghidra"
import jpype
import pyghidra

pyghidra.start()
from ghidra.app.cmd.disassemble import DisassembleCommand
from ghidra.app.plugin.assembler import Assemblers
from ghidra.app.plugin.assembler.sleigh.sem import AssemblyPatternBlock
from ghidra.base.project import GhidraProject
from ghidra.program.model.address import AddressSet
from ghidra.program.model.lang import RegisterValue
from java.math import BigInteger

ROOT = "/home/gl/Projects/ford/BCM/Research"
HERE = os.path.join(ROOT, "work", "ign-relay")
PROJECT = os.path.join(ROOT, "ghidra_proj")
PROGRAM = "flash_merged.bin"
OUT = os.path.join(HERE, "hold_outputs_blobs.json")

MAGIC = 0xA55A3CC3
OFF_TICK_LIMIT = 500
SCRATCH = 0x40011100

HOOK_LATCH = 0x000452A8
RET_LATCH = 0x000452AC
OEM_LATCH = bytes.fromhex("30E73D0F")       # e_lbz r7,0x3d0f(r7)
CAVE_LATCH = 0x0011C000

HOOK_PCM = 0x00042F54
HAL_GPDO = 0x0003B4D2
OEM_PCM = bytes.fromhex("79FF857E")         # e_b 0x3b4d2
CAVE_PCM = 0x0011C100

HOOK_IGN = 0x0006A69A
RET_IGN = 0x0006A69E
OEM_IGN = bytes.fromhex("7068E000")         # e_lis r3,0x4000
CAVE_IGN = 0x0011C180

project = GhidraProject.openProject(PROJECT, "BCM_C1MCA", False)
program = project.openProgram("/", PROGRAM, False)
af = program.getAddressFactory().getDefaultAddressSpace()
A = lambda x: af.getAddress(x)
asm = Assemblers.getAssembler(program.getLanguage())
JB = jpype.JArray(jpype.JByte)
CTX = AssemblyPatternBlock.fromBytes(0, JB([0x20, 0, 0, 0]))


def asm1(addr, line):
    return bytes(int(x) & 0xFF for x in asm.assembleLine(A(addr), line, CTX))


def jb(data):
    return JB([b if b < 128 else b - 256 for b in data])


def assemble_items(base, items, external):
    """Two-pass assembler for strings and (kind,label) pseudo-items."""
    def pseudo_line(item, addr, labels, sizing=False):
        kind = item[0]
        if kind == "LBL":
            return None
        target = addr + 0x40 if sizing else (
            labels[item[1]] if item[1] in labels else external[item[1]])
        op = {"BEQ": "e_beq cr0", "BNE": "e_bne cr0",
              "BGE": "e_bge cr0", "B": "e_b"}[kind]
        return "%s,0x%X" % (op, target) if kind != "B" else "%s 0x%X" % (op, target)

    labels = {}
    addrs = []
    pos = base
    for item in items:
        if isinstance(item, tuple) and item[0] == "LBL":
            labels[item[1]] = pos
        addrs.append(pos)
        if isinstance(item, tuple):
            line = pseudo_line(item, pos, labels, sizing=True)
            if line is not None:
                pos += len(asm1(pos, line))
        else:
            pos += len(asm1(pos, item))

    blob = bytearray()
    listing = []
    for item, addr in zip(items, addrs):
        if isinstance(item, tuple):
            line = pseudo_line(item, addr, labels)
            if line is None:
                continue
        else:
            line = item
        encoded = asm1(addr, line)
        blob += encoded
        listing.append((addr, line, encoded.hex().upper()))
    return bytes(blob), pos, listing


def build_latch():
    items = [
        "e_lbz r7,0x3d0f(r7)",                 # displaced OEM load
        "e_lis r3,0x4001", "e_add16i r3,r3,0x1100",
        "e_lwz r4,0x0(r3)",
        "e_lis r3,0xA55A", "e_or2i r3,0x3CC3", "cmplw r4,r3",
        ("BNE", "DISARMED"),
        "e_or2i r7,0x0044",                    # only D0F.b2/b6
        "e_lis r3,0x4001", "e_add16i r3,r3,0x1100",
        "se_li r4,0x1", "e_stb r4,0x5(r3)",
        ("B", "RETURN"),
        ("LBL", "DISARMED"),
        "e_lis r3,0x4001", "e_add16i r3,r3,0x1100",
        "se_li r4,0x0", "e_stb r4,0x5(r3)",
        ("LBL", "RETURN"), ("B", "RET"),
    ]
    return assemble_items(CAVE_LATCH, items, {"RET": RET_LATCH})


def build_pcm():
    items = [
        "e_stwu r1,-0x10(r1)",
        "e_stw r5,0x8(r1)", "e_stw r6,0xc(r1)",
        "e_lis r5,0x4001", "e_add16i r5,r5,0x1100", "e_lwz r5,0x0(r5)",
        "e_lis r6,0xA55A", "e_or2i r6,0x3CC3", "cmplw r5,r6",
        ("BNE", "RESTORE"), "se_li r4,0x1",
        ("LBL", "RESTORE"),
        "e_lwz r5,0x8(r1)", "e_lwz r6,0xc(r1)", "e_add16i r1,r1,0x10",
        ("B", "HAL"),
    ]
    return assemble_items(CAVE_PCM, items, {"HAL": HAL_GPDO})


def build_ign():
    items = [
        # r4=scratch base; r0/r3/r4 are dead/reset in the stock epilogue.
        "e_lis r4,0x4001", "e_add16i r4,r4,0x1100",
        "e_lbz r0,0x4(r4)", "se_cmpi r0,0x0", ("BNE", "MODE_NONZERO"),
        # MODE_REQ=0 explicitly rearms the bounded interval.
        "se_li r0,0x0", "e_stb r0,0x6(r4)", "e_sth r0,0x8(r4)",
        ("B", "PASS"),
        ("LBL", "MODE_NONZERO"),
        "se_cmpi r0,0x1", ("BNE", "PASS"),
        "e_lwz r0,0x0(r4)",
        "e_lis r3,0xA55A", "e_or2i r3,0x3CC3", "cmplw r0,r3",
        ("BNE", "RESET_TICKS"),
        "e_lbz r0,0x5(r4)", "se_cmpi r0,0x1", ("BNE", "RESET_TICKS"),
        "e_lbz r0,0x6(r4)", "se_cmpi r0,0x0", ("BNE", "PASS"),
        "e_lhz r0,0x8(r4)", "e_cmpl16i. r0,0x01f4", ("BGE", "EXPIRE"),
        "e_addi r0,r0,0x1", "e_sth r0,0x8(r4)", "se_li r5,0x1",
        ("B", "PASS"),
        ("LBL", "RESET_TICKS"),
        "se_li r0,0x0", "e_sth r0,0x8(r4)", ("B", "PASS"),
        ("LBL", "EXPIRE"),
        "se_li r0,0x1", "e_stb r0,0x6(r4)",
        "se_li r0,0x0", "e_sth r0,0x8(r4)",
        ("LBL", "PASS"),
        "e_lis r3,0x4000",                     # displaced OEM instruction
        ("B", "RET"),
    ]
    return assemble_items(CAVE_IGN, items, {"RET": RET_IGN})


def read_bytes(addr, size):
    buf = JB(size)
    n = program.getMemory().getBytes(A(addr), buf)
    if n != size:
        raise AssertionError("short read at 0x%X: %d/%d" % (addr, n, size))
    return bytes(int(x) & 0xFF for x in buf)


def main():
    blobs = {}
    builds = [
        ("latch", HOOK_LATCH, OEM_LATCH, CAVE_LATCH, build_latch()),
        ("pcm", HOOK_PCM, OEM_PCM, CAVE_PCM, build_pcm()),
        ("ign", HOOK_IGN, OEM_IGN, CAVE_IGN, build_ign()),
    ]

    for name, hook_addr, oem, cave_addr, built in builds:
        cave, end, source_listing = built
        hook = asm1(hook_addr, "e_b 0x%X" % cave_addr)
        if len(hook) != 4:
            raise AssertionError("%s hook length %d" % (name, len(hook)))
        got = read_bytes(hook_addr, len(oem))
        if got != oem:
            raise AssertionError("%s hook guard @0x%X: %s != %s" %
                                 (name, hook_addr, got.hex(), oem.hex()))
        cave_old = read_bytes(cave_addr, len(cave))
        if cave_old != b"\xFF" * len(cave):
            raise AssertionError("%s cave @0x%X is not virgin FF" %
                                 (name, cave_addr))
        blobs[name] = {
            "hook_addr": hook_addr, "hook": list(hook),
            "oem_hook": list(oem), "cave_addr": cave_addr,
            "cave": list(cave), "cave_len": len(cave), "cave_end": end,
            "source_listing": source_listing,
        }
        print("%-6s hook=0x%06X cave=0x%06X..0x%06X len=%d" %
              (name, hook_addr, cave_addr, end, len(cave)))

    spans = sorted((v["cave_addr"], v["cave_end"], k)
                   for k, v in blobs.items())
    for (_, end0, name0), (start1, _, name1) in zip(spans, spans[1:]):
        if end0 > start1:
            raise AssertionError("cave overlap %s/%s" % (name0, name1))

    # Round-trip all hooks and caves inside a rolled-back transaction.
    mem = program.getMemory()
    listing = program.getListing()
    ctxreg = program.getLanguage().getContextBaseRegister()
    ctx = program.getProgramContext()
    vle = RegisterValue(ctxreg, BigInteger("20000000", 16),
                        BigInteger("FFFFFFFF", 16))
    tx = program.startTransaction("hold-output roundtrip")
    try:
        for name, blob in blobs.items():
            c = blob["cave_addr"]
            cave = bytes(blob["cave"])
            h = blob["hook_addr"]
            hook = bytes(blob["hook"])
            listing.clearCodeUnits(A(c), A(c + len(cave) - 1), False)
            listing.clearCodeUnits(A(h), A(h + len(hook) - 1), False)
            ctx.setRegisterValue(A(c), A(c + len(cave) + 4), vle)
            mem.setBytes(A(c), jb(cave))
            mem.setBytes(A(h), jb(hook))
            DisassembleCommand(A(c), AddressSet(A(c), A(c + len(cave) - 1)), True).applyTo(program)
            DisassembleCommand(A(h), AddressSet(A(h), A(h + len(hook) - 1)), True).applyTo(program)
            insns = list(listing.getInstructions(
                AddressSet(A(c), A(c + len(cave) - 1)), True))
            decoded = b"".join(bytes(int(x) & 0xFF for x in ins.getBytes())
                               for ins in insns)
            if decoded != cave:
                raise AssertionError("%s cave round-trip bytes mismatch" % name)
            htxt = str(listing.getInstructionAt(A(h))).lower()
            if "%x" % c not in htxt.replace("0x", ""):
                raise AssertionError("%s hook target mismatch: %s" % (name, htxt))
            blob["disassembly"] = [
                {"addr": ins.getAddress().getOffset(),
                 "bytes": bytes(int(x) & 0xFF for x in ins.getBytes()).hex(),
                 "text": str(ins)} for ins in insns]
            print("  %s round-trip PASS (%d instructions)" % (name, len(insns)))
    finally:
        program.endTransaction(tx, False)

    payload = {
        "target": "JV6T-14C094-AD",
        "magic": MAGIC,
        "off_tick_limit": OFF_TICK_LIMIT,
        "scratch": {
            "arm": SCRATCH, "mode_req": SCRATCH + 4,
            "latch_hook_seen": SCRATCH + 5,
            "off_expired": SCRATCH + 6, "reserved": SCRATCH + 7,
            "off_ticks": SCRATCH + 8,
        },
        "hooks": blobs,
    }
    with open(OUT, "w") as fh:
        json.dump(payload, fh, indent=1)
    print("saved", OUT)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        traceback.print_exc()
        sys.exit(1)
    finally:
        project.close()

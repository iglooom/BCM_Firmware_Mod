#!/usr/bin/env python3
"""Assemble V3's measured two-pulse Start/Stop-button waveform."""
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
HOOK = 0x0006A78A
RET = 0x0006A78E
CAVE = 0x0011C180
OEM = bytes.fromhex("1F9C3BAC")  # e_add16i r28,r28,0x3bac
MAGIC = 0xA55A3CC3
PRESS_TICKS = 3
GAP_TICKS = 18
TOTAL_TICKS = PRESS_TICKS * 2 + GAP_TICKS
OUT = os.path.join(HERE, "virtual_button_v3_blobs.json")

project = GhidraProject.openProject(os.path.join(ROOT, "ghidra_proj"),
                                    "BCM_C1MCA", False)
program = project.openProgram("/", "flash_merged.bin", False)
af = program.getAddressFactory().getDefaultAddressSpace()
A = lambda x: af.getAddress(x)
asm = Assemblers.getAssembler(program.getLanguage())
JB = jpype.JArray(jpype.JByte)
CTX = AssemblyPatternBlock.fromBytes(0, JB([0x20, 0, 0, 0]))


def asm1(addr, line):
    return bytes(int(x) & 0xFF for x in asm.assembleLine(A(addr), line, CTX))


def jb(data):
    return JB([x if x < 128 else x - 256 for x in data])


def assemble(base, items):
    def line_for(item, addr, labels, sizing=False):
        if not isinstance(item, tuple):
            return item
        kind = item[0]
        if kind == "LBL":
            return None
        if kind == "RET":
            return "e_b 0x%X" % RET
        target = addr + 0x40 if sizing else labels[item[1]]
        op = {"BEQ": "e_beq cr0", "BNE": "e_bne cr0",
              "BGE": "e_bge cr0", "BGT": "e_bgt cr0", "B": "e_b"}[kind]
        return "%s,0x%X" % (op, target) if kind != "B" \
            else "%s 0x%X" % (op, target)

    labels, addrs = {}, []
    pos = base
    for item in items:
        if isinstance(item, tuple) and item[0] == "LBL":
            labels[item[1]] = pos
        addrs.append(pos)
        line = line_for(item, pos, labels, sizing=True)
        if line is not None:
            pos += len(asm1(pos, line))
    blob = bytearray()
    for item, addr in zip(items, addrs):
        line = line_for(item, addr, labels)
        if line is not None:
            blob += asm1(addr, line)
    return bytes(blob), pos


def main():
    # r0 is live at RET; r3/r4 are conservatively preserved. r28 is the
    # intentional result: OEM 0x40003BAC or scratch button shadow 0x4001110B.
    items = [
        "e_stwu r1,-0x20(r1)",
        "e_stw r0,0x8(r1)", "e_stw r3,0xc(r1)", "e_stw r4,0x10(r1)",
        "e_lis r3,0x4001", "e_add16i r3,r3,0x1100",
        "e_lwz r4,0x0(r3)",
        "e_lis r0,0xA55A", "e_or2i r0,0x3CC3", "cmplw r4,r0",
        ("BNE", "DISARMED"),
        "se_li r4,0x1", "e_stb r4,0xa(r3)",       # hook_seen=1
        "e_lbz r4,0x4(r3)", "se_cmpi r4,0x0", ("BNE", "MODE_NONZERO"),
        "se_li r4,0x0", "e_stb r4,0x6(r3)", "e_sth r4,0x8(r3)",
        ("B", "OEM_PTR"),
        ("LBL", "MODE_NONZERO"),
        "se_cmpi r4,0x1", ("BNE", "OEM_PTR"),
        "e_lbz r4,0x6(r3)", "se_cmpi r4,0x0", ("BNE", "OEM_PTR"),
        "e_lhz r4,0x8(r3)", "e_cmpl16i. r4,0x0018", ("BGE", "EXPIRE"),
        "e_addi r4,r4,0x1", "e_sth r4,0x8(r3)",
        # Counts 1..3 = first press; 4..21 = OEM gap; 22..24 = second press.
        "e_cmpl16i. r4,0x0003", ("BGT", "CHECK_SECOND"), ("B", "PRESS"),
        ("LBL", "CHECK_SECOND"),
        "e_cmpl16i. r4,0x0016", ("BGE", "PRESS"), ("B", "OEM_PTR"),
        ("LBL", "PRESS"),
        "se_li r4,0x2", "e_stb r4,0xb(r3)",
        "e_addi r28,r3,0xb",                       # substitute pointer
        ("B", "RESTORE"),
        ("LBL", "EXPIRE"),
        "se_li r4,0x1", "e_stb r4,0x6(r3)",
        "se_li r4,0x0", "e_sth r4,0x8(r3)",
        ("B", "OEM_PTR"),
        ("LBL", "DISARMED"),
        "se_li r4,0x0", "e_stb r4,0xa(r3)", "e_sth r4,0x8(r3)",
        ("LBL", "OEM_PTR"),
        "e_lis r28,0x4000", "e_add16i r28,r28,0x3bac",
        ("LBL", "RESTORE"),
        "e_lwz r0,0x8(r1)", "e_lwz r3,0xc(r1)", "e_lwz r4,0x10(r1)",
        "e_add16i r1,r1,0x20", ("RET",),
    ]
    cave, end = assemble(CAVE, items)
    hook = asm1(HOOK, "e_b 0x%X" % CAVE)
    if len(hook) != 4:
        raise AssertionError("hook length")
    mem = program.getMemory()
    def read(addr, size):
        buf = JB(size)
        if mem.getBytes(A(addr), buf) != size:
            raise AssertionError("short read")
        return bytes(int(x) & 0xFF for x in buf)
    if read(HOOK, 4) != OEM:
        raise AssertionError("hook guard")
    if read(CAVE, len(cave)) != b"\xFF" * len(cave):
        raise AssertionError("cave not FF")

    listing = program.getListing()
    ctx = program.getProgramContext()
    ctxreg = program.getLanguage().getContextBaseRegister()
    vle = RegisterValue(ctxreg, BigInteger("20000000", 16),
                        BigInteger("FFFFFFFF", 16))
    tx = program.startTransaction("virtual button roundtrip")
    try:
        listing.clearCodeUnits(A(CAVE), A(CAVE + len(cave) - 1), False)
        listing.clearCodeUnits(A(HOOK), A(HOOK + 3), False)
        ctx.setRegisterValue(A(CAVE), A(CAVE + len(cave) + 4), vle)
        mem.setBytes(A(CAVE), jb(cave)); mem.setBytes(A(HOOK), jb(hook))
        DisassembleCommand(A(CAVE), AddressSet(A(CAVE), A(CAVE + len(cave) - 1)), True).applyTo(program)
        DisassembleCommand(A(HOOK), AddressSet(A(HOOK), A(HOOK + 3)), True).applyTo(program)
        insns = list(listing.getInstructions(
            AddressSet(A(CAVE), A(CAVE + len(cave) - 1)), True))
        decoded = b"".join(bytes(int(x) & 0xFF for x in i.getBytes()) for i in insns)
        if decoded != cave:
            raise AssertionError("roundtrip mismatch")
        disassembly = [{"addr": i.getAddress().getOffset(),
                        "bytes": bytes(int(x) & 0xFF for x in i.getBytes()).hex(),
                        "text": str(i)} for i in insns]
        print("hook", listing.getInstructionAt(A(HOOK)))
        for i in insns:
            print("0x%06X %-10s %s" %
                  (i.getAddress().getOffset(),
                   bytes(int(x) & 0xFF for x in i.getBytes()).hex(), i))
    finally:
        program.endTransaction(tx, False)

    data = {"hook_addr": HOOK, "oem_hook": list(OEM), "hook": list(hook),
            "cave_addr": CAVE, "cave_end": end, "cave_len": len(cave),
            "cave": list(cave), "ret": RET, "magic": MAGIC,
            "button_pressed": 2, "press_ticks": PRESS_TICKS,
            "gap_ticks": GAP_TICKS, "total_ticks": TOTAL_TICKS,
            "real_button_cell": 0x40003BAC,
            "button_shadow": 0x4001110B,
            "disassembly": disassembly}
    with open(OUT, "w") as fh:
        json.dump(data, fh, indent=1)
    print("saved", OUT, "len", len(cave))


if __name__ == "__main__":
    try:
        main()
    except Exception:
        traceback.print_exc()
        sys.exit(1)
    finally:
        project.close()

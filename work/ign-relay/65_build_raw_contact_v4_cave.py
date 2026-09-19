#!/usr/bin/env python3
"""Assemble V4's bounded raw Start/Stop contact injection cave."""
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
HOOK = 0x00040518
RET = 0x0004051C
CAVE = 0x0011C180
OEM = bytes.fromhex("70C8E000")  # e_lis r6,0x4000
MAGIC = 0xA55A3CC3
CONTACT_MASK = 0x6000
PRESS_TICKS = 60
OUT = os.path.join(HERE, "raw_contact_v4_blobs.json")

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
              "BGE": "e_bge cr0", "B": "e_b"}[kind]
        return "%s,0x%X" % (op, target) if kind != "B" else "%s 0x%X" % (op, target)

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
    listing = []
    for item, addr in zip(items, addrs):
        line = line_for(item, addr, labels)
        if line is not None:
            encoded = asm1(addr, line)
            blob += encoded
            listing.append((addr, line, encoded.hex().upper()))
    return bytes(blob), pos, listing


def main():
    # r7 carries the OEM raw input word and is intentionally modified. r6 gets
    # the exact displaced OEM e_lis before returning to the stock e_sth.
    items = [
        "e_stwu r1,-0x20(r1)",
        "e_stw r0,0x8(r1)", "e_stw r3,0xc(r1)", "e_stw r4,0x10(r1)",
        "e_lis r3,0x4001", "e_add16i r3,r3,0x1100",
        "e_lwz r4,0x0(r3)",
        "e_lis r0,0xA55A", "e_or2i r0,0x3CC3", "cmplw r4,r0",
        ("BNE", "DISARMED"),
        "se_li r4,0x1", "e_stb r4,0xa(r3)",
        "e_lbz r4,0x4(r3)", "se_cmpi r4,0x0", ("BNE", "MODE_NONZERO"),
        # Mode zero explicitly rearms and remains a strict OEM pass-through.
        "se_li r4,0x0", "e_stb r4,0x6(r3)", "e_sth r4,0x8(r3)",
        ("B", "RESTORE"),
        ("LBL", "MODE_NONZERO"),
        "se_cmpi r4,0x1", ("BNE", "RESET_TICKS"),
        # Hardware gate: do not inject unless the proven output-hold hook runs.
        "e_lbz r4,0x5(r3)", "se_cmpi r4,0x1", ("BNE", "RESET_TICKS"),
        "e_lbz r4,0x6(r3)", "se_cmpi r4,0x0", ("BNE", "RESTORE"),
        "e_lhz r4,0x8(r3)", "e_cmpl16i. r4,0x003c", ("BGE", "EXPIRE"),
        "e_addi r4,r4,0x1", "e_sth r4,0x8(r3)",
        # Bits 14 and 13 are the two independently debounced key contacts.
        "e_or2i r7,0x6000", ("B", "RESTORE"),
        ("LBL", "RESET_TICKS"),
        "se_li r4,0x0", "e_sth r4,0x8(r3)", ("B", "RESTORE"),
        ("LBL", "EXPIRE"),
        "se_li r4,0x1", "e_stb r4,0x6(r3)",
        "se_li r4,0x0", "e_sth r4,0x8(r3)", ("B", "RESTORE"),
        ("LBL", "DISARMED"),
        "se_li r4,0x0", "e_stb r4,0xa(r3)", "e_sth r4,0x8(r3)",
        ("LBL", "RESTORE"),
        "e_lwz r0,0x8(r1)", "e_lwz r3,0xc(r1)", "e_lwz r4,0x10(r1)",
        "e_add16i r1,r1,0x20",
        "e_lis r6,0x4000",  # displaced OEM instruction
        ("RET",),
    ]
    cave, end, source_listing = assemble(CAVE, items)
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
        raise AssertionError("cave not virgin FF")

    listing = program.getListing()
    context = program.getProgramContext()
    ctxreg = program.getLanguage().getContextBaseRegister()
    vle = RegisterValue(ctxreg, BigInteger("20000000", 16),
                        BigInteger("FFFFFFFF", 16))
    tx = program.startTransaction("V4 raw-contact roundtrip")
    try:
        listing.clearCodeUnits(A(CAVE), A(CAVE + len(cave) - 1), False)
        listing.clearCodeUnits(A(HOOK), A(HOOK + 3), False)
        context.setRegisterValue(A(CAVE), A(CAVE + len(cave) + 4), vle)
        mem.setBytes(A(CAVE), jb(cave))
        mem.setBytes(A(HOOK), jb(hook))
        DisassembleCommand(A(CAVE), AddressSet(A(CAVE), A(CAVE + len(cave) - 1)), True).applyTo(program)
        DisassembleCommand(A(HOOK), AddressSet(A(HOOK), A(HOOK + 3)), True).applyTo(program)
        insns = list(listing.getInstructions(AddressSet(A(CAVE), A(CAVE + len(cave) - 1)), True))
        decoded = b"".join(bytes(int(x) & 0xFF for x in ins.getBytes()) for ins in insns)
        if decoded != cave:
            raise AssertionError("cave round-trip mismatch")
        disassembly = [{"addr": ins.getAddress().getOffset(),
                        "bytes": bytes(int(x) & 0xFF for x in ins.getBytes()).hex(),
                        "text": str(ins)} for ins in insns]
        hook_text = str(listing.getInstructionAt(A(HOOK))).lower()
        if "%x" % CAVE not in hook_text.replace("0x", ""):
            raise AssertionError("hook target mismatch: " + hook_text)
        print("hook", listing.getInstructionAt(A(HOOK)))
        for ins in insns:
            print("0x%06X %-10s %s" % (ins.getAddress().getOffset(),
                  bytes(int(x) & 0xFF for x in ins.getBytes()).hex(), ins))
    finally:
        program.endTransaction(tx, False)

    data = {"target": "JV6T-14C094-AD", "hook_addr": HOOK,
            "oem_hook": list(OEM), "hook": list(hook), "ret": RET,
            "cave_addr": CAVE, "cave_end": end, "cave_len": len(cave),
            "cave": list(cave), "magic": MAGIC,
            "contact_mask": CONTACT_MASK, "press_ticks": PRESS_TICKS,
            "raw_input_word": 0x40007A06,
            "debounced_contacts": 0x40003D73,
            "source_listing": source_listing, "disassembly": disassembly}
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

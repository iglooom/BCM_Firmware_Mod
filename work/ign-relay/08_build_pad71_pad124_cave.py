#!/usr/bin/env python3
"""dual-actuator bench: force the two enabled physical callbacks in the
16-slot actuator table together: pad 71/PE7 (candidate) and pad 124/PH12
(the already-proven PCM wake output).

Both one-line wrappers tail-branch to the same pad-write HAL with r3 holding the
pad and r4 the level. Each 4-byte tail is redirected to one shared cave. The
cave does not change r3, so it safely serves both wrappers:

  arm byte RELAY_ARM @ 0x40011060:
     0 (or other) -> passthrough (OEM value; default)
     1 -> force BOTH HIGH
     2 -> force BOTH LOW

This tests the combination that a one-pad-at-a-time GPDO sweep cannot test.
r5 is saved/restored; r1 and the tail-call ABI are restored before replaying
the displaced branch to FUN_0003b4d2.
"""
import os, pyghidra, jpype, json
os.environ["GHIDRA_INSTALL_DIR"] = "/opt/ghidra"
pyghidra.start()
from ghidra.base.project import GhidraProject
from ghidra.app.plugin.assembler import Assemblers
from ghidra.app.plugin.assembler.sleigh.sem import AssemblyPatternBlock
from ghidra.program.model.address import AddressSet
from ghidra.app.cmd.disassemble import DisassembleCommand
from ghidra.program.model.lang import RegisterValue
from java.math import BigInteger

ROOT = "/home/gl/Projects/ford/BCM/Research"
HERE = os.path.join(ROOT, "work", "ign-relay")
project = GhidraProject.openProject(os.path.join(ROOT, "ghidra_proj"), "BCM_C1MCA", False)
program = project.openProgram("/", "flash_merged.bin", False)
af = program.getAddressFactory().getDefaultAddressSpace()
def A(x): return af.getAddress(x)
asm = Assemblers.getAssembler(program.getLanguage())
JB = jpype.JArray(jpype.JByte)
CTX = AssemblyPatternBlock.fromBytes(0, JB([0x20, 0, 0, 0]))
def asm1(a, l): return bytes(int(x) & 0xFF for x in asm.assembleLine(A(a), l, CTX))
def jb(bs): return JB([b if b < 128 else b - 256 for b in bs])

CAVE = 0x11A000
HOOK_PE7 = 0x00042F4C       # FUN_00042f48: e_b 0x0003b4d2, pad=0x47
HOOK_PH12 = 0x00042F54      # FUN_00042f50: e_b 0x0003b4d2, pad=0x7C
HAL = 0x0003B4D2
OEM_PE7 = bytes([0x79, 0xFF, 0x85, 0x86])
OEM_PH12 = bytes([0x79, 0xFF, 0x85, 0x7E])
RELAY_ARM = 0x40011060


def build_cave():
    P = [
        "e_stwu r1,-0x10(r1)", "e_stw r5,0x8(r1)",
        "e_lis r5,0x4001", "e_add16i r5,r5,0x1060", "e_lbz r5,0x0(r5)",   # r5 = arm mode
        "se_cmpi r5,0x1", ("BEQ", "HI"),
        "se_cmpi r5,0x2", ("BNE", "DONE"),      # not 1 or 2 -> passthrough
        "se_li r4,0x0", ("B", "DONE"),          # mode 2 -> LOW
        ("LBL", "HI"), "se_li r4,0x1",          # mode 1 -> HIGH
        ("LBL", "DONE"),
        "e_lwz r5,0x8(r1)", "e_add16i r1,r1,0x10",
    ]
    tail = [("BR",)]   # replay displaced e_b 0x0003b4d2
    items = P + tail

    def size(it, a):
        if isinstance(it, tuple):
            k = it[0]
            if k == "BEQ": return len(asm1(a, "e_beq cr0,0x%X" % (a + 0x40)))
            if k == "BNE": return len(asm1(a, "e_bne cr0,0x%X" % (a + 0x40)))
            if k == "B":   return len(asm1(a, "e_b 0x%X" % (a + 0x40)))
            if k == "BR":  return len(asm1(a, "e_b 0x%X" % HAL))
            if k == "LBL": return 0
        return len(asm1(a, it))

    addrs = []; a = CAVE; labels = {}
    for it in items:
        if isinstance(it, tuple) and it[0] == "LBL": labels[it[1]] = a
        addrs.append(a); a += size(it, a)
    end = a
    out = bytearray()
    for it, a in zip(items, addrs):
        if isinstance(it, tuple):
            k = it[0]
            if k == "LBL": continue
            if k == "BEQ": line = "e_beq cr0,0x%X" % labels[it[1]]
            elif k == "BNE": line = "e_bne cr0,0x%X" % labels[it[1]]
            elif k == "B": line = "e_b 0x%X" % labels[it[1]]
            elif k == "BR": line = "e_b 0x%X" % HAL
        else:
            line = it
        out += asm1(a, line)
    return bytes(out), end


cave, end = build_cave()
hook_pe7 = asm1(HOOK_PE7, "e_b 0x%X" % CAVE)
hook_ph12 = asm1(HOOK_PH12, "e_b 0x%X" % CAVE)
assert len(hook_pe7) == 4 and len(hook_ph12) == 4
print("cave len=%d end=0x%X" % (len(cave), end))
print("PE7 hook=%s OEM=%s" % (hook_pe7.hex().upper(), OEM_PE7.hex().upper()))
print("PH12 hook=%s OEM=%s" % (hook_ph12.hex().upper(), OEM_PH12.hex().upper()))

mem = program.getMemory(); listing = program.getListing()
ctxreg = program.getLanguage().getContextBaseRegister(); pc = program.getProgramContext()
val = RegisterValue(ctxreg, BigInteger("20000000", 16), BigInteger("FFFFFFFF", 16))
tid = program.startTransaction("v")
try:
    listing.clearCodeUnits(A(CAVE - 0x10), A(CAVE + len(cave) + 0x20), False)
    for h in (HOOK_PE7, HOOK_PH12):
        listing.clearCodeUnits(A(h), A(h + 3), False)
    pc.setRegisterValue(A(CAVE), A(CAVE + len(cave) + 4), val)
    mem.setBytes(A(CAVE), jb(cave))
    mem.setBytes(A(HOOK_PE7), jb(hook_pe7))
    mem.setBytes(A(HOOK_PH12), jb(hook_ph12))
    for lo, hi in ((CAVE, CAVE + len(cave)),
                   (HOOK_PE7, HOOK_PE7 + 4), (HOOK_PH12, HOOK_PH12 + 4)):
        listing.clearCodeUnits(A(lo), A(hi - 1), False)
        DisassembleCommand(A(lo), AddressSet(A(lo), A(hi - 1)), True).applyTo(program)
    print("\n=== dual-actuator CAVE ===")
    for ins in listing.getInstructions(AddressSet(A(CAVE), A(CAVE + len(cave) - 1)), True):
        b = " ".join("%02X" % (x & 0xFF) for x in ins.getBytes())
        print("  %s %-12s %s" % (ins.getAddress(), b, ins))
    for h, name in ((HOOK_PE7, "PE7"), (HOOK_PH12, "PH12")):
        print("=== %s HOOK 0x%06X -> %s ===" % (name, h, listing.getInstructionAt(A(h))))
finally:
    program.endTransaction(tid, False)

json.dump({"cave": list(cave), "cave_addr": CAVE, "hal": HAL,
           "hook_pe7": list(hook_pe7), "hook_pe7_addr": HOOK_PE7,
           "oem_pe7": list(OEM_PE7), "hook_ph12": list(hook_ph12),
           "hook_ph12_addr": HOOK_PH12, "oem_ph12": list(OEM_PH12),
           "relay_arm": RELAY_ARM,
           "pads": [0x47, 0x7C], "gpdos": [0xC3F90647, 0xC3F9067C]},
          open(os.path.join(HERE, "dual_actuator_blobs.json"), "w"), indent=1)
print("\nsaved dual_actuator_blobs.json")
project.close()
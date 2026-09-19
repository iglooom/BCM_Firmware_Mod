#!/usr/bin/env python3
"""pinpoke: generic "set any pad high/low" cave for bench relay hunting.

Hooks the write HAL FUN_0003b4d2(pad=r3, value=r4) at its 4-byte entry
(e_addi r0,r3,0x600). Every pad write in the firmware funnels through here, so
overriding r4 wins against the per-tick re-drive (a plain GPDO poke would be
overwritten). When armed and r3 == target pad, replace r4 with the poked value.

Arm cells (poke8):
    0x40011068  enable   (1 = override active, else passthrough/OEM)
    0x40011069  pad#     (target pad number, e.g. 0x5A, 0x91, 0x7C ...)
    0x4001106A  value    (0 = drive low, 1 = drive high)

r0 is dead on entry (the displaced e_addi rewrites it), so we use it as scratch
with no stack frame. r3 (pad) preserved; r4 (value) is the intended override.
Cave 0x11A800. Hook 0x3B4D2 -> cave, return 0x3B4D6.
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
HERE = os.path.join(ROOT, "work", "pwpck-bcm")
project = GhidraProject.openProject(os.path.join(ROOT, "ghidra_proj"), "BCM_C1MCA", False)
program = project.openProgram("/", "flash_merged.bin", False)
af = program.getAddressFactory().getDefaultAddressSpace()
def A(x): return af.getAddress(x)
asm = Assemblers.getAssembler(program.getLanguage())
JB = jpype.JArray(jpype.JByte)
CTX = AssemblyPatternBlock.fromBytes(0, JB([0x20, 0, 0, 0]))
def asm1(a, l): return bytes(int(x) & 0xFF for x in asm.assembleLine(A(a), l, CTX))
def jb(bs): return JB([b if b < 128 else b - 256 for b in bs])

HOOK = 0x3B4D2
RET = 0x3B4D6
OEM = [0x18, 0x03, 0x81, 0x06]   # e_addi r0,r3,0x600
CAVE = 0x11A800
EN = 0x40011068
PADN = 0x40011069
VAL = 0x4001106A

items = [
    # save r5 (scratch base; r0 cannot be a load/store base)
    "e_stwu r1,-0x10(r1)", "e_stw r5,0x8(r1)",
    # enable?  *(0x40011068)==1
    "e_lis r5,0x4001", "e_add16i r5,r5,0x1068", "e_lbz r0,0x0(r5)",
    "se_cmpi r0,0x1", ("BNE", "DONE"),
    # --- ACTIVE DRIVE: GPDO[padN] = val, every HAL entry (covers pads firmware
    #     never re-writes at runtime, e.g. state-change-only outputs) ---
    "e_lis r5,0x4001", "e_add16i r5,r5,0x1069", "e_lbz r5,0x0(r5)",   # r5 = padN
    "e_lis r0,0xC3F9", "e_or2i r0,0x0600", "add r0,r0,r5",            # r0 = GPDO base + padN
    "e_lis r5,0x4001", "e_add16i r5,r5,0x106A", "e_lbz r5,0x0(r5)",   # r5 = val
    "e_and2i. r5,0x01", "se_stb r5,0x0(r0)",                          # *GPDO[padN] = val&1
    # --- also override the in-flight write if it targets padN (clean hold) ---
    "e_lis r5,0x4001", "e_add16i r5,r5,0x1069", "e_lbz r0,0x0(r5)",
    "cmplw r3,r0", ("BNE", "DONE"),
    "e_lis r5,0x4001", "e_add16i r5,r5,0x106A", "e_lbz r4,0x0(r5)",
    "e_andi. r4,r4,0x1",
    ("LBL", "DONE"),
    # restore r5, drop frame, replay displaced e_addi r0,r3,0x600, return
    "e_lwz r5,0x8(r1)", "e_add16i r1,r1,0x10",
    "e_addi r0,r3,0x600", ("BR",),
]

def size(it, a):
    if isinstance(it, tuple):
        k = it[0]
        if k == "BNE": return len(asm1(a, "e_bne cr0,0x%X" % (a + 0x80)))
        if k == "BR":  return len(asm1(a, "e_b 0x%X" % RET))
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
        if k == "BNE": line = "e_bne cr0,0x%X" % labels[it[1]]
        elif k == "BR": line = "e_b 0x%X" % RET
    else:
        line = it
    out += asm1(a, line)
cave = bytes(out)
hook = asm1(HOOK, "e_b 0x%X" % CAVE)
print("cave len=%d end=0x%X ; hook=%s" % (len(cave), end, hook.hex()))

mem = program.getMemory(); listing = program.getListing()
ctxreg = program.getLanguage().getContextBaseRegister(); pc = program.getProgramContext()
val = RegisterValue(ctxreg, BigInteger("20000000", 16), BigInteger("FFFFFFFF", 16))
tid = program.startTransaction("v")
try:
    # guard OEM
    cur = bytes(x & 0xFF for x in mem.getBytes(A(HOOK), 4)) if False else None
    _buf = JB(4); mem.getBytes(A(HOOK), _buf); cur = bytes(x & 0xFF for x in _buf)
    assert list(cur) == OEM, "OEM mismatch at hook: %s" % cur.hex()
    listing.clearCodeUnits(A(CAVE - 0x10), A(CAVE + len(cave) + 0x10), False)
    listing.clearCodeUnits(A(HOOK), A(HOOK + 3), False)
    pc.setRegisterValue(A(CAVE), A(CAVE + len(cave) + 4), val)
    mem.setBytes(A(CAVE), jb(cave)); mem.setBytes(A(HOOK), jb(hook))
    for lo, hi in ((CAVE, CAVE + len(cave)), (HOOK, HOOK + 4)):
        listing.clearCodeUnits(A(lo), A(hi - 1), False)
        DisassembleCommand(A(lo), AddressSet(A(lo), A(hi - 1)), True).applyTo(program)
    print("\n=== PINPOKE CAVE ===")
    for ins in listing.getInstructions(AddressSet(A(CAVE), A(CAVE + len(cave) - 1)), True):
        b = " ".join("%02X" % (x & 0xFF) for x in ins.getBytes())
        print("  %s %-12s %s" % (ins.getAddress(), b, ins))
    print("=== HOOK %s ===" % listing.getInstructionAt(A(HOOK)))
finally:
    program.endTransaction(tid, False)

json.dump({"cave": list(cave), "hook": list(hook), "cave_addr": CAVE, "hook_addr": HOOK,
           "oem_hook": OEM, "en": EN, "padn": PADN, "val": VAL},
          open(os.path.join(HERE, "pinpoke_blobs.json"), "w"), indent=1)
print("\nsaved pinpoke_blobs.json")
project.close()
import sys; sys.stdout.flush(); sys.stderr.flush(); os._exit(0)

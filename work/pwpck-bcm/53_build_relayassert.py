#!/usr/bin/env python3
"""relayassert (Option A): reproduce the programming-session ignition-relay assert
on command, on a running engine, arm-gated.

Programming-session entry runs FUN_00040ca6 which asserts:
    FUN_00042f18(1)                       # MCU pad 0x65 (PG5) HIGH
    FUN_0003b60a(0xB, FUN_00040c82(0xfa0))# SPI expander channel 0x0B, payload 0x3A97F
and clears with FUN_00042f18(0) + FUN_0003b63e(0xB).

We hook FUN_00040ca6 just AFTER its outlined prologue (at 0x40CAC, e_lis r31,0x4000),
so the stack frame is live and we can tail into the shared epilogue 0x10df78 for a
clean return. FUN_00040ca6 is the native periodic servicer, so calling the assert on
each entry refreshes the timed SPI payload at the correct rate.

Arm byte RELAY_ARM @ 0x40011065:
    1 = assert + hold (refresh every servicer tick)
    2 = deassert (clear pad 0x65 + SPI chan 0x0B, reset state DAT_4000423e=0)
    else = OEM passthrough (default)

Hook 0x40CAC (OEM e_lis r31,0x4000 = 73 E8 E0 00) -> e_b CAVE. Cave 0x11A000.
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

HOOK = 0x40CAC
OEM = [0x73, 0xE8, 0xE0, 0x00]   # e_lis r31,0x4000
CONT = 0x40CB0                   # OEM fall-through (after displaced e_lis)
EPI = 0x10DF78                   # shared epilogue (clean return)
CAVE = 0x11A000
RELAY_ARM = 0x40011065

items = [
    # r3 = session-event code (from FUN_0010df6a) on entry; r0,r7,r31 free to clobber.
    # r7 = arm byte
    "e_lis r7,0x4001", "e_add16i r7,r7,0x1065", "e_lbz r7,0x0(r7)",
    "se_cmpi r7,0x1", ("BNE", "CHK2"),
    # ASSERT/HOLD: r7 = state DAT_4000423e ; event = (state==0 ? 1 : 3)
    "e_lis r7,0x4000", "e_lbz r7,0x423E(r7)",
    "se_cmpi r7,0x0", ("BNE", "HOLD"),
    "se_li r3,0x1", ("PASS_BR",),
    ("LBL", "HOLD"),
    "se_li r3,0x3", ("PASS_BR",),
    ("LBL", "CHK2"),
    "se_cmpi r7,0x2", ("BNE", "PASS"),
    # DEASSERT: event = 2
    "se_li r3,0x2",
    ("LBL", "PASS"),
    # replay displaced e_lis r31,0x4000, continue into native state machine at 0x40CB0
    "e_lis r31,0x4000", ("CONTBR",),
]

def size(it, a):
    if isinstance(it, tuple):
        k = it[0]
        if k == "BNE": return len(asm1(a, "e_bne cr0,0x%X" % (a + 0x400)))
        if k == "PASS_BR": return len(asm1(a, "e_b 0x%X" % (a + 0x400)))
        if k == "CONTBR": return len(asm1(a, "e_b 0x%X" % CONT))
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
        elif k == "PASS_BR": line = "e_b 0x%X" % labels["PASS"]
        elif k == "CONTBR": line = "e_b 0x%X" % CONT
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
    _b = JB(4); mem.getBytes(A(HOOK), _b); cur = bytes(x & 0xFF for x in _b)
    assert list(cur) == OEM, "OEM mismatch at hook: %s" % cur.hex()
    listing.clearCodeUnits(A(CAVE - 0x10), A(CAVE + len(cave) + 0x10), False)
    listing.clearCodeUnits(A(HOOK), A(HOOK + 3), False)
    pc.setRegisterValue(A(CAVE), A(CAVE + len(cave) + 4), val)
    mem.setBytes(A(CAVE), jb(cave)); mem.setBytes(A(HOOK), jb(hook))
    for lo, hi in ((CAVE, CAVE + len(cave)), (HOOK, HOOK + 4)):
        listing.clearCodeUnits(A(lo), A(hi - 1), False)
        DisassembleCommand(A(lo), AddressSet(A(lo), A(hi - 1)), True).applyTo(program)
    print("\n=== RELAY-ASSERT CAVE ===")
    for ins in listing.getInstructions(AddressSet(A(CAVE), A(CAVE + len(cave) - 1)), True):
        b = " ".join("%02X" % (x & 0xFF) for x in ins.getBytes())
        print("  %s %-14s %s" % (ins.getAddress(), b, ins))
    print("=== HOOK %s ===" % listing.getInstructionAt(A(HOOK)))
finally:
    program.endTransaction(tid, False)

json.dump({"cave": list(cave), "hook": list(hook), "cave_addr": CAVE, "hook_addr": HOOK,
           "oem_hook": OEM, "relay_arm": RELAY_ARM, "cont": CONT, "epi": EPI},
          open(os.path.join(HERE, "relayassert_blobs.json"), "w"), indent=1)
print("\nsaved relayassert_blobs.json")
project.close()
import sys; sys.stdout.flush(); sys.stderr.flush(); os._exit(0)

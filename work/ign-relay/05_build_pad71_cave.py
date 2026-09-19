#!/usr/bin/env python3
"""pad71-ignrelay-bench: cave that drives BCM candidate ignition-relay pad 71 (PE7) high or low on
command, for a bench voltage test.

Hook the UNIQUE pad-71 driver: wrapper FUN_00042f48 tail-branches to the write
HAL at 0x42F4C with r3=0x47 (pad), r4=value. Replace that 4-byte e_b with a branch
to our cave; the cave reads the arm byte and, when armed, overrides r4, then
replays the displaced `e_b 0x0003b4d2` so the HAL performs the store.

  arm byte  RELAY_ARM @ 0x40011060 :
     0 (or other) -> passthrough (OEM value; default)
     1 -> force HIGH  (r4 = 1)   -> GPDO71 = 1 (pin high)
     2 -> force LOW   (r4 = 0)   -> GPDO71 = 0 (pin low)

r3 (0x47) is never touched; r5 is saved/restored across a local frame so the
tail-call ABI to FUN_0003b4d2 is preserved (r1 restored before the branch).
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
HOOK = 0x00042F4C          # e_b 0x0003b4d2  (tail-call in FUN_00042f48, pad=0x47)
HAL = 0x0003B4D2           # write HAL: *(0xC3F90600+r3) = r4
OEM_HOOK = bytes([0x79, 0xFF, 0x85, 0x86])   # e_b 0x0003b4d2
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
hook = asm1(HOOK, "e_b 0x%X" % CAVE)
assert len(hook) == 4
print("cave len=%d end=0x%X ; hook=%s (OEM %s)" % (len(cave), end, hook.hex().upper(), OEM_HOOK.hex().upper()))

mem = program.getMemory(); listing = program.getListing()
ctxreg = program.getLanguage().getContextBaseRegister(); pc = program.getProgramContext()
val = RegisterValue(ctxreg, BigInteger("20000000", 16), BigInteger("FFFFFFFF", 16))
tid = program.startTransaction("v")
try:
    listing.clearCodeUnits(A(CAVE - 0x10), A(CAVE + len(cave) + 0x20), False)
    listing.clearCodeUnits(A(HOOK), A(HOOK + 3), False)
    pc.setRegisterValue(A(CAVE), A(CAVE + len(cave) + 4), val)
    mem.setBytes(A(CAVE), jb(cave)); mem.setBytes(A(HOOK), jb(hook))
    for lo, hi in ((CAVE, CAVE + len(cave)), (HOOK, HOOK + 4)):
        listing.clearCodeUnits(A(lo), A(hi - 1), False)
        DisassembleCommand(A(lo), AddressSet(A(lo), A(hi - 1)), True).applyTo(program)
    print("\n=== pad71-ignrelay-bench CAVE ===")
    for ins in listing.getInstructions(AddressSet(A(CAVE), A(CAVE + len(cave) - 1)), True):
        b = " ".join("%02X" % (x & 0xFF) for x in ins.getBytes())
        print("  %s %-12s %s" % (ins.getAddress(), b, ins))
    print("=== HOOK 0x%06X -> %s ===" % (HOOK, listing.getInstructionAt(A(HOOK))))
finally:
    program.endTransaction(tid, False)

json.dump({"cave": list(cave), "hook": list(hook), "cave_addr": CAVE,
           "hook_addr": HOOK, "oem_hook": list(OEM_HOOK), "hal": HAL,
           "relay_arm": RELAY_ARM, "pad": 0x47, "gpdo": 0xC3F90647},
          open(os.path.join(HERE, "pad71_blobs.json"), "w"), indent=1)
print("\nsaved pad71_blobs.json")
project.close()
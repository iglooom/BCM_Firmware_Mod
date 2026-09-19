#!/usr/bin/env python3
"""Diagnose why 0x40011061-armed SHUTDOWN-suppress may not act:
 (A) refs to scratch 0x40011060..0x40011063  (is it dead RAM? is 0x89751787 live?)
 (B) which CAN mailbox index the generic packers 0xFC2C2 / 0xFC440 actually arm,
     and whether 0x150 (claimed idx 2, CS 0xFFFC00A0) really flows through them.
     -> disasm around both hooks; find the CS/CODE arming store and how the
        mailbox base register (r10 / r29) is computed (idx source).
Read-only.
"""
import os, pyghidra, jpype
os.environ["GHIDRA_INSTALL_DIR"] = "/opt/ghidra"
pyghidra.start()
from ghidra.base.project import GhidraProject
from ghidra.program.model.address import AddressSet

ROOT = "/home/gl/Projects/ford/BCM/Research"
project = GhidraProject.openProject(os.path.join(ROOT, "ghidra_proj"), "BCM_C1MCA", False)
program = project.openProgram("/", "flash_merged.bin", False)
af = program.getAddressFactory().getDefaultAddressSpace()
def A(x): return af.getAddress(x)
listing = program.getListing(); rm = program.getReferenceManager()

print("=== (A) references to scratch 0x40011060..0x40011063 ===")
for a in range(0x40011058, 0x40011070):
    refs = rm.getReferencesTo(A(a))
    n = 0
    for r in refs:
        n += 1
        fa = r.getFromAddress()
        print("  0x%08X  <- %s  %s" % (a, fa, r.getReferenceType()))
    if n == 0:
        pass
print("  (blank = no direct refs found in swept code)")

print("\n=== (B) disasm around HOOK1 0xFC2C2 and HOOK2 0xFC440 (context) ===")
for name, lo, hi in (("HOOK1", 0xFC29A, 0xFC2D0), ("HOOK2", 0xFC418, 0xFC44C)):
    print("-- %s --" % name)
    for ins in listing.getInstructions(AddressSet(A(lo), A(hi)), True):
        b = " ".join("%02X" % (x & 0xFF) for x in ins.getBytes())
        print("  %s %-12s %s" % (ins.getAddress(), b, ins))

project.close()
import sys; sys.stdout.flush(); sys.stderr.flush(); os._exit(0)

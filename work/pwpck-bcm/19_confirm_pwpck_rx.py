#!/usr/bin/env python3
"""Confirm the BCM-only takeover building blocks exist & are byte-identical
owner<->build:
  (1) PwPck RX single commit point 0x49842 (e_stb r3,0x23a(r31)) writing 0x40002F5A
  (2) pin124 driver hook 0x42F54 (already built)
Also confirm 0x40002F5A is the RX copy of 0x280 d4 (readers in RS machines).
"""
import os, sys, traceback
os.environ["GHIDRA_INSTALL_DIR"] = "/opt/ghidra"
import pyghidra
pyghidra.start()
from ghidra.base.project import GhidraProject

ROOT = "/home/gl/Projects/ford/BCM/Research"
SITES = [(0x00049838, 0x00049850, "PwPck RX commit (0x49842 e_stb ->0x40002F5A)")]


def dump(pd, pn, prog, tag):
    project = GhidraProject.openProject(pd, pn, True)
    program = project.openProgram("/", prog, True)
    out = {}
    try:
        af = program.getAddressFactory().getDefaultAddressSpace()
        listing = program.getListing(); mem = program.getMemory()
        def A(x): return af.getAddress(x)
        def ops(i): return " ".join(str(i.getDefaultOperandRepresentation(j)) for j in range(i.getNumOperands()))
        print("\n#### %s (%s)" % (tag, prog))
        for lo, hi, nm in SITES:
            print("  --- %s ---" % nm)
            raw = bytearray(hi - lo); mem.getBytes(A(lo), raw); out[lo] = bytes(raw)
            ip = listing.getInstructions(A(lo), True)
            while ip.hasNext():
                i = ip.next(); a = i.getAddress().getOffset()
                if a >= hi: break
                b = " ".join("%02X" % (x & 0xFF) for x in i.getBytes())
                print("    %06X  %-12s %-12s %s" % (a, b, i.getMnemonicString(), ops(i)))
    finally:
        try: project.close()
        except Exception: pass
    return out


def main():
    try:
        o = dump(os.path.join(ROOT, "ghidra_proj_fullflash"), "BCM_OwnerFlash", "cflash.bin", "OWNER")
        b = dump(os.path.join(ROOT, "ghidra_proj"), "BCM_C1MCA", "flash_merged.bin", "BUILD")
        print("\n#### identity")
        for lo, hi, nm in SITES:
            print("  %-46s %s" % (nm, "IDENTICAL" if o.get(lo) == b.get(lo) else "DIFFER"))
    except Exception:
        traceback.print_exc()
    sys.stdout.flush(); sys.stderr.flush(); os._exit(0)


main()

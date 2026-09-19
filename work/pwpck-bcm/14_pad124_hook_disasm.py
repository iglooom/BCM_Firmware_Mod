#!/usr/bin/env python3
"""Disassemble the pad-124 driver wrapper FUN_00042f50 and the write HAL
FUN_0003b4d2 entry, in BOTH the owner analysis image (cflash.bin) and the build
image (flash_merged.bin / BCM_C1MCA), and confirm the two are byte-identical at
these addresses (so a hook derived in owner applies to the build image).
Prints raw bytes so the hook + displaced instruction can be designed exactly.
"""
import os, sys, traceback
os.environ["GHIDRA_INSTALL_DIR"] = "/opt/ghidra"
import pyghidra
pyghidra.start()
from ghidra.base.project import GhidraProject

ROOT = "/home/gl/Projects/ford/BCM/Research"
SITES = [(0x00042F50, 0x00042F60, "FUN_00042f50 wrapper (pad124 driver)"),
         (0x0003B4D2, 0x0003B4F0, "FUN_0003b4d2 write HAL entry")]


def dump(proj_dir, proj_name, prog_name, tag):
    project = GhidraProject.openProject(proj_dir, proj_name, True)
    program = project.openProgram("/", prog_name, True)
    out = {}
    try:
        af = program.getAddressFactory().getDefaultAddressSpace()
        listing = program.getListing()
        mem = program.getMemory()

        def A(x): return af.getAddress(x)

        def ops(i):
            return " ".join(str(i.getDefaultOperandRepresentation(j))
                            for j in range(i.getNumOperands()))
        print("\n########## %s (%s)" % (tag, prog_name))
        for lo, hi, name in SITES:
            print("  --- %s ---" % name)
            ip = listing.getInstructions(A(lo), True)
            raw = bytearray(hi - lo)
            try:
                mem.getBytes(A(lo), raw)
            except Exception:
                pass
            out[lo] = bytes(raw)
            while ip.hasNext():
                i = ip.next()
                a = i.getAddress().getOffset()
                if a >= hi:
                    break
                b = " ".join("%02X" % (x & 0xFF) for x in i.getBytes())
                print("    %06X  %-12s %-12s %s" % (a, b, i.getMnemonicString(), ops(i)))
    finally:
        try: project.close()
        except Exception: pass
    return out


def main():
    try:
        o = dump(os.path.join(ROOT, "ghidra_proj_fullflash"), "BCM_OwnerFlash",
                 "cflash.bin", "OWNER")
        b = dump(os.path.join(ROOT, "ghidra_proj"), "BCM_C1MCA",
                 "flash_merged.bin", "BUILD")
        print("\n########## byte-identity check owner vs build")
        for lo, hi, name in SITES:
            same = o.get(lo) == b.get(lo)
            print("  %-42s %s" % (name, "IDENTICAL" if same else "DIFFER"))
            if not same:
                print("   owner:", o.get(lo, b"").hex())
                print("   build:", b.get(lo, b"").hex())
    except Exception:
        traceback.print_exc()
    sys.stdout.flush(); sys.stderr.flush()
    os._exit(0)


main()

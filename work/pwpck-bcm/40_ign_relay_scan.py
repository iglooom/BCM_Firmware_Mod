#!/usr/bin/env python3
"""Enumerate every pad-WRITE site and show its driving source, to find the
external Ignition Relay output (asserted at ignition-on).

All writes go through FUN_0003b4d2(pad, value). We decompile each caller wrapper
(FUN_00042fxx cluster + FUN_00041350 fan-out already known) and print the value
expression so we can spot pads gated on the ignition / power-mode shadow
(DAT_40003d14/d16 etc.) vs constant/other.
"""
import os, pyghidra, jpype
os.environ["GHIDRA_INSTALL_DIR"] = "/opt/ghidra"
pyghidra.start()
from ghidra.base.project import GhidraProject
from ghidra.app.decompiler import DecompInterface

ROOT = "/home/gl/Projects/ford/BCM/Research"
project = GhidraProject.openProject(os.path.join(ROOT, "ghidra_proj"), "BCM_C1MCA", False)
program = project.openProgram("/", "flash_merged.bin", False)
af = program.getAddressFactory().getDefaultAddressSpace()
def A(x): return af.getAddress(x)
fm = program.getFunctionManager()
dec = DecompInterface(); dec.openProgram(program)

# write-wrapper functions found for single pads (from 39_find_pad118 output)
WRAPPERS = {
 0x042f50:"pad124(PH12)", 0x042f58:"pad34", 0x042f60:"pad35", 0x042f30:"pad62",
 0x042f3c:"pad63", 0x042f7e:"pad64", 0x042f48:"pad71", 0x042f20:"pad77",
 0x032c40:"pad83a", 0x032c48:"pad83b", 0x042f18:"pad101", 0x042f68:"pad107",
 0x042f08:"pad109", 0x042f10:"pad120", 0x042ef0:"pad123", 0x042efc:"pad125",
 0x042f70:"pad1", 0x041346:"pad144",
}
for addr, name in sorted(WRAPPERS.items()):
    f = fm.getFunctionContaining(A(addr))
    if not f:
        print("\n#### %s @0x%06X : no function" % (name, addr)); continue
    res = dec.decompileFunction(f, 30, None)
    if not res.decompileCompleted():
        print("\n#### %s @0x%06X (%s): decompile failed" % (name, addr, f.getName())); continue
    c = res.getDecompiledFunction().getC()
    # print compactly: just lines with FUN_0003b4d2 and their source var
    print("\n#### %s  %s @0x%06X" % (name, f.getName(), f.getEntryPoint().getOffset()))
    for line in c.splitlines():
        s = line.strip()
        if "FUN_0003b4d2" in s or "DAT_" in s or "return" in s:
            print("   ", s[:110])

project.close()
import sys; sys.stdout.flush(); sys.stderr.flush(); os._exit(0)

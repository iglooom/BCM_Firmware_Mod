#!/usr/bin/env python3
"""Read-only inherited-register and struct trace near decoded button commit."""
import os, sys, traceback
os.environ["GHIDRA_INSTALL_DIR"] = "/opt/ghidra"
import pyghidra
pyghidra.start()
from ghidra.base.project import GhidraProject
from ghidra.app.decompiler import DecompInterface
from ghidra.util.task import ConsoleTaskMonitor

ROOT = "/home/gl/Projects/ford/BCM/Research"
LO, HI = 0x0B0000, 0x0B1CD0
TARGETS = (0x0B1C5C, 0x0B1CC6)


def main():
    p = GhidraProject.openProject(os.path.join(ROOT, "ghidra_proj_fullflash"), "BCM_OwnerFlash", True)
    pr = p.openProgram("/", "cflash.bin", True)
    try:
        af = pr.getAddressFactory().getDefaultAddressSpace(); A = lambda x: af.getAddress(x)
        L = pr.getListing(); rm = pr.getReferenceManager(); fm = pr.getFunctionManager()
        print("SCOPE 0x%06X..0x%06X read-only" % (LO, HI))
        print("TARGET INBOUND REFS")
        for t in TARGETS:
            print("target 0x%06X containing=%s" % (t, fm.getFunctionContaining(A(t))))
            for r in sorted(rm.getReferencesTo(A(t)), key=lambda x:x.getFromAddress().getOffset()):
                a=r.getFromAddress(); print("  0x%06X %-20s %s fn=%s" % (a.getOffset(), r.getReferenceType(), L.getInstructionAt(a), fm.getFunctionContaining(a)))
        print("\nR31 definitions/uses and control flow")
        ins = L.getInstructionAt(A(LO)) or L.getInstructionAfter(A(LO))
        while ins and ins.getAddress().getOffset() <= HI:
            s=str(ins); low=s.lower(); m=ins.getMnemonicString().lower()
            dst=str(ins.getDefaultOperandRepresentation(0)).lower() if ins.getNumOperands() else ""
            refs=list(ins.getReferencesFrom())
            interesting = "r31" in low or m in ("se_bl","e_bl","se_b","e_b","se_bctrl","e_bctrl","blr","se_blr") or refs
            if interesting:
                rs=[]
                for r in refs:
                    rs.append("%s->%s" % (r.getReferenceType(), r.getToAddress()))
                tag="R31_DEF" if dst=="r31" else ""
                print("0x%06X %-8s %-42s %s" % (ins.getAddress().getOffset(),tag,s,"; ".join(rs)))
            ins=L.getInstructionAfter(ins.getAddress())
        print("\nFUNCTIONS intersecting scope")
        for f in fm.getFunctions(A(LO), True):
            if f.getEntryPoint().getOffset()>HI: break
            print("0x%06X..0x%06X %s" % (f.getEntryPoint().getOffset(), f.getBody().getMaxAddress().getOffset(), f.getName()))
    finally:
        p.close()

if __name__ == "__main__":
    try: main()
    except Exception: traceback.print_exc(); sys.exit(1)
    sys.stdout.flush(); sys.stderr.flush(); os._exit(0)

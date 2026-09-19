#!/usr/bin/env python3
"""Read-only proof of the ign_code -> wake-shadow edge and physical choke point."""
import os, sys, traceback
os.environ["GHIDRA_INSTALL_DIR"] = "/opt/ghidra"
import pyghidra  # noqa: E402
pyghidra.start()
from ghidra.base.project import GhidraProject  # noqa: E402

ROOT = "/home/gl/Projects/ford/BCM/Research"
CELLS = {
    0x40003D14: "wake shadow A",
    0x40003D15: "wake shadow B",
    0x40002E3F: "ign_code",
    0x40003CB1: "RS relay A",
    0x40003C1E: "RS relay B",
}


def main():
    pr = GhidraProject.openProject(ROOT + "/ghidra_proj_fullflash", "BCM_OwnerFlash", True)
    p = pr.openProgram("/", "cflash.bin", True)
    try:
        af=p.getAddressFactory().getDefaultAddressSpace(); rm=p.getReferenceManager()
        fm=p.getFunctionManager(); li=p.getListing()
        def A(x): return af.getAddress(x)
        def fmt(i):
            if not i: return "<none>"
            raw="".join("%02X"%(b&255) for b in i.getBytes())
            ops=" ".join(str(i.getDefaultOperandRepresentation(k)) for k in range(i.getNumOperands()))
            return "%s %-10s %s"%(raw,i.getMnemonicString(),ops)
        print("# DIRECT REFS IN 0xB7000..0xB8000")
        for cell,name in CELLS.items():
            rows=[]
            for r in rm.getReferencesTo(A(cell)):
                off=r.getFromAddress().getOffset()
                if 0xB7000 <= off < 0xB8000:
                    rows.append(r)
            print("0x%08X %s refs_in_window=%d"%(cell,name,len(rows)))
            for r in rows:
                s=r.getFromAddress(); f=fm.getFunctionContaining(s)
                print("  %s %-8s fn=%s %s"%(s,r.getReferenceType(),f.getName() if f else "UNSWEPT",fmt(li.getInstructionAt(s))))

        print("\n# ALL WRITES TO WAKE SHADOWS (for hook coverage)")
        for cell in (0x40003D14,0x40003D15):
            print("0x%08X"%cell)
            for r in rm.getReferencesTo(A(cell)):
                if not r.getReferenceType().isWrite(): continue
                s=r.getFromAddress(); f=fm.getFunctionContaining(s)
                print("  %s fn=%s %s"%(s,f.getName() if f else "UNSWEPT",fmt(li.getInstructionAt(s))))

        print("\n# UNIQUE PAD124 WRAPPER / HAL BYTES")
        for lo,hi in ((0x42F50,0x42F58),(0x3B4D2,0x3B4DC)):
            it=li.getInstructions(A(lo),True)
            while it.hasNext():
                i=it.next()
                if i.getAddress().getOffset()>=hi: break
                print("%s %s"%(i.getAddress(),fmt(i)))
        print("GPDO124 = SIUL_GPDO_PA0 + 0x7C = 0xC3F9067C")
    finally:
        try: pr.close()
        except Exception: pass

if __name__ == '__main__':
    try: main()
    except Exception:
        traceback.print_exc(); sys.stdout.flush(); sys.stderr.flush(); os._exit(1)
    sys.stdout.flush(); sys.stderr.flush(); os._exit(0)

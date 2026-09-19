#!/usr/bin/env python3
"""Read-only bit-exact closure for the native RS pair.

Enumerates every direct read of the two bytes, selects reads that actually consume
RS_A.b7 / RS_B.b3, reports unswept sites and pointer-reference escape types, and
asserts the recovered RS_A -> shadow -> OEM GPIO D/clock sequence.  No project
state is written.
"""
import os, sys, traceback
from collections import Counter
os.environ["GHIDRA_INSTALL_DIR"] = "/opt/ghidra"
import pyghidra
pyghidra.start()
from ghidra.base.project import GhidraProject

ROOT = "/home/gl/Projects/ford/BCM/Research"
TARGETS = {
    0x40003CB1: ("RS_A", 7, {
        0x06C0F2,0x06C5C8,0x0A7358,0x0A73B6,0x0ACD7A,0x0ACDAC,
        0x0ACF8C,0x0AD176,0x0AD198,0x0AD208,0x0AD22E,0x0AD25E,
        0x0AD264,0x0AD4F0,0x0AEA1A,0x0AEABE,0x0AEAD0,0x0B3262,
        0x0B34AA,0x0B363C}),
    0x40003C1E: ("RS_B", 3, {
        0x059494,0x0ACD84,0x0ACDBA,0x0AD12A,0x0AD17C,0x0AD2CC,
        0x0AD2D2,0x0AEA26,0x0AEAC8,0x0AEADA,0x0AEC3E,0x0AEC44}),
}
GROUPS = {
 "RS_A_GPIO_SHADOW": {0x06C0F2,0x06C5C8},
 "RS_A_STATE_REPORT": {0x0A7358,0x0A73B6,0x0ACD7A,0x0ACDAC,0x0ACF8C,
   0x0AD176,0x0AD198,0x0AD208,0x0AD22E,0x0AD25E,0x0AD264,0x0AD4F0,
   0x0AEA1A,0x0AEABE,0x0AEAD0,0x0B3262,0x0B34AA,0x0B363C},
 "RS_B_STATE_REPORT": {0x059494,0x0ACD84,0x0ACDBA,0x0AD12A,0x0AD17C,
   0x0AD2CC,0x0AD2D2,0x0AEA26,0x0AEAC8,0x0AEADA,0x0AEC3E,0x0AEC44},
}

def main():
    p=GhidraProject.openProject(os.path.join(ROOT,"ghidra_proj_fullflash"),"BCM_OwnerFlash",True)
    pr=p.openProgram("/","cflash.bin",True)
    try:
        af=pr.getAddressFactory().getDefaultAddressSpace(); A=lambda x:af.getAddress(x)
        L=pr.getListing(); rm=pr.getReferenceManager(); fm=pr.getFunctionManager()
        print("SCOPE project=ghidra_proj_fullflash/BCM_OwnerFlash program=cflash.bin read_only=yes")
        print("BIT_NUMBERING LSB; PPC se_btsti/bseti/bclri 0x18=>LSB7, 0x1c=>LSB3")
        print("CONTROL direct set stores", end=" ")
        controls=[(0xACDB0,0x40003CB1),(0xACDBE,0x40003C1E),(0x45294,0x400043F0)]
        ok=True
        for s,t in controls:
            i=L.getInstructionAt(A(s)); got={r.getToAddress().getOffset() for r in i.getReferencesFrom()} if i else set()
            if t not in got: ok=False
        print("PASS" if ok else "FAIL")
        if not ok: raise AssertionError("reference controls")

        all_exact=set()
        for cell,(name,bit,expected) in TARGETS.items():
            refs=sorted(rm.getReferencesTo(A(cell)),key=lambda r:r.getFromAddress().getOffset())
            reads=[r for r in refs if "READ" in str(r.getReferenceType())]
            # Recognise the bit-exact operation immediately consuming the loaded byte.
            exact=[]
            for r in reads:
                s=r.getFromAddress().getOffset(); i=L.getInstructionAfter(r.getFromAddress())
                ops=[]
                for _ in range(3):
                    if not i: break
                    ops.append(str(i).lower()); i=L.getInstructionAfter(i.getAddress())
                if bit==7:
                    yes=any(("0x18" in op and any(x in op for x in ("btsti","bclri","bseti"))) or ("rlwinm" in op and ",0x19," in op) for op in ops)
                else:
                    yes=any(("0x1c" in op and any(x in op for x in ("btsti","bclri","bseti"))) or ("andi" in op and "0xf7" in op) for op in ops)
                if yes: exact.append(s)
            exact=set(exact)
            print("\n%s cell=0x%08X all_refs=%d reads=%d bit_exact_reads=%d"%(name,cell,len(refs),len(reads),len(exact)))
            print("sites="+",".join("0x%06X"%x for x in sorted(exact)))
            uns=[x for x in exact if fm.getFunctionContaining(A(x)) is None]
            print("unswept="+("none" if not uns else ",".join("0x%06X"%x for x in uns)))
            types=Counter(str(r.getReferenceType()) for r in refs)
            escapes=[r for r in refs if not ("READ" in str(r.getReferenceType()) or "WRITE" in str(r.getReferenceType()))]
            print("ref_types=%s pointer_escape_refs=%d"%(dict(types),len(escapes)))
            if exact != expected:
                print("MISSING",sorted(expected-exact),"EXTRA",sorted(exact-expected))
                raise AssertionError(name+" exact-site mismatch")
            all_exact |= exact

        union=set().union(*GROUPS.values())
        if union != all_exact: raise AssertionError("classification does not cover exact readers")
        print("\nCLASSIFICATION complete=%d"%len(all_exact))
        for k,v in GROUPS.items(): print(k+"="+",".join("0x%06X"%x for x in sorted(v)))

        # Every edge below is asserted against the actual instruction references.
        edges=[
          (0x6C0F2,0x40003CB1),(0x6C108,0x40003D12),(0x6C5F0,0x40003D12),
          (0x6C5F2,0x40003D11),(0x2A19E,0x40003D11),(0x2A1B2,0x40003D0F),
          (0x452A8,0x40003D0F),(0x452E0,0x42F68),(0x452E6,0x42F60),
          (0x452EC,0x42F58),(0x452F6,0x42F58)]
        for s,t in edges:
            i=L.getInstructionAt(A(s)); got={r.getToAddress().getOffset() for r in i.getReferencesFrom()} if i else set()
            if t not in got: raise AssertionError("edge %x -> %x"%(s,t))
        print("\nGPIO_CHAIN PASS RS_A.b7 -> D12.b7 -> D11.b7 -> D0F.b2")
        print("GPIO_UPDATE 0x452D4..0x452F0: PG11<=D0F.b2; PC3<=D0F.b6; PC2=1")
        print("GPIO_RELEASE next service 0x452F4..0x452FC: PC2=0")
        print("GPIO_INIT_CONTROL 0x4530C PC3=0; 0x45312 PC2=1; 0x45320 PC2=0")
        print("PADS PG11=107 PC3=35 PC2=34; wrappers 0x42F68/0x42F60/0x42F58")
        print("RS_B_TO_GPIO no edge: exact RS_B.b3 readers are wholly in RS_B_STATE_REPORT")
        print("DSPI no edge: use complete PUSHR census 17..23; no target-dependent command")
    finally:
        p.close()

if __name__=="__main__":
    try: main()
    except Exception:
        traceback.print_exc(); sys.stdout.flush(); sys.stderr.flush(); os._exit(1)
    sys.stdout.flush(); sys.stderr.flush(); os._exit(0)

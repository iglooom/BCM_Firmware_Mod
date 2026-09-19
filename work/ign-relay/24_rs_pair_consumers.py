#!/usr/bin/env python3
"""Read-only census of every direct consumer of the native RS bit pair.

Prints all references, bit-use context, containing/sweep-adjacent function, calls,
computed calls, output-band accesses, and decompiles of every distinct reader.
Controls exercise direct, base+disp, output-HAL, and resolved computed-call paths.
"""
import os, sys, traceback
from collections import defaultdict
os.environ["GHIDRA_INSTALL_DIR"] = "/opt/ghidra"
import pyghidra
pyghidra.start()
from ghidra.base.project import GhidraProject
from ghidra.app.decompiler import DecompInterface
from ghidra.util.task import ConsoleTaskMonitor

ROOT = "/home/gl/Projects/ford/BCM/Research"
CELLS = {0x40003CB1:("RS_A",7), 0x40003C1E:("RS_B",3)}


def main():
    p = GhidraProject.openProject(os.path.join(ROOT,"ghidra_proj_fullflash"),"BCM_OwnerFlash",True)
    prog = p.openProgram("/","cflash.bin",True)
    try:
        af=prog.getAddressFactory().getDefaultAddressSpace(); A=lambda x:af.getAddress(x)
        fm=prog.getFunctionManager(); rm=prog.getReferenceManager(); L=prog.getListing()
        di=DecompInterface(); di.openProgram(prog); mon=ConsoleTaskMonitor()
        def fmt(i):
            return "<none>" if i is None else "%s  %-9s %s"%(i.getBytes().tostring() if False else "".join("%02X"%(b&255) for b in i.getBytes()),i.getMnemonicString(),i.toString())
        def fn(a):
            f=fm.getFunctionContaining(A(a)); return f
        print("# SCOPE")
        print("project=ghidra_proj_fullflash/BCM_OwnerFlash program=cflash.bin read_only=yes")
        print("targets=0x40003CB1 bit7, 0x40003C1E bit3; all Ghidra references plus +/-10 instruction context")
        print("# POSITIVE CONTROLS")
        controls=[(0xACDB0,0x40003CB1,"RS_A paired set store"),(0xACDBE,0x40003C1E,"RS_B paired set store"),(0x41392,0x40003D14,"output-shadow read"),(0x379F2,0x42F48,"computed/table callback PE7")]
        for site,want,label in controls:
            i=L.getInstructionAt(A(site)); tos={r.getToAddress().getOffset() for r in i.getReferencesFrom()} if i else set()
            print(("PASS" if want in tos else "FAIL"),label,"site=0x%06X"%site,"want=0x%08X"%want,"refs="+",".join("0x%X"%x for x in sorted(tos)))
        readers={}
        for cell,(nm,bit) in CELLS.items():
            refs=sorted(list(rm.getReferencesTo(A(cell))),key=lambda r:r.getFromAddress().getOffset())
            print("\n# ALL REFERENCES %s 0x%08X bit%d total=%d"%(nm,cell,bit,len(refs)))
            counts=defaultdict(int)
            for r in refs:
                site=r.getFromAddress().getOffset(); typ=str(r.getReferenceType()); counts[typ]+=1
                f=fn(site); ent=f.getEntryPoint().getOffset() if f else None
                if "READ" in typ and f: readers[ent]=f
                print("\nREF site=0x%06X type=%s fn=%s@%s"%(site,typ,f.getName() if f else "UNSWEPT","0x%06X"%ent if ent is not None else "-"))
                i=L.getInstructionAt(A(site))
                cur=i
                for _ in range(10):
                    q=L.getInstructionBefore(cur.getAddress()) if cur else None
                    if not q: break
                    cur=q
                for _ in range(21):
                    if not cur: break
                    mark="=>" if cur.getAddress().getOffset()==site else "  "
                    xr=[]
                    for x in cur.getReferencesFrom():
                        t=x.getToAddress().getOffset()
                        if t>=0x40000000 or x.getReferenceType().isCall() or x.getReferenceType().isJump(): xr.append("0x%X:%s"%(t,x.getReferenceType()))
                    print(" %s 0x%06X %-44s %s"%(mark,cur.getAddress().getOffset(),fmt(cur)," ".join(xr)))
                    cur=L.getInstructionAfter(cur.getAddress())
            print("SUMMARY",nm,dict(counts))
        print("\n# DISTINCT DIRECT-READER FUNCTIONS count=%d"%len(readers))
        for ent in sorted(readers):
            f=readers[ent]
            print("\n===== %s @0x%06X body=%s..%s ====="%(f.getName(),ent,f.getBody().getMinAddress(),f.getBody().getMaxAddress()))
            calls=[]; comps=[]; outs=[]
            it=L.getInstructions(f.getBody(),True)
            while it.hasNext():
                i=it.next(); m=i.getMnemonicString().lower(); site=i.getAddress().getOffset()
                if "bctr" in m or "blrl" in m: comps.append(site)
                for r in i.getReferencesFrom():
                    rt=r.getReferenceType(); t=r.getToAddress().getOffset()
                    if rt.isCall() or rt.isJump():
                        g=fm.getFunctionAt(r.getToAddress())
                        if g: calls.append((site,t,str(rt)))
                    if 0x40003C00 <= t <= 0x40003DFF: outs.append((site,t,str(rt)))
            print("CALLS",["%06X->%06X(%s)"%x for x in calls])
            print("COMPUTED",["0x%06X"%x for x in comps])
            print("OUTPUT_BAND",["%06X->%08X(%s)"%x for x in outs])
            res=di.decompileFunction(f,120,mon)
            print(res.getDecompiledFunction().getC() if res and res.decompileCompleted() else "DECOMPILE_FAIL "+(res.getErrorMessage() if res else ""))
    finally:
        p.close()

if __name__=="__main__":
    try: main()
    except Exception:
        traceback.print_exc(); sys.stdout.flush(); sys.stderr.flush(); os._exit(1)
    sys.stdout.flush(); sys.stderr.flush(); os._exit(0)

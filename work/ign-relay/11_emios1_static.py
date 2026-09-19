#!/usr/bin/env python3
"""Read-only eMIOS1 candidate/config trace for BCM_OwnerFlash.

Targets ignition 0x40002E3F and RS relay cells 0x40003CB1/0x40003C1E.
Prints positive controls, timer primitive callsites with resolvable logical-channel
arguments, runtime-record initializer callers, and relevant decompiles. No saves.
"""
import os, sys, traceback
from collections import defaultdict, deque
os.environ["GHIDRA_INSTALL_DIR"] = "/opt/ghidra"
import pyghidra
pyghidra.start()
from ghidra.base.project import GhidraProject
from ghidra.app.decompiler import DecompInterface
from ghidra.util.task import ConsoleTaskMonitor

ROOT = "/home/gl/Projects/ford/BCM/Research"
PROJ = os.path.join(ROOT, "ghidra_proj_fullflash")
CELLS = {0x40002E3F:"IGN", 0x40003CB1:"RS_CB1", 0x40003C1E:"RS_C1E"}
PRIMS = {0x3B60A:"arm", 0x3B63E:"clear", 0x3B65C:"service", 0x3B672:"unservice", 0x3BEEC:"dispatch"}


def main():
    project = GhidraProject.openProject(PROJ, "BCM_OwnerFlash", True)
    program = project.openProgram("/", "cflash.bin", True)
    try:
        af=program.getAddressFactory().getDefaultAddressSpace(); fm=program.getFunctionManager()
        rm=program.getReferenceManager(); listing=program.getListing(); dec=DecompInterface()
        dec.openProgram(program); mon=ConsoleTaskMonitor()
        A=lambda x: af.getAddress(x)
        def fn(x): return fm.getFunctionAt(A(x)) or fm.getFunctionContaining(A(x))
        def ops(i): return [str(i.getDefaultOperandRepresentation(k)) for k in range(i.getNumOperands())]
        def fmt(i):
            if not i:return "<none>"
            return "%s %-10s %s"%("".join("%02X"%(b&255) for b in i.getBytes()),i.getMnemonicString()," ".join(ops(i)))
        def decomp(ea):
            f=fn(ea); print("\n## DECOMP 0x%06X %s"%(ea, f.getName() if f else "NONE"))
            if not f:return
            r=dec.decompileFunction(f,120,mon)
            print(r.getDecompiledFunction().getC() if r and r.decompileCompleted() else "DECOMPILE_FAILED")
        def refs_read(f, addr):
            for r in rm.getReferencesTo(A(addr)):
                if r.getReferenceType().isRead() and fm.getFunctionContaining(r.getFromAddress())==f:return True
            return False
        def outgoing(f):
            ans=[]
            it=listing.getInstructions(f.getBody(),True)
            while it.hasNext():
                i=it.next()
                for r in i.getReferencesFrom():
                    if r.getReferenceType().isCall() or r.getReferenceType().isJump():
                        g=fm.getFunctionAt(r.getToAddress())
                        if g: ans.append((i.getAddress().getOffset(),g.getEntryPoint().getOffset()))
            return ans
        def reaches_primitive(start, maxdepth):
            sf=fn(start); q=deque([(sf,0)]) if sf else deque(); seen=set()
            while q:
                cf,d=q.popleft(); ce=cf.getEntryPoint().getOffset()
                if ce in seen: continue
                seen.add(ce)
                if d>=maxdepth: continue
                for _site,nxt in outgoing(cf):
                    if nxt in PRIMS: return True
                    nf=fm.getFunctionAt(A(nxt))
                    if nf:q.append((nf,d+1))
            return False
        def back_r3(site, limit=40):
            cur=listing.getInstructionAt(A(site)); walked=[]
            for _ in range(limit):
                cur=cur.getPrevious() if cur else None
                if not cur:break
                walked.append(cur)
                o=ops(cur)
                if o and o[0].lower()=="r3":
                    m=cur.getMnemonicString().lower()
                    if m in ("se_li","e_li") and len(o)>1:
                        try:return int(o[1],0),cur
                        except:pass
                    return None,cur
            return None,None

        print("# POSITIVE CONTROLS")
        ctl=[]
        for ea,label,want in [(0xB7C0E,"IGN direct reader",0x40002E3F),(0xACDB0,"RS_CB1 set store",0x40003CB1),(0xACDBE,"RS_C1E set store",0x40003C1E)]:
            i=listing.getInstructionAt(A(ea)); refs=[r.getToAddress().getOffset() for r in i.getReferencesFrom()]
            ok=want in refs; ctl.append(ok); print("%s: %s @0x%06X %s refs=%s"%(label,"PASS" if ok else "FAIL",ea,fmt(i),["0x%08X"%x for x in refs]))

        readers={}
        for cell,name in CELLS.items():
            fs={}
            for r in rm.getReferencesTo(A(cell)):
                if r.getReferenceType().isRead():
                    f=fm.getFunctionContaining(r.getFromAddress())
                    if f:fs[f.getEntryPoint().getOffset()]=f
            readers[cell]=fs
            print("%s readers=%d"%(name,len(fs)))

        # Bounded forward calls from target readers to timer primitives. Print exact primitive callsite
        # and recover r3 only when a local immediate definition is unambiguous.
        print("\n# TARGET-READER -> TIMER PRIMITIVE PATHS (depth<=4)")
        graph={}
        rows=[]
        for cell,name in CELLS.items():
            for ent,f in sorted(readers[cell].items()):
                q=deque([(f,0,[ent])]); seen={ent}
                while q:
                    cf,d,path=q.popleft()
                    if d>=4:continue
                    ce=cf.getEntryPoint().getOffset(); graph.setdefault(ce,outgoing(cf))
                    for site,nxt in graph[ce]:
                        np=path+[nxt]
                        if nxt in PRIMS:
                            ch,ev=back_r3(site)
                            rows.append((name,ent,site,nxt,ch,ev,np))
                        elif nxt not in seen:
                            nf=fm.getFunctionAt(A(nxt)); seen.add(nxt)
                            if nf:q.append((nf,d+1,np))
        # dedupe exact source/path end tuples
        uniq={}
        for row in rows: uniq[(row[0],row[1],row[2],row[3],tuple(row[6]))]=row
        for row in sorted(uniq.values(),key=lambda x:(x[0],x[1],x[2],len(x[6]))):
            name,ent,site,tgt,ch,ev,path=row
            print("%s reader=0x%06X call=0x%06X %s ch=%s depth=%d path=%s arg=%s"%(name,ent,site,PRIMS[tgt],str(ch),len(path)-1,"->".join("%06X"%x for x in path),fmt(ev)))
        print("path_rows=%d (computed/unresolved calls are holes)"%len(uniq))
        cgctl=reaches_primitive(0x32358,4)
        print("CONTROL callgraph APP_mcu_driver_init -> timer primitive depth<=4: %s"%("PASS" if cgctl else "FAIL"))

        print("\n# ALL TIMER PRIMITIVE CALLS WITH IMMEDIATE LOGICAL CHANNEL")
        for pe,label in PRIMS.items():
            f=fn(pe); hits=[]; total=0
            for r in rm.getReferencesTo(f.getEntryPoint()):
                if not (r.getReferenceType().isCall() or r.getReferenceType().isJump()):continue
                total+=1; site=r.getFromAddress().getOffset(); ch,ev=back_r3(site)
                if ch is not None:hits.append((site,ch,ev,fm.getFunctionContaining(r.getFromAddress())))
            print("%s total=%d immediate=%d"%(label,total,len(hits)))
            for site,ch,ev,cf in sorted(hits): print("  call=0x%06X ch=%d fn=%s arg=%s"%(site,ch,cf.getName() if cf else "UNSWEPT",fmt(ev)))

        print("\n# RUNTIME RECORD INITIALIZER FUN_3BA1C CALLERS")
        init=fn(0x3BA1C); callers=[]
        for r in rm.getReferencesTo(init.getEntryPoint()):
            if r.getReferenceType().isCall() or r.getReferenceType().isJump():
                site=r.getFromAddress().getOffset(); cf=fm.getFunctionContaining(r.getFromAddress())
                callers.append(cf.getEntryPoint().getOffset() if cf else site)
                print("call=0x%06X caller=%s ins=%s"%(site,cf.getName() if cf else "UNSWEPT",fmt(listing.getInstructionAt(r.getFromAddress()))))
        for ea in sorted(set(callers)):decomp(ea)
        for ea in [0x3BA1C,0x10DF6A,0x3B60A,0x3B63E,0x3B65C,0x3BEEC]:decomp(ea)
        print("\nCONTROL aggregate=%s"%("PASS" if all(ctl) and cgctl else "FAIL"))
        dec.dispose()
    finally:
        project.close()

if __name__=="__main__":
    try: main()
    except Exception: traceback.print_exc(); sys.stdout.flush();sys.stderr.flush();os._exit(1)
    sys.stdout.flush();sys.stderr.flush();os._exit(0)

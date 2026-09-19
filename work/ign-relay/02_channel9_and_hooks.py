#!/usr/bin/env python3
"""Read-only follow-up: resolve the output sweep and logical timer channel 9.

The 0x3857c unswept routine has two arms that both load r3=9 before the timer
arm helper.  This script preserves the exact instructions, inspects its helper
functions, the channel-table pointer writers, the service flag for channel 9,
and all direct channel-9 primitive call sites.  No project changes are saved.
"""
import os
import sys
import traceback
from collections import defaultdict

os.environ["GHIDRA_INSTALL_DIR"] = "/opt/ghidra"
import pyghidra  # noqa: E402
pyghidra.start()
from ghidra.base.project import GhidraProject  # noqa: E402
from ghidra.app.decompiler import DecompInterface  # noqa: E402
from ghidra.util.task import ConsoleTaskMonitor  # noqa: E402

ROOT = "/home/gl/Projects/ford/BCM/Research"
PROJ = os.path.join(ROOT, "ghidra_proj_fullflash")
NAME = "BCM_OwnerFlash"
PROG = "cflash.bin"

PRIMS = {0x3B60A: "arm", 0x3B63E: "clear", 0x3B65C: "service", 0x3B672: "unservice"}
DECS = [0x376CA, 0x37762, 0x36C5C, 0x37224, 0x378DA, 0x3BEEC]


def main():
    project = GhidraProject.openProject(PROJ, NAME, True)
    program = project.openProgram("/", PROG, True)
    try:
        af = program.getAddressFactory().getDefaultAddressSpace()
        fm = program.getFunctionManager()
        rm = program.getReferenceManager()
        listing = program.getListing()
        mem = program.getMemory()
        dec = DecompInterface(); dec.openProgram(program)
        mon = ConsoleTaskMonitor()

        def A(x): return af.getAddress(x)
        def fn(x): return fm.getFunctionAt(A(x)) or fm.getFunctionContaining(A(x))
        def ops(i):
            return [str(i.getDefaultOperandRepresentation(k)) for k in range(i.getNumOperands())]
        def fmt(i):
            if not i: return "<none>"
            raw = "".join("%02X" % (b & 0xff) for b in i.getBytes())
            return "%s %-10s %s" % (raw, i.getMnemonicString(), " ".join(ops(i)))
        def decomp(ea):
            f = fn(ea)
            print("\n## decompile 0x%06X fn=%s entry=%s" %
                  (ea, f.getName() if f else "NONE", f.getEntryPoint() if f else "NONE"))
            if not f: return
            r = dec.decompileFunction(f, 120, mon)
            print(r.getDecompiledFunction().getC() if r and r.decompileCompleted()
                  else "DECOMPILE_FAILED")

        print("# UNSWEPT OUTPUT SWEEP 0x3857C..0x38658")
        it = listing.getInstructions(A(0x3857C), True)
        while it.hasNext():
            i = it.next(); ea = i.getAddress().getOffset()
            if ea >= 0x38658: break
            mark = ""
            if ea == 0x38594: mark = " <-- logical channel r3=9"
            if ea in (0x385C2, 0x38626): mark = " <-- FUN_3B60A(channel 9, timeout)"
            if ea in (0x385E6, 0x3864A): mark = " <-- actuator mask dispatcher"
            print("%s %s%s" % (i.getAddress(), fmt(i), mark))

        print("\n# PREDECESSORS / ENTRY REFERENCES")
        for ea in (0x3857C, 0x385FA, 0x385C2, 0x38626):
            refs = list(rm.getReferencesTo(A(ea)))
            prev = listing.getInstructionBefore(A(ea))
            print("0x%06X refs=%s prev=%s fallthrough=%s" %
                  (ea, [(str(r.getFromAddress()), str(r.getReferenceType())) for r in refs],
                   prev.getAddress() if prev else None,
                   prev.getFallThrough() if prev else None))

        print("\n# CHANNEL-9 SERVICE CELL")
        print("DAT_400075C4 + 9*8 = 0x%08X (bit0 is the service/force-enable tested by FUN_3BEEC)" %
              (0x400075C4 + 9 * 8))

        # Find calls whose channel argument can be proven to be immediate 9 by a short
        # backward walk of r3.  A non-hit is not treated as proof of absence.
        print("\n# PROVEN IMMEDIATE-CHANNEL-9 CALLS")
        for pe, label in PRIMS.items():
            tf = fn(pe)
            if not tf: continue
            hits = []
            allcalls = []
            for r in rm.getReferencesTo(tf.getEntryPoint()):
                if not (r.getReferenceType().isCall() or r.getReferenceType().isJump()):
                    continue
                site = r.getFromAddress(); allcalls.append(site)
                cur = listing.getInstructionAt(site)
                found = None
                evidence = None
                for _ in range(20):
                    cur = cur.getPrevious() if cur else None
                    if not cur: break
                    o = ops(cur)
                    if not o or o[0].lower() != "r3": continue
                    m = cur.getMnemonicString().lower()
                    if m in ("se_li", "e_li") and len(o) > 1:
                        try: found = int(o[1], 0)
                        except Exception: pass
                        evidence = "%s %s" % (cur.getAddress(), fmt(cur))
                    break
                if found == 9:
                    hits.append((site, evidence))
            print("%s calls=%d proven_ch9=%d" % (label, len(allcalls), len(hits)))
            for site, ev in hits:
                cf = fm.getFunctionContaining(site)
                print("  call=%s fn=%s <- %s" %
                      (site, cf.getName() if cf else "UNSWEPT", ev))

        print("\n# CHANNEL-TABLE POINTER 0x40004204 REFERENCES")
        for r in rm.getReferencesTo(A(0x40004204)):
            site = r.getFromAddress(); f = fm.getFunctionContaining(site)
            print("%s %-8s fn=%s ins=%s" %
                  (site, r.getReferenceType(), f.getName() if f else "UNSWEPT",
                   fmt(listing.getInstructionAt(site))))

        writer_fns = set()
        for r in rm.getReferencesTo(A(0x40004204)):
            if r.getReferenceType().isWrite():
                f = fm.getFunctionContaining(r.getFromAddress())
                if f: writer_fns.add(f.getEntryPoint().getOffset())
        for ea in sorted(writer_fns): decomp(ea)

        print("\n# SERVICE-FLAG BASE 0x400075C4 REFERENCES")
        for r in rm.getReferencesTo(A(0x400075C4)):
            site = r.getFromAddress(); f = fm.getFunctionContaining(site)
            print("%s %-8s fn=%s ins=%s" %
                  (site, r.getReferenceType(), f.getName() if f else "UNSWEPT",
                   fmt(listing.getInstructionAt(site))))

        # The independent flash config is reached through pointers at 0x17050;
        # it is not the runtime record array and must not be indexed from 0x17050.
        # Do not print it here: doing so would repeat the conflation this trace is
        # intended to correct.

        print("\n# HELPER DECOMPILES")
        for ea in DECS: decomp(ea)
        dec.dispose()
    finally:
        try: project.close()
        except Exception: pass


if __name__ == "__main__":
    try:
        main()
    except Exception:
        traceback.print_exc(); sys.stdout.flush(); sys.stderr.flush(); os._exit(1)
    sys.stdout.flush(); sys.stderr.flush(); os._exit(0)

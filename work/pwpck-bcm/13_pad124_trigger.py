#!/usr/bin/env python3
"""Finish the pad-124 (PH12/pin141) control chain:
 - read the output-actuator table around 0x00016A18; locate the slot holding
   FUN_00042f50's pointer (the DATA ref at 0x016AD4) and its enable byte + bit index.
 - enumerate callers of the dispatcher FUN_000378da and back-resolve the mask arg (r3)
   so we learn which RAM bit triggers driving pin 141.
"""
import os, sys, traceback, struct
os.environ["GHIDRA_INSTALL_DIR"] = "/opt/ghidra"
import pyghidra
pyghidra.start()
from ghidra.base.project import GhidraProject
from ghidra.app.decompiler import DecompInterface
from ghidra.util.task import ConsoleTaskMonitor

ROOT = "/home/gl/Projects/ford/BCM/Research"
PROJ = os.path.join(ROOT, "ghidra_proj_fullflash")
DISPATCH = 0x000378DA
WRAP = 0x00042F50
TABLE = 0x00016A18
SLOT = 0x00016AD4


def main():
    project = GhidraProject.openProject(PROJ, "BCM_OwnerFlash", True)
    program = project.openProgram("/", "cflash.bin", True)
    try:
        af = program.getAddressFactory().getDefaultAddressSpace()
        fm = program.getFunctionManager()
        rm = program.getReferenceManager()
        listing = program.getListing()
        mem = program.getMemory()
        dec = DecompInterface(); dec.openProgram(program); mon = ConsoleTaskMonitor()

        def A(x): return af.getAddress(x)

        def rd(a, n):
            b = bytearray(n); mem.getBytes(A(a), b); return bytes(b)

        # dump the table region and find the u32 == WRAP (big-endian)
        print("### actuator table 0x%06X .. +0x120 (looking for ptr 0x%06X)" % (TABLE, WRAP))
        base = TABLE
        blob = rd(base, 0x120)
        for off in range(0, len(blob) - 4, 2):
            v = struct.unpack_from(">I", blob, off)[0]
            if v == WRAP or v == (WRAP | 1) or (v & 0xFFFFFFFE) == WRAP:
                print("   ptr @0x%06X = 0x%08X  (slot offset +0x%X from table)" % (base + off, v, off))
        # show slot 0x016AD4 context
        ctx = rd(SLOT - 0x10, 0x24)
        print("   bytes @0x%06X: %s" % (SLOT - 0x10, " ".join("%02X" % x for x in ctx)))

        # dispatcher callers + mask
        def ops(i): return [str(i.getDefaultOperandRepresentation(j)) for j in range(i.getNumOperands())]

        def r3_before(addr, depth=24):
            ins = listing.getInstructionAt(addr) or listing.getInstructionContaining(addr)
            for _ in range(depth):
                if ins is None: return None
                ins = listing.getInstructionBefore(ins.getAddress())
                if ins is None: return None
                o = ops(ins); mn = ins.getMnemonicString()
                if o and o[0] == "r3":
                    if mn in ("se_li", "e_li"):
                        try: return int(o[1], 0)
                        except Exception: return None
                    if mn == "e_lis":
                        return ("hi", o[1])
                    return None
            return None

        f = fm.getFunctionContaining(A(DISPATCH))
        entry = f.getEntryPoint().getOffset() if f else DISPATCH
        print("\n### callers of dispatcher FUN_000378da (entry 0x%06X)" % entry)
        for a in {entry, DISPATCH}:
            for r in rm.getReferencesTo(A(a)):
                fa = r.getFromAddress(); cf = fm.getFunctionContaining(fa)
                m = r3_before(fa)
                print("   from 0x%06X %-16s %s  mask r3=%s" % (
                    fa.getOffset(), cf.getName() if cf else "UNSWEPT",
                    str(r.getReferenceType()), m))

        # decompile the dispatcher's callers (unique funcs)
        callers = set()
        for a in {entry, DISPATCH}:
            for r in rm.getReferencesTo(A(a)):
                cf = fm.getFunctionContaining(r.getFromAddress())
                if cf: callers.add(cf.getEntryPoint().getOffset())
        for c in sorted(callers):
            f = fm.getFunctionContaining(A(c))
            r = dec.decompileFunction(f, 120, mon)
            print("\n##### dispatcher caller 0x%06X (%s)" % (c, f.getName()))
            if r and r.decompileCompleted():
                print(r.getDecompiledFunction().getC()[:2600])
    except Exception:
        traceback.print_exc()
    finally:
        try: project.close()
        except Exception: pass
    sys.stdout.flush(); sys.stderr.flush()
    os._exit(0)


main()

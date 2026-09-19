#!/usr/bin/env python3
"""Trace what firmware state drives pin 141 (pad124) low/high.
Chain: FUN_00042f50 ptr sits in actuator table @0x016A18, walked by dispatcher
FUN_000378da(trigger_mask). The dispatcher calls slot.fn(0) -> pin LOW when the
slot's trigger bit is set. Find: (a) the slot index/bit of the pad124 fn ptr, and
its enable byte; (b) disassemble the two dispatcher callers 0x0385E6/0x03864A
(unswept) and resolve the trigger_mask (r3) source; (c) find where pin124 is driven
HIGH (init/assert) — scan for a writer of GPDO124 init or another FUN_00042f50 arg.
Read-only, OWNER image.
"""
import os, sys, traceback, struct
os.environ["GHIDRA_INSTALL_DIR"] = "/opt/ghidra"
import pyghidra
pyghidra.start()
from ghidra.base.project import GhidraProject
from ghidra.program.model.address import AddressSet
from ghidra.app.cmd.disassemble import DisassembleCommand
from ghidra.program.model.lang import RegisterValue
from java.math import BigInteger

ROOT = "/home/gl/Projects/ford/BCM/Research"
PROJ = os.path.join(ROOT, "ghidra_proj_fullflash")
TABLE = 0x00016A18
WRAP = 0x00042F50
DISPATCH = 0x000378DA


def main():
    project = GhidraProject.openProject(PROJ, "BCM_OwnerFlash", True)
    program = project.openProgram("/", "cflash.bin", True)
    try:
        af = program.getAddressFactory().getDefaultAddressSpace()
        listing = program.getListing()
        fm = program.getFunctionManager()
        rm = program.getReferenceManager()
        mem = program.getMemory()

        def A(x): return af.getAddress(x)

        def ops(i):
            return " ".join(str(i.getDefaultOperandRepresentation(j)) for j in range(i.getNumOperands()))

        # (a) dump the actuator table: 16 slots of [enable u32][fnptr u32]? decompile said
        # per-slot: enable byte at +N, fn ptr at +N+4. Base read starts at pbVar3[0x40].
        print("### actuator table around 0x%06X : find WRAP ptr 0x%06X" % (TABLE, WRAP))
        blob = bytearray(0x100); mem.getBytes(A(TABLE), blob)
        for off in range(0, len(blob) - 4):
            v = struct.unpack_from(">I", blob, off)[0]
            if (v & 0xFFFFFFFE) == WRAP:
                # slot layout: fn ptr at table+off; enable byte 4 before it
                slotbase = off - 4
                # bit index: fn ptrs are at base+0x44,0x4c,... => (off-0x44)/8 within iter,
                # iter = (off-0x44)//0x40
                idx = None
                rel = off - 0x44
                if rel >= 0 and rel % 8 == 0:
                    iters = rel // 0x40
                    within = (rel % 0x40) // 8
                    idx = iters * 8 + within
                en = blob[slotbase] if 0 <= slotbase < len(blob) else None
                print("   WRAP ptr @ table+0x%X (abs 0x%06X) = 0x%08X ; enable byte @+0x%X = 0x%02X ; trigger BIT = %s"
                      % (off, TABLE + off, v, slotbase, en if en is not None else -1,
                         ("%d (mask 0x%X)" % (idx, 1 << idx)) if idx is not None else "?"))
        print("   raw table[0x40:0xC0]:", " ".join("%02X" % b for b in blob[0x40:0xC0]))

        # (b) disassemble the two dispatcher callers (unswept) with forced VLE
        val = RegisterValue(program.getLanguage().getContextBaseRegister(),
                            BigInteger("20000000", 16), BigInteger("FFFFFFFF", 16))
        tid = program.startTransaction("dis")
        try:
            for lo, hi in ((0x038560, 0x038660), (0x0385C0, 0x0386A0)):
                pc = program.getProgramContext()
                try:
                    pc.setRegisterValue(A(lo), A(hi), val)
                except Exception:
                    pass
                DisassembleCommand(A(lo), AddressSet(A(lo), A(hi - 1)), True).applyTo(program)
        finally:
            program.endTransaction(tid, True)

        for site in (0x0385E6, 0x03864A):
            print("\n### dispatcher call context around 0x%06X" % site)
            a = site - 0x30
            ip = listing.getInstructions(A(a), True)
            while ip.hasNext():
                i = ip.next()
                off = i.getAddress().getOffset()
                if off > site + 8: break
                mk = " <== CALL" if off == site else ""
                b = " ".join("%02X" % (x & 0xFF) for x in i.getBytes())
                print("   %06X %-11s %-12s %s%s" % (off, b, i.getMnemonicString(), ops(i), mk))

        # (c) who calls the FUNCTION containing 0x0385E6 (the shutdown driver), and what gates it
        f = fm.getFunctionContaining(A(0x0385E6))
        print("\n### function containing 0x0385E6:", f.getName() if f else "UNSWEPT")
        if f:
            for r in rm.getReferencesTo(f.getEntryPoint()):
                fa = r.getFromAddress(); cf = fm.getFunctionContaining(fa)
                print("   caller 0x%06X %s %s" % (fa.getOffset(), cf.getName() if cf else "UNSWEPT", r.getReferenceType()))
    except Exception:
        traceback.print_exc()
    finally:
        try: project.close()
        except Exception: pass
    sys.stdout.flush(); sys.stderr.flush()
    os._exit(0)


main()

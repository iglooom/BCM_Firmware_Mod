#!/usr/bin/env python3
"""Find the firmware driver of pad 118 (0x76 = PH6 = PCR118, BCM pin 141).
Table-driven pad HAL: no register address in the image; the pad is named by its
NUMBER as an immediate argument to the write HAL FUN_0003B4D2(pad,val) (and read
HAL FUN_0003B4AE(pad)), or inside the bulk fan-out FUN_00041350.

Approach (read-only, OWNER image):
  1) Enumerate every caller of FUN_0003B4D2 / FUN_0003B4AE; back-resolve the pad
     immediate (r3) at the call; report any that equal 124.
  2) Scan the WHOLE image for the immediate 124/0x76 loaded into r3 shortly before
     a call (catch wrappers the ref scan splits).
  3) Decompile FUN_00041350 (bulk fan-out) and FUN_00042FA4 (computed-pad hole)
     and grep for 124/0x76.
Controls: the same walk must recover a KNOWN pad (0x5A, proven written at
FUN_0003B4D2 in log 412) — assert we see 0x5A, else the instrument is blind.
"""
import os, sys, traceback
os.environ["GHIDRA_INSTALL_DIR"] = "/opt/ghidra"
import pyghidra
pyghidra.start()
from ghidra.base.project import GhidraProject
from ghidra.app.decompiler import DecompInterface
from ghidra.util.task import ConsoleTaskMonitor

ROOT = "/home/gl/Projects/ford/BCM/Research"
PROJ = os.path.join(ROOT, "ghidra_proj_fullflash")
WRITE_HAL = 0x0003B4D2
READ_HAL = 0x0003B4AE
FANOUT = 0x00041350
HOLE = 0x00042FA4
TARGET = 0x76  # PH6 = PCR118 = pad 118


def main():
    project = GhidraProject.openProject(PROJ, "BCM_OwnerFlash", True)
    program = project.openProgram("/", "cflash.bin", True)
    try:
        af = program.getAddressFactory().getDefaultAddressSpace()
        fm = program.getFunctionManager()
        rm = program.getReferenceManager()
        listing = program.getListing()

        def A(x): return af.getAddress(x)

        def ops(i):
            return [str(i.getDefaultOperandRepresentation(j)) for j in range(i.getNumOperands())]

        # back-resolve the immediate placed in r3 within `depth` insns before addr
        def r3_before(addr, depth=20):
            ins = listing.getInstructionAt(addr)
            if ins is None:
                ins = listing.getInstructionContaining(addr)
            for _ in range(depth):
                if ins is None:
                    return None
                ins = listing.getInstructionBefore(ins.getAddress())
                if ins is None:
                    return None
                a = ins; mn = a.getMnemonicString(); o = ops(a)
                if not o:
                    continue
                if o[0] == "r3":
                    if mn in ("se_li", "e_li", "e_lis"):
                        try: return int(o[1], 0)
                        except Exception: return None
                    if mn in ("se_mr", "se_mtar", "mr"):
                        return None  # r3 comes from another reg — unresolved
            return None

        seen = {}   # pad -> list of call sites
        for hal, nm in ((WRITE_HAL, "WRITE"), (READ_HAL, "READ")):
            for r in rm.getReferencesTo(A(hal)):
                fa = r.getFromAddress()
                if not str(r.getReferenceType()).upper().endswith("CALL") and "CALL" not in str(r.getReferenceType()).upper():
                    continue
                pad = r3_before(fa)
                f = fm.getFunctionContaining(fa)
                rec = (hal, nm, fa.getOffset(), f.getName() if f else "UNSWEPT", pad)
                seen.setdefault(pad, []).append(rec)

        print("=== pad immediates resolved at HAL call sites ===")
        ctrl_ok = False
        for pad in sorted((p for p in seen if p is not None)):
            marks = ""
            if pad == 0x5A: ctrl_ok = True; marks = "  <-- CONTROL (known written)"
            if pad == TARGET: marks = "  <== *** PAD 124 / PH6 ***"
            sites = seen[pad]
            print("  pad %3d (0x%02X)  x%d  %s%s" % (pad, pad, len(sites),
                  ", ".join("%s@0x%06X(%s)" % (n, a, fn) for _, n, a, fn, _ in sites[:6]), marks))
        print("  unresolved r3 at %d sites" % len(seen.get(None, [])))
        print("CONTROL 0x5A recovered:", "PASS" if ctrl_ok else "FAIL (instrument blind)")

        # explicit report for 124
        print("\n=== PAD 124 (0x76) call sites ===")
        if TARGET in seen:
            for hal, nm, a, fn, pad in seen[TARGET]:
                print("  %s @0x%06X in %s" % (nm, a, fn))
        else:
            print("  none via direct immediate at a HAL call — checking wrappers/fan-out/hole")

        # whole-image scan for immediate 124 into r3 then a bl to the HAL
        print("\n=== whole-image: e_li/se_li r3,0x76 followed by bl to write/read HAL ===")
        ip = listing.getInstructions(True); hits = 0
        prev = []
        for i in [None]:
            pass
        it = listing.getInstructions(True)
        window = []
        while it.hasNext():
            ins = it.next()
            window.append(ins)
            if len(window) > 12: window.pop(0)
            mn = ins.getMnemonicString()
            if mn in ("e_bl", "se_bl"):
                o = ops(ins)
                tgt = None
                try: tgt = int(o[0], 0)
                except Exception: tgt = None
                if tgt in (WRITE_HAL, READ_HAL):
                    # look back for r3 = 0x76
                    for w in reversed(window[:-1]):
                        wo = ops(w)
                        if wo and wo[0] == "r3" and w.getMnemonicString() in ("se_li", "e_li"):
                            try: v = int(wo[1], 0)
                            except Exception: v = None
                            if v == TARGET:
                                f = fm.getFunctionContaining(ins.getAddress())
                                print("  0x%06X (%s) -> HAL 0x%06X with r3=0x76" % (
                                    ins.getAddress().getOffset(), f.getName() if f else "UNSWEPT", tgt))
                                hits += 1
                            break
        print("  hits:", hits)

        dec = DecompInterface(); dec.openProgram(program); mon = ConsoleTaskMonitor()
        for ea, nm in ((FANOUT, "FUN_00041350 fan-out"), (HOLE, "FUN_00042FA4 computed-pad hole")):
            f = fm.getFunctionContaining(A(ea))
            print("\n##### %s @0x%06X (%s)" % (nm, ea, f.getName() if f else "none"))
            if f:
                r = dec.decompileFunction(f, 120, mon)
                if r and r.decompileCompleted():
                    c = r.getDecompiledFunction().getC()
                    # print lines mentioning 0x7c or 124
                    interesting = [ln for ln in c.splitlines() if "0x7c" in ln.lower() or "124" in ln]
                    print("  lines mentioning 0x76/124:", len(interesting))
                    for ln in interesting[:30]:
                        print("   ", ln.strip())
                    if not interesting:
                        print("  (none; first 1500 chars for structure)")
                        print(c[:1500])
    except Exception:
        traceback.print_exc()
    finally:
        try: project.close()
        except Exception: pass
    sys.stdout.flush(); sys.stderr.flush()
    os._exit(0)


main()

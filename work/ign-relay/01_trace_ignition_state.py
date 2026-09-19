#!/usr/bin/env python3
"""Read-only evidence trace for BCM ignition/power state and outputs.

Opens only ghidra_proj_fullflash/BCM_OwnerFlash and prints reproducible evidence.
It does not save or mutate the project.  CAN database names other than the two
names supplied in the research question are deliberately not copied here.
"""
import json
import os
import sys
import traceback
from collections import Counter, defaultdict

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

IGN_CODE = 0x40002E3F
IGN_VALID = 0x40002E40
IGN_MIRROR = 0x40002E41
IGN_STATUS = 0x40002F07
POWER_AUX = 0x40001D85
WAKE_A = 0x40003D14
WAKE_B = 0x40003D15
RELAY_A = 0x40003CB1
RELAY_B = 0x40003C1E
CHANNEL_TABLE = 0x40004204
CHANNEL_FLAGS = 0x400075C4

DECOMPILE = [
    (0x06A69A, "ign_code commit epilogue"),
    (0x06A7AE, "ignition supervisor dispatch"),
    (0x06B5F2, "Ignition_Status derivation"),
    (0x0B7C0A, "ign_code to PCM-wakeup shadow"),
    (0x0378DA, "indirect actuator dispatcher"),
    (0x042F50, "pad-124/PH12 wrapper"),
    (0x03B4D2, "generic GPDO write HAL"),
    (0x03B60A, "timer channel arm"),
    (0x03B63E, "timer channel clear"),
    (0x03B65C, "timer channel service"),
    (0x03BEEC, "channel to timer-hardware dispatcher"),
]

RANGES = [
    (0x04C720, 0x04C7D8, "0x80 composition sites"),
    (0x04D118, 0x04D140, "0x3A0 composition site"),
    (0x06B5F2, 0x06B638, "Ignition_Status derivation instructions"),
    (0x0B7C0A, 0x0B7C50, "ign-code wake-output gate"),
    (0x038570, 0x038656, "two actuator/timer sweeps"),
    (0x042F50, 0x042F58, "pad-124 wrapper"),
]

HW_TARGETS = {
    0x03B4D2: "GPDO_write",
    0x042F50: "pad124_wrapper",
    0x0378DA: "actuator_dispatch",
    0x03B60A: "timer_arm",
    0x03B63E: "timer_clear",
    0x03B65C: "timer_service",
    0x03BEEC: "timer_hw_dispatch",
}


def main():
    # Table-derived TX binding, independent of Ghidra's reference manager.
    maps = json.load(open(os.path.join(ROOT, "work/owner/net_frame_maps.json")))
    sigs = json.load(open(os.path.join(ROOT, "work/owner/tx_signal_dict.json")))
    ms = next(v for k, v in maps.items() if k.startswith("CAN1_MS@"))
    print("# TABLE-DERIVED FRAME BINDINGS")
    for cid in ("0x080", "0x3A0"):
        row = next(x for x in ms["tx"] if x["can_id"] == cid)
        print("%s: MB=%d CS=%s image=%s present=%s bytes=%s" %
              (cid, row["mb"], row["cs"], row["image_base"],
               row["present_mask"], row["bytes"]))
    wanted_dests = set(range(0x400009FD, 0x40000A05)) | set(range(0x40000A69, 0x40000A71))
    for r in sigs:
        if not r.get("dest"):
            continue
        if int(r["dest"], 16) in wanted_dests and r.get("src") in {
                hex(x) for x in (IGN_CODE, IGN_VALID, IGN_MIRROR, IGN_STATUS, POWER_AUX)}:
            print("signal site=%s desc=%s dest=%s mask=0x%02X shift=%d src=%s" %
                  (r["site"], r["desc"], r["dest"], r["mask"], r["shift"], r["src"]))

    project = GhidraProject.openProject(PROJ, NAME, True)
    program = project.openProgram("/", PROG, True)
    try:
        af = program.getAddressFactory().getDefaultAddressSpace()
        listing = program.getListing()
        fm = program.getFunctionManager()
        rm = program.getReferenceManager()
        mon = ConsoleTaskMonitor()
        dec = DecompInterface()
        dec.openProgram(program)

        def A(x):
            return af.getAddress(x)

        def fn_at(x):
            f = fm.getFunctionAt(A(x)) or fm.getFunctionContaining(A(x))
            return f

        def fmt_ins(ins):
            if ins is None:
                return "<no instruction>"
            raw = "".join("%02X" % (b & 0xFF) for b in ins.getBytes())
            return "%s %-10s %s" % (raw, ins.getMnemonicString(),
                                     " ".join(str(ins.getDefaultOperandRepresentation(i))
                                              for i in range(ins.getNumOperands())))

        print("\n# REFERENCE COUNTS AND EXACT WRITE SITES")
        cells = [IGN_CODE, IGN_VALID, IGN_MIRROR, IGN_STATUS, POWER_AUX,
                 WAKE_A, WAKE_B, RELAY_A, RELAY_B, CHANNEL_TABLE, CHANNEL_FLAGS]
        for cell in cells:
            refs = list(rm.getReferencesTo(A(cell)))
            ctr = Counter("W" if r.getReferenceType().isWrite() else
                          "R" if r.getReferenceType().isRead() else "O" for r in refs)
            print("0x%08X refs=%d R=%d W=%d O=%d" %
                  (cell, len(refs), ctr["R"], ctr["W"], ctr["O"]))
            if cell in (IGN_CODE, IGN_MIRROR, IGN_STATUS, RELAY_A, RELAY_B):
                for r in refs:
                    if not r.getReferenceType().isWrite():
                        continue
                    site = r.getFromAddress()
                    f = fm.getFunctionContaining(site)
                    print("  W %s %-58s fn=%s" %
                          (site, fmt_ins(listing.getInstructionAt(site)),
                           f.getName() if f else "UNSWEPT"))

        print("\n# SELECTED INSTRUCTION RANGES")
        for lo, hi, title in RANGES:
            print("\n## %s [0x%06X,0x%06X)" % (title, lo, hi))
            it = listing.getInstructions(A(lo), True)
            n = 0
            while it.hasNext():
                ins = it.next()
                off = ins.getAddress().getOffset()
                if off >= hi:
                    break
                print("%s  %s" % (ins.getAddress(), fmt_ins(ins)))
                n += 1
            print("instructions=%d" % n)

        print("\n# DECOMPILES")
        for ea, title in DECOMPILE:
            f = fn_at(ea)
            print("\n## %s @0x%06X function=%s entry=%s" %
                  (title, ea, f.getName() if f else "NONE",
                   f.getEntryPoint() if f else "NONE"))
            if f is None:
                continue
            res = dec.decompileFunction(f, 120, mon)
            if not res or not res.decompileCompleted():
                print("DECOMPILE_FAILED")
                continue
            text = res.getDecompiledFunction().getC()
            # Avoid giant unrelated sweep tails while retaining all target-bearing lines.
            if len(text) <= 14000:
                print(text)
            else:
                print("decompile_chars=%d (target-bearing lines + context omitted)" % len(text))
                lines = text.splitlines()
                needles = ("40002e3f", "40002e40", "40002e41", "40002f07",
                           "40003d14", "40003d15", "400075c4", "40004204",
                           "c3fa", "c3ff", "fff3c")
                keep = set()
                for i, line in enumerate(lines):
                    if any(n in line.lower() for n in needles):
                        keep.update(range(max(0, i - 5), min(len(lines), i + 6)))
                for i in sorted(keep):
                    print("%04d %s" % (i + 1, lines[i]))

        print("\n# DIRECT IGN-CODE READER / HARDWARE-CALL INTERSECTION")
        ign_reader_functions = set()
        for r in rm.getReferencesTo(A(IGN_CODE)):
            if not r.getReferenceType().isRead():
                continue
            f = fm.getFunctionContaining(r.getFromAddress())
            if f:
                ign_reader_functions.add(f.getEntryPoint().getOffset())
        hw_call_functions = defaultdict(set)
        for target, label in HW_TARGETS.items():
            tf = fn_at(target)
            if not tf:
                continue
            for r in rm.getReferencesTo(tf.getEntryPoint()):
                if not (r.getReferenceType().isCall() or r.getReferenceType().isJump()):
                    continue
                f = fm.getFunctionContaining(r.getFromAddress())
                if f:
                    hw_call_functions[f.getEntryPoint().getOffset()].add(label)
        inter = sorted(ign_reader_functions & set(hw_call_functions))
        print("ign_reader_functions=%d hw_caller_functions=%d intersection=%d" %
              (len(ign_reader_functions), len(hw_call_functions), len(inter)))
        for ea in inter:
            f = fn_at(ea)
            print("  0x%06X %s -> %s" %
                  (ea, f.getName() if f else "?", sorted(hw_call_functions[ea])))
        print("NOTE: empty intersection proves only no same-function direct call; indirect/table/"
              "state-shadow paths remain.")

        print("\n# CALLERS / REFERENCES OF OUTPUT CHOKE POINTS")
        for target, label in HW_TARGETS.items():
            f = fn_at(target)
            entry = f.getEntryPoint() if f else A(target)
            refs = list(rm.getReferencesTo(entry))
            print("\n%s target=0x%06X entry=%s refs=%d" % (label, target, entry, len(refs)))
            for r in refs:
                if not (r.getReferenceType().isCall() or r.getReferenceType().isJump()
                        or str(r.getReferenceType()) == "DATA"
                        or str(r.getReferenceType()) == "COMPUTED_CALL"):
                    continue
                site = r.getFromAddress()
                cf = fm.getFunctionContaining(site)
                print("  %s %-18s fn=%s ins=%s" %
                      (site, r.getReferenceType(), cf.getName() if cf else "UNSWEPT",
                       fmt_ins(listing.getInstructionAt(site))))

        dec.dispose()
    except Exception:
        traceback.print_exc()
        raise
    finally:
        try:
            project.close()
        except Exception:
            pass


if __name__ == "__main__":
    try:
        main()
    except Exception:
        traceback.print_exc()
        sys.stdout.flush(); sys.stderr.flush()
        os._exit(1)
    sys.stdout.flush(); sys.stderr.flush()
    os._exit(0)

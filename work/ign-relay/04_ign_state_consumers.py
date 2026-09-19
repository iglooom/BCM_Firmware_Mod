#!/usr/bin/env python3
"""Find output-facing consumers of the BCM ignition/power-state byte.

Read-only BCM_OwnerFlash analysis.  Enumerates every function containing a READ
reference to 0x40002E3F, then reports direct/short call reachability to known
physical-output primitives and writes into the output-shadow RAM band.

Controls:
* FUN_000B7C0A must be recovered as an ignition-state reader.
* Its writes to 0x40003D14/15 must be recovered from Ghidra references.
* The known PH12 wrapper FUN_00042F50 must reach the pad-write HAL.
A failed control makes the corresponding negative inconclusive.
"""
import os
import sys
import traceback
from collections import defaultdict, deque

os.environ["GHIDRA_INSTALL_DIR"] = "/opt/ghidra"
import pyghidra  # noqa: E402

pyghidra.start()
from ghidra.base.project import GhidraProject  # noqa: E402

ROOT = "/home/gl/Projects/ford/BCM/Research"
PROJECT = os.path.join(ROOT, "ghidra_proj_fullflash")
NAME = "BCM_OwnerFlash"
PROGRAM = "cflash.bin"
IGN = 0x40002E3F
OUT_LO, OUT_HI = 0x40003C00, 0x40003E00
TARGETS = {
    0x0003B4D2: "pad_write_HAL",
    0x0003B60A: "timer_arm",
    0x0003B63E: "timer_clear",
    0x0003B65C: "timer_service",
    0x0003B6A4: "timer_unservice",
    0x0003BEEC: "timer_hw_dispatch",
    0x000378DA: "actuator_dispatch",
    0x00042F50: "PH12_PCM_wrapper",
    0x00041350: "periodic_GPDO_fan",
}
MAX_DEPTH = 3


def main():
    project = GhidraProject.openProject(PROJECT, NAME, True)
    program = project.openProgram("/", PROGRAM, True)
    try:
        af = program.getAddressFactory().getDefaultAddressSpace()
        fm = program.getFunctionManager()
        rm = program.getReferenceManager()
        listing = program.getListing()

        def A(x):
            return af.getAddress(x)

        def fdesc(f):
            return "%s@0x%06X" % (f.getName(), f.getEntryPoint().getOffset())

        def outgoing(f):
            out = set()
            it = listing.getInstructions(f.getBody(), True)
            while it.hasNext():
                ins = it.next()
                for ref in ins.getReferencesFrom():
                    typ = str(ref.getReferenceType()).upper()
                    if "CALL" not in typ and "JUMP" not in typ:
                        continue
                    callee = fm.getFunctionAt(ref.getToAddress())
                    if callee is not None:
                        out.add(callee.getEntryPoint().getOffset())
            return out

        readers = {}
        for ref in rm.getReferencesTo(A(IGN)):
            if not ref.getReferenceType().isRead():
                continue
            f = fm.getFunctionContaining(ref.getFromAddress())
            if f is not None:
                readers[f.getEntryPoint().getOffset()] = f

        print("ignition-state cell 0x%08X" % IGN)
        print("reader functions=%d" % len(readers))
        ctl_reader = 0x000B7C0A in readers
        print("CONTROL reader FUN_000B7C0A recovered: %s" %
              ("PASS" if ctl_reader else "FAIL"))

        graph = {}
        interesting = []
        for ent, f in sorted(readers.items()):
            graph.setdefault(ent, outgoing(f))
            q = deque([(ent, 0, [ent])])
            seen = {ent}
            reaches = {}
            while q:
                cur, depth, path = q.popleft()
                if depth >= MAX_DEPTH:
                    continue
                cf = fm.getFunctionAt(A(cur))
                if cf is None:
                    continue
                graph.setdefault(cur, outgoing(cf))
                for nxt in graph[cur]:
                    np = path + [nxt]
                    if nxt in TARGETS and nxt != ent:
                        old = reaches.get(nxt)
                        if old is None or len(np) < len(old):
                            reaches[nxt] = np
                    if nxt not in seen:
                        seen.add(nxt)
                        q.append((nxt, depth + 1, np))

            writes = defaultdict(list)
            it = listing.getInstructions(f.getBody(), True)
            while it.hasNext():
                ins = it.next()
                for ref in ins.getReferencesFrom():
                    if not ref.getReferenceType().isWrite():
                        continue
                    dst = ref.getToAddress().getOffset()
                    if OUT_LO <= dst < OUT_HI:
                        writes[dst].append(ins.getAddress().getOffset())

            if reaches or writes:
                interesting.append((ent, f, reaches, writes))

        print("output-facing reader functions=%d" % len(interesting))
        for ent, f, reaches, writes in interesting:
            print("\n%s" % fdesc(f))
            for dst, sites in sorted(writes.items()):
                print("  W 0x%08X at %s" %
                      (dst, ",".join("0x%06X" % x for x in sites)))
            for tgt, path in sorted(reaches.items()):
                print("  CALL[%d] %s path=%s" %
                      (len(path) - 1, TARGETS[tgt],
                       " -> ".join("0x%06X" % x for x in path)))

        wake = next((row for row in interesting if row[0] == 0x000B7C0A), None)
        ctl_shadow = bool(wake and 0x40003D14 in wake[3] and 0x40003D15 in wake[3])
        print("\nCONTROL wake writes D14 and D15: %s" %
              ("PASS" if ctl_shadow else "FAIL"))

        ph = fm.getFunctionAt(A(0x00042F50))
        ph_calls = outgoing(ph) if ph else set()
        ctl_ph = 0x0003B4D2 in ph_calls
        print("CONTROL PH12 wrapper directly reaches pad HAL: %s" %
              ("PASS" if ctl_ph else "FAIL"))
        print("scope: %d ignition-reader functions; call depth <= %d; output band "
              "0x%08X..0x%08X" % (len(readers), MAX_DEPTH, OUT_LO, OUT_HI - 1))
        print("NOTE: computed calls without a resolved target remain holes.")
    except Exception:
        traceback.print_exc()
        raise
    finally:
        project.close()
    sys.stdout.flush()
    sys.stderr.flush()


if __name__ == "__main__":
    main()
    os._exit(0)

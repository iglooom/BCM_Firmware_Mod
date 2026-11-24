#!/usr/bin/env python3
"""Which Ghidra project should I use for THESE addresses?

Run this BEFORE concluding an address is "unswept" and before hand-decoding
anything. AGENTS.md rule 1: four projects, addresses are not interchangeable.

The trap this exists to stop: the build/verify project (`ghidra_proj` /
flash_merged.bin) is analysed only as far as the acc-fix/rke-lock patch
pipeline needed -- ~2.2k functions. The full-flash analysis project
(`ghidra_proj_fullflash` / cflash.bin) holds ~13.6k over byte-identical
application code, already named from prior work. Querying the thin one gives
`getFunctionContaining() -> None`, which reads like "this code is unswept, all
reference scans are blind here" but is really "wrong project".

    python3 work/which_proj.py 0x452A8 0x42F58

Then use the matching decompile wrapper:
    ghidra_proj            -> python3 work/gw_dec.py 0xADDR
    ghidra_proj_fullflash  -> python3 work/owner/gw_dec_owner.py 0xADDR
"""
import os
import sys
import traceback

os.environ["GHIDRA_INSTALL_DIR"] = "/opt/ghidra"
import pyghidra                                        # noqa: E402

pyghidra.start()
from ghidra.base.project import GhidraProject          # noqa: E402

ROOT = "/home/gl/Projects/ford/BCM/Research"

# (project dir, project name, program, decompile wrapper)
PROJECTS = [
    ("ghidra_proj", "BCM_C1MCA", "flash_merged.bin",
     "work/gw_dec.py"),
    ("ghidra_proj_fullflash", "BCM_OwnerFlash", "cflash.bin",
     "work/owner/gw_dec_owner.py"),
    ("ghidra_proj_accfix_rkelock", "BCM_AccFixRkeLock", "flash_merged.bin",
     None),
    ("ghidra_proj_sbl", "SBL", None, None),
]


def probe(proj_dir, name, prog, addrs):
    """Return (function_count, {addr: fn_name_or_None}) or None if unavailable."""
    path = os.path.join(ROOT, proj_dir)
    if not os.path.isdir(path):
        return None
    project = None
    try:
        project = GhidraProject.openProject(path, name, True)
        program = project.openProgram("/", prog, True)
        fm = program.getFunctionManager()
        af = program.getAddressFactory().getDefaultAddressSpace()
        out = {}
        for a in addrs:
            f = fm.getFunctionContaining(af.getAddress(a))
            out[a] = (f.getName(), f.getEntryPoint().getOffset()) if f else None
        return fm.getFunctionCount(), out
    except Exception:
        return None
    finally:
        try:
            if project is not None:
                project.close()
        except Exception:
            pass


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    addrs = [int(a, 16) for a in sys.argv[1:]]
    results = []
    for proj_dir, name, prog, wrapper in PROJECTS:
        if prog is None:
            continue
        r = probe(proj_dir, name, prog, addrs)
        if r is None:
            continue
        count, hits = r
        results.append((proj_dir, name, wrapper, count, hits))

    if not results:
        print("no project could be opened (is another process holding them?)")
        return 1

    for proj_dir, name, wrapper, count, hits in results:
        resolved = sum(1 for v in hits.values() if v)
        print("### %-28s %-18s %6d functions   resolves %d/%d"
              % (proj_dir, name, count, resolved, len(hits)))
        for a in addrs:
            v = hits[a]
            print("      0x%06X  %s" % (
                a, "%s @0x%06X" % (v[0], v[1]) if v else "UNSWEPT"))

    best = max(results, key=lambda r: (sum(1 for v in r[4].values() if v), r[3]))
    print()
    print("=> use %s (%s)" % (best[0], best[1]))
    if best[2]:
        print("   python3 %s %s" % (best[2],
                                    " ".join("0x%X" % a for a in addrs)))
    worst = min(results, key=lambda r: sum(1 for v in r[4].values() if v))
    if sum(1 for v in worst[4].values() if v) < sum(1 for v in best[4].values() if v):
        print("   NOTE: %s reports UNSWEPT for some of these -- that is a"
              % worst[0])
        print("         wrong-project artifact, not a finding.")
    return 0


if __name__ == "__main__":
    try:
        rc = main()
    except Exception:
        traceback.print_exc()
        rc = 1
    sys.stdout.flush()
    sys.stderr.flush()
    os._exit(rc)

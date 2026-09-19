#!/usr/bin/env python3
"""Reopen ghidra_proj_pwpck read-only and confirm the pwpck annotations persisted."""
import os, sys, traceback
os.environ["GHIDRA_INSTALL_DIR"] = "/opt/ghidra"
import pyghidra
pyghidra.start()
from ghidra.base.project import GhidraProject
from ghidra.program.model.listing import CodeUnit

ROOT = "/home/gl/Projects/ford/BCM/Research"
EXPECT_LABELS = {0x117100: "pwpck_cave_packer1", 0x117300: "pwpck_cave_packer2",
                 0x40011000: "RAM_pwpck_arm_byte"}
EXPECT_CMT = [0x117100, 0x117300, 0x40011000, 0xFC2C2, 0xFC440]


def main():
    project = GhidraProject.openProject(ROOT + "/ghidra_proj_pwpck", "BCM_pwpck", True)
    program = project.openProgram("/", "flash_merged.pwpck.bin", True)
    try:
        af = program.getAddressFactory().getDefaultAddressSpace()
        def A(x): return af.getAddress(x)
        st = program.getSymbolTable(); listing = program.getListing()
        ok = True
        for a, name in EXPECT_LABELS.items():
            syms = [s.getName() for s in st.getSymbols(A(a))]
            hit = name in syms
            print("label 0x%08X %-22s %s" % (a, name, "OK" if hit else "MISSING %s" % syms))
            ok &= hit
        for a in EXPECT_CMT:
            p = listing.getComment(CodeUnit.PLATE_COMMENT, A(a))
            e = listing.getComment(CodeUnit.EOL_COMMENT, A(a))
            has = bool(p) or bool(e)
            kind = "PLATE" if p else ("EOL" if e else "none")
            print("comment 0x%08X %-6s %s" % (a, kind, "OK" if has else "MISSING"))
            ok &= has
        # bookmarks
        bm = program.getBookmarkManager()
        n = sum(1 for _ in bm.getBookmarksIterator("Note"))
        print("Note bookmarks:", n)
        # confirm hooks disassemble to the caves in the saved DB
        for ha, tgt in ((0xFC2C2, 0x117100), (0xFC440, 0x117300)):
            ins = listing.getInstructionAt(A(ha))
            s = str(ins).lower()
            good = s.startswith("e_b") and int(s.split("0x")[-1], 16) == tgt
            print("hook 0x%06X -> %s %s" % (ha, ins, "OK" if good else "BAD"))
            ok &= good
        print("\nPERSIST:", "ALL OK" if ok else "PROBLEMS")
    except Exception:
        traceback.print_exc()
    finally:
        try:
            project.close()
        except Exception:
            pass
    sys.stdout.flush(); sys.stderr.flush()
    os._exit(0)


main()

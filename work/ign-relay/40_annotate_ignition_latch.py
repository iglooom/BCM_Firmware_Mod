#!/usr/bin/env python3
"""Persist and reopen-verify the bench-proven ignition/fuel latch path."""
import os
import sys

os.environ["GHIDRA_INSTALL_DIR"] = "/opt/ghidra"
import pyghidra
pyghidra.start()

from ghidra.base.project import GhidraProject
from ghidra.program.model.listing import CodeUnit
from ghidra.program.model.symbol import SourceType

ROOT = "/home/gl/Projects/ford/BCM/Research"
PROJ = os.path.join(ROOT, "ghidra_proj_fullflash")
PNAME = "BCM_OwnerFlash"
PROG = "cflash.bin"
CAT = "IGN-RELAY"

FUNCTIONS = [
    (0x00045274, "APP_ign_fuel_latch_service",
     "Bench-proven MC14013B output service. On a change after debounce: writes ignition data "
     "D0F.b2 to PG11, fuel-pump data D0F.b6 to PC3, then pulses shared PC2 clock high; "
     "the next service call lowers PC2. Bench commands 00/01/10/11 independently proved "
     "both relay outputs. See docs/ignition_relay_hunt.md."),
    (0x00042F68, "HAL_ignition_latch_data_PG11",
     "MC14013B ignition-relay D input: writes value to PG11/pad107/176-LQFP pin139. "
     "Value is latched only by the subsequent PC2 positive clock edge."),
    (0x00042F60, "HAL_fuelpump_latch_data_PC3",
     "MC14013B fuel-pump-relay D input: writes value to PC3/pad35/176-LQFP pin144. "
     "Value is latched only by the subsequent PC2 positive clock edge."),
    (0x00042F58, "HAL_ign_fuel_latch_clock_PC2",
     "Shared MC14013B positive-edge clock: PC2/pad34/176-LQFP pin145. The service "
     "calls this with 1 after both data lines are stable, then with 0 on the next tick."),
]

DATA = [
    (0x40003D0F, "APP_ign_fuel_latch_data_bits",
     "Bench-proven latched-output data byte: LSB bit2 -> PG11 -> ignition relay; "
     "LSB bit6 -> PC3 -> fuel-pump relay. FUN_00045274 clocks both into MC14013B via PC2."),
    (0x40003D12, "APP_ignition_latch_stage_D12",
     "Ignition request staging byte. LSB bit7 follows 0x40003CB1.b7 while ign_code<6, "
     "otherwise is forced high; copied onward to 0x40003D11.b7."),
    (0x40003D11, "APP_output_shadow_D11",
     "Output shadow. LSB bit7 feeds 0x40003D0F.b2 and therefore the MC14013B ignition-data input."),
    (0x40003CB1, "APP_rs_ignition_request_A",
     "Native remote-start ignition request byte. LSB bit7 reaches the physical ignition relay through "
     "D12.b7 -> D11.b7 -> D0F.b2 -> PG11, committed by PC2 clock."),
]

SITE_COMMENTS = [
    (0x000452E0, "IGN relay: write D0F.b2 to PG11 data input before clock edge."),
    (0x000452E6, "Fuel-pump relay: write D0F.b6 to PC3 data input before clock edge."),
    (0x000452EC, "Latch commit: drive shared PC2 clock HIGH after both data inputs are stable."),
    (0x000452F6, "Latch clock release: drive PC2 LOW on the next service state."),
    (0x0004530C, "Boot control: PC3=0 before the positive PC2 clock pulse."),
    (0x00045312, "Boot positive control: PC2 clock HIGH."),
    (0x00045320, "Boot positive control: PC2 clock LOW after delay."),
]


def apply_annotations():
    project = GhidraProject.openProject(PROJ, PNAME, False)
    program = project.openProgram("/", PROG, False)
    try:
        af = program.getAddressFactory().getDefaultAddressSpace(); A = lambda x: af.getAddress(x)
        fm = program.getFunctionManager(); st = program.getSymbolTable()
        listing = program.getListing(); bm = program.getBookmarkManager()
        tx = program.startTransaction("bench-proven ignition/fuel latch annotations")
        try:
            for addr, name, note in FUNCTIONS:
                f = fm.getFunctionAt(A(addr))
                if f is None:
                    raise RuntimeError("no function at 0x%X" % addr)
                f.setName(name, SourceType.USER_DEFINED)
                f.setComment(note)
                bm.setBookmark(A(addr), "Note", CAT, name)
            for addr, name, note in DATA:
                # Preserve existing symbols; add a user label if this name is absent.
                if st.getGlobalSymbol(name, A(addr)) is None:
                    st.createLabel(A(addr), name, SourceType.USER_DEFINED)
                cu = listing.getCodeUnitAt(A(addr))
                if cu is not None:
                    cu.setComment(CodeUnit.PLATE_COMMENT, note)
                bm.setBookmark(A(addr), "Note", CAT, name)
            for addr, text in SITE_COMMENTS:
                cu = listing.getCodeUnitAt(A(addr))
                if cu is None:
                    raise RuntimeError("no code unit at 0x%X" % addr)
                cu.setComment(CodeUnit.EOL_COMMENT, text)
                bm.setBookmark(A(addr), "Note", CAT, text)
            program.endTransaction(tx, True)
        except Exception:
            program.endTransaction(tx, False)
            raise
        project.save(program)
        print("annotations saved")
    finally:
        project.close()


def verify_reopen():
    project = GhidraProject.openProject(PROJ, PNAME, True)
    program = project.openProgram("/", PROG, True)
    try:
        af = program.getAddressFactory().getDefaultAddressSpace(); A = lambda x: af.getAddress(x)
        fm = program.getFunctionManager(); st = program.getSymbolTable()
        listing = program.getListing(); bm = program.getBookmarkManager()
        failures = []
        for addr, name, note in FUNCTIONS:
            f = fm.getFunctionAt(A(addr))
            if f is None or f.getName() != name:
                failures.append("function 0x%X" % addr)
            elif note not in (f.getComment() or ""):
                failures.append("function comment 0x%X" % addr)
        for addr, name, note in DATA:
            names = {s.getName() for s in st.getSymbols(A(addr))}
            if name not in names:
                failures.append("label %s" % name)
            cu = listing.getCodeUnitAt(A(addr))
            if cu is None or note not in (cu.getComment(CodeUnit.PLATE_COMMENT) or ""):
                failures.append("data comment 0x%X" % addr)
        for addr, text in SITE_COMMENTS:
            cu = listing.getCodeUnitAt(A(addr))
            if cu is None or text not in (cu.getComment(CodeUnit.EOL_COMMENT) or ""):
                failures.append("EOL 0x%X" % addr)
        bookmarks = []
        it = bm.getBookmarksIterator("Note")
        while it.hasNext():
            bookmark = it.next()
            if bookmark.getCategory() == CAT:
                bookmarks.append(bookmark)
        expected_addrs = {a for a, _, _ in FUNCTIONS + DATA} | {a for a, _ in SITE_COMMENTS}
        got_addrs = {b.getAddress().getOffset() for b in bookmarks}
        if not expected_addrs.issubset(got_addrs):
            failures.append("bookmark address set")
        print("verify functions=%d data=%d sites=%d bookmarks=%d" %
              (len(FUNCTIONS), len(DATA), len(SITE_COMMENTS), len(bookmarks)))
        if failures:
            raise RuntimeError("verification failed: " + ", ".join(failures))
        print("REOPEN VERIFY PASS")
    finally:
        project.close()


if __name__ == "__main__":
    apply_annotations()
    verify_reopen()

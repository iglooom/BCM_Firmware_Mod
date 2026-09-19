#!/usr/bin/env python3
"""Build a flat pwpck BIN (same layout as flash_merged.bin, mem addr == file offset)
by applying the 4 mod edits, then annotate it in a DEDICATED Ghidra project
(ghidra_proj_pwpck / BCM_pwpck) so the shared BCM_C1MCA acc-fix annotations are untouched.
Lightweight import: no full auto-analysis; only VLE-disassemble + label the mod sites.
"""
import os, sys, shutil, json, traceback, jpype
os.environ["GHIDRA_INSTALL_DIR"] = "/opt/ghidra"
ROOT = "/home/gl/Projects/ford/BCM/Research"
HERE = os.path.join(ROOT, "work/pwpck-bcm")
bl = json.load(open(os.path.join(HERE, "patch_blobs.json")))
c1 = bytes(bl["c1"]); h1 = bytes(bl["h1"]); c2 = bytes(bl["c2"]); h2 = bytes(bl["h2"])
CAVE1 = bl["cave1"]; CAVE2 = bl["cave2"]; HOOK1 = bl["hook1"]; HOOK2 = bl["hook2"]

# 1) flat image: OEM flash_merged.bin + the 4 edits (mem addr == file offset)
src = os.path.join(ROOT, "work/flash_merged.bin")
flat = bytearray(open(src, "rb").read())
for a, blob, oem in ((HOOK1, h1, bytes(bl["oem_h1"])), (HOOK2, h2, bytes(bl["oem_h2"])),
                     (CAVE1, c1, b"\xFF" * len(c1)), (CAVE2, c2, b"\xFF" * len(c2))):
    assert flat[a:a + len(oem)] == oem, "baseline mismatch at 0x%X" % a
    flat[a:a + len(blob)] = blob
outbin = os.path.join(HERE, "flash_merged.pwpck.bin")
open(outbin, "wb").write(flat)
print("wrote", outbin, len(flat), "bytes")

# 2) dedicated project
import pyghidra
pyghidra.start()
from ghidra.base.project import GhidraProject
from ghidra.program.model.symbol import SourceType
from ghidra.program.model.address import AddressSet
from ghidra.app.cmd.disassemble import DisassembleCommand
from ghidra.program.model.lang import RegisterValue
from ghidra.program.model.listing import CodeUnit
from ghidra.program.flatapi import FlatProgramAPI
from java.math import BigInteger
from java.io import File

PROJDIR = ROOT + "/ghidra_proj_pwpck"
PROJNAME = "BCM_pwpck"
if not os.path.isdir(PROJDIR):
    os.makedirs(PROJDIR)


def main():
    # reuse the C1MCA language: PowerPC:BE:64:VLE-32addr
    from ghidra.program.model.lang import LanguageID, CompilerSpecID
    from ghidra.app.util.importer import AutoImporter, MessageLog
    from ghidra.util.task import ConsoleTaskMonitor
    ref = GhidraProject.openProject(ROOT + "/ghidra_proj", "BCM_C1MCA", True)
    refprog = ref.openProgram("/", "flash_merged.bin", True)
    lang = refprog.getLanguage(); cspec = refprog.getCompilerSpec()
    image_base = refprog.getImageBase()
    ref.close()
    print("lang", lang.getLanguageID(), "base", image_base)

    try:
        project = GhidraProject.openProject(PROJDIR, PROJNAME, False)
    except Exception:
        project = GhidraProject.createProject(PROJDIR, PROJNAME, False)
    # remove stale program if present
    try:
        df = project.getRootFolder().getFile("flash_merged.pwpck.bin")
        if df is not None:
            df.delete()
    except Exception:
        pass

    log = MessageLog(); mon = ConsoleTaskMonitor()
    # raw binary import at the known base
    program = project.importProgram(File(outbin), lang, cspec)
    program.setImageBase(image_base, True)

    af = program.getAddressFactory().getDefaultAddressSpace()
    def A(x): return af.getAddress(x)
    st = program.getSymbolTable(); listing = program.getListing()
    pc = program.getProgramContext(); ctxreg = program.getLanguage().getContextBaseRegister()

    tid = program.startTransaction("pwpck annotate")
    try:
        val = RegisterValue(ctxreg, BigInteger("20000000", 16), BigInteger("FFFFFFFF", 16))
        for lo, blob in ((CAVE1, c1), (CAVE2, c2)):
            pc.setRegisterValue(A(lo), A(lo + len(blob) - 1), val)
            DisassembleCommand(A(lo), AddressSet(A(lo), A(lo + len(blob) - 1)), True).applyTo(program)
        for lo, blob in ((HOOK1, h1), (HOOK2, h2)):
            pc.setRegisterValue(A(lo), A(lo + len(blob) - 1), val)
            DisassembleCommand(A(lo), AddressSet(A(lo), A(lo + len(blob) - 1)), True).applyTo(program)

        def lbl(a, name):
            for s in st.getSymbols(A(a)):
                if not s.isDynamic(): s.delete()
            st.createLabel(A(a), name, SourceType.USER_DEFINED)
        def pcmt(a, txt): listing.setComment(A(a), CodeUnit.PLATE_COMMENT, txt)
        def ecmt(a, txt): listing.setComment(A(a), CodeUnit.EOL_COMMENT, txt)

        lbl(CAVE1, "pwpck_cave_packer1")
        lbl(CAVE2, "pwpck_cave_packer2")
        lbl(0x40011000, "RAM_pwpck_arm_byte")
        pcmt(CAVE1,
"""PWPCK-BCM code cave (TX packer1 hook target).
Reached from flexcan_tx_packer+... (0xFC2C2), which had:  e_sth r7,0x0(r10)
replaced by:  e_b pwpck_cave_packer1.
Runs at CAN0 mailbox transmit-arm time. Gate: cmplw r10,0xFFFC00A0 (=HS-CAN 0x150 CS, MB idx 2).
Emits ImmoControlCmd_T1 into 0x150 d2 (RAM 0xFFFC00AA) from arm byte L @0x40011000:
  L==2 -> d2[2:0]=NONMOTIVE_START_RQST(2)  -> patched PCM (v2) PwPck_D_Stat=8 (remote-started)
  L==1 -> d2[2:0]=MOTIVE_START_RQST(1)     -> PwPck_D_Stat=5 (running)
  else -> pass through (no write); negative control for L in {0,3,4,5}
RMW low-3 only: d2=(d2&0xF8)|cmd (bits 3..7 carry other signals, never clobbered).
Replays the displaced store, returns to 0xFC2C6.
PCM edge is LATCHED (see PCM_Research/PWPCK_STATE_CHAIN.md §9): one short burst holds the state.
See docs/pwpck_bcm_emit.md and PCM_Research/how-to-change-modes.md.""")
        pcmt(CAVE2,
"""PWPCK-BCM code cave (TX packer2 hook target).
Reached from flexcan_tx_packer2+... (0xFC440), which had:  se_extzh r7 ; se_sth r7,0x0(r29)
replaced by:  e_b pwpck_cave_packer2.
Same transform as pwpck_cave_packer1 but MB pointer is r29; gate cmplw r29,0xFFFC00A0;
replays BOTH displaced instructions and returns to 0xFC444.""")
        pcmt(0x40011000,
"""PWPCK-BCM persistent arm byte (1 byte). 0/other=idle, 1=emit MOTIVE, 2=emit NONMOTIVE.
Proven-unused SRAM (shared with the acc-fix latch; the two mods are mutually exclusive):
inside startup zero/ECC-init range, above stack top, below SDA base, zero flash references.
Written/read ONLY by the two pwpck caves. For bench bring-up, poke this cell (=2 to report
remote-started, =1 to return). Hold >=~200 ms so >=7-8 contiguous 0x150 frames reach the PCM.""")
        ecmt(HOOK1, "PWPCK: was 'e_sth r7,0x0(r10)'; now e_b pwpck_cave_packer1")
        ecmt(HOOK2, "PWPCK: was 'se_extzh r7; se_sth r7,0x0(r29)'; now e_b pwpck_cave_packer2")
        bm = program.getBookmarkManager()
        bm.setBookmark(A(CAVE1), "Note", "PWPCK-BCM", "0x150 ImmoControlCmd_T1 emitter (packer1)")
        bm.setBookmark(A(CAVE2), "Note", "PWPCK-BCM", "0x150 ImmoControlCmd_T1 emitter (packer2)")
        bm.setBookmark(A(HOOK1), "Note", "PWPCK-BCM", "hook: TX packer1")
        bm.setBookmark(A(HOOK2), "Note", "PWPCK-BCM", "hook: TX packer2")
        print("annotations applied")
    finally:
        program.endTransaction(tid, True)
    project.saveAs(program, "/", "flash_merged.pwpck.bin", True)
    print("program saved")
    project.close()


try:
    main()
except Exception:
    traceback.print_exc()
sys.stdout.flush(); sys.stderr.flush()
os._exit(0)

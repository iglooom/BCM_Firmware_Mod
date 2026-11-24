#!/usr/bin/env python3
"""tpms-raw-ms: annotate the build project with the cave/hook/bank symbols.

Opens ghidra_proj/BCM_C1MCA WRITABLE (this is an intentional annotation pass),
labels the two caves and the RAW TPMS banks, then reopens read-only and
verifies the persisted symbols by address set (AGENTS.md sec.7).
"""
import os
import json
import pyghidra

os.environ["GHIDRA_INSTALL_DIR"] = "/opt/ghidra"
pyghidra.start()
from ghidra.base.project import GhidraProject                      # noqa: E402

ROOT = "/home/gl/Projects/ford/BCM/Research"
HERE = os.path.dirname(os.path.abspath(__file__))
bl = json.load(open(os.path.join(HERE, "patch_blobs.json")))

CAVE1, CAVE2 = bl["cave1"], bl["cave2"]
HOOK1, HOOK2 = bl["hook1"], bl["hook2"]

LABELS = {
    CAVE1: ("TPMSRAW_cave_packer1",
            "tpms-raw-ms: publish RAW pre-baro TPMS on MS-CAN 0x281 "
            "(single-frame packer, mbreg r10). d0..d3 = kPa u8, d4..d7 = degC s8."),
    CAVE2: ("TPMSRAW_cave_packer2",
            "tpms-raw-ms: same payload from the periodic walker (mbreg r29)."),
    HOOK1: ("TPMSRAW_hook_packer1",
            "tpms-raw-ms hook -> 0x%X; displaced e_sth r7,0x0(r10)" % CAVE1),
    HOOK2: ("TPMSRAW_hook_packer2",
            "tpms-raw-ms hook -> 0x%X; displaced se_extzh r7 + se_sth r7,0x0(r29)" % CAVE2),
}

# per-corner RAM banks the cave reads (index 0=LF 1=RF 2=RR 3=LR)
CORNERS = ["LF", "RF", "RR", "LR"]
BANKS = []
for i, nm in enumerate(CORNERS):
    BANKS.append((bl["press"] + 2 * i, "TPMS_raw_press_%s" % nm,
                  "RAW pressure, 1/20 psi absolute, PRE barometric compensation"))
    BANKS.append((bl["temp"] + i, "TPMS_raw_temp_%s" % nm,
                  "RAW sensor temperature; degC = (v - 0x10) - 40"))
    BANKS.append((bl["stat"] + i, "TPMS_sensor_status_%s" % nm,
                  "per-corner sensor status; 3 = Fault"))

project = GhidraProject.openProject(ROOT + "/ghidra_proj", "BCM_C1MCA", False)
program = project.openProgram("/", "flash_merged.bin", False)
from ghidra.program.model.symbol import SourceType                 # noqa: E402
from ghidra.program.model.listing import CodeUnit                  # noqa: E402

af = program.getAddressFactory().getDefaultAddressSpace()
A = af.getAddress
st = program.getSymbolTable()
listing = program.getListing()

tid = program.startTransaction("tpms-raw-ms annotations")
try:
    for addr, (name, cmt) in LABELS.items():
        st.createLabel(A(addr), name, SourceType.USER_DEFINED)
        listing.setComment(A(addr), CodeUnit.PLATE_COMMENT, cmt)
    for addr, name, cmt in BANKS:
        st.createLabel(A(addr), name, SourceType.USER_DEFINED)
        listing.setComment(A(addr), CodeUnit.EOL_COMMENT, cmt)
    print("applied %d code labels + %d bank labels" % (len(LABELS), len(BANKS)))
finally:
    program.endTransaction(tid, True)

project.save(program)
project.close()

# ---- reopen read-only and verify what actually persisted, by address set ----
project = GhidraProject.openProject(ROOT + "/ghidra_proj", "BCM_C1MCA", True)
program = project.openProgram("/", "flash_merged.bin", True)
af = program.getAddressFactory().getDefaultAddressSpace()
A = af.getAddress
st = program.getSymbolTable()

want = {a: n for a, (n, _) in LABELS.items()}
want.update({a: n for a, n, _ in BANKS})
missing = []
for addr, name in sorted(want.items()):
    names = [s.getName() for s in st.getSymbols(A(addr))]
    if name not in names:
        missing.append((addr, name, names))
print("\nverified %d/%d labels persisted" % (len(want) - len(missing), len(want)))
for addr, name, got in missing:
    print("  MISSING 0x%X %s (have %s)" % (addr, name, got))
project.close()
raise SystemExit(1 if missing else 0)

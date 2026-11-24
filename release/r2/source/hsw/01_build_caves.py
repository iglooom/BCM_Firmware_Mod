#!/usr/bin/env python3
"""HSW-R3 build = HSW-R2 + inhibit fix.

R2 on the car (mscan_hsw.log 2026-11-11): the wheel's own switch stopped working.  With the level chart in its
soft-switch state while driving, FUN_00064b4a's "no level requested" branch (0x64B70) sets 0x40003006 b7
= LIN 0x21 byte 0 bit 6 to 1.  Stock firmware drives that bit from 0x40003CE5 b3 (written by the electrical
load-control code 0x66086 / 0x68594, i.e. a load-shed inhibit), so R2 inhibited the module permanently.
R3: 0x64B70 e_add16i -> e_b CAVE3; CAVE3 = the stock branch with b7 = 0x40003CE5 b3 instead of 1:
    3008 = 3009 = 0;  3006.b7 = ce5.b3;  blr        (r6 = 0x40002D20 at entry; r6/r7/r0 are scratch here,
                                                    the stock 0x64B82 path clobbers r6 too)

----- R2 header -----
HSW-R2 build: r1 caves (acc-fix + rke-lock + bscurrent-ms + tpms-raw-ms) + heated-steering-wheel.

Copied from work/combined-accfix-rkelock-bscurrent-tpmsraw/01_build_caves.py (r1's caves are
byte-identical to that build's patch_blobs.json).  The only cave change is an HSW block appended to the
bscurrent EMIT side (gate MS 0x280 mailbox), before its branch to DONE:

    0x280 d0 bit 6 = (LIN 0x32 byte 2 & 0x0F) != 0          wheel-module heater status (image 0x400007D6)
    0x40003048     = (0x180 d7 & 0x0F) if non-zero          HVAC request (stock remote-start path)
                     else ((0x160 d0 >> 2) & 3) << 1        gateway request: level 0..3 -> 0/2/4/6

0x40003048 is the HSW chart's soft-switch level input; its only OEM writer (the 0x180 RX decode store at
0x4AC02) is replaced by a no-op in this build, so the cave owns it.  In-place chart edits (power-pack
status '== 8' -> '>= 5') are assembled and round-tripped here too and saved as EDITS in patch_blobs.json.
See docs/heated_steering_wheel.md.

----- original header (combined build) -----
COMBINED build: acc-fix + rke-lock + bscurrent-ms + tpms-raw-ms in one cave pair.

All three mods hook the SAME two generic FlexCAN TX packers (0xFC2C2 single-frame,
0xFC440 periodic walker), so they cannot coexist as separate hooks -- the bodies
are chained behind one hook pair instead:

    accfix_body   gate mbreg == 0xFFFC0080  (HS CAN0 MB0  = 0x030)  -> else RKE
    rke_body      gate mbreg == 0xFFFC4090  (MS CAN1 MB1  = 0x3A )  -> else BSC
    bsc_body      gate mbreg == 0xFFFC00A0  (HS CAN0 MB2  = 0x150) capture
                  gate mbreg == 0xFFFC41F0  (MS CAN1 MB23 = 0x280) emit
    tpms_body     gate mbreg == 0xFFFC4200  (MS CAN1 MB24 = 0x281) emit
    <restore regs> <replay displaced OEM> <return>

acc-fix and rke-lock bodies are VERBATIM from work/rke-lock/build_caves.py as
recovered from git c2eec39^ (the last commit before that directory was deleted);
they are on-vehicle-proven and must not be re-derived.  Only the bsc block is new.

Scratch map (all inside the proven zero-ref band, no overlaps):
    0x40011000  acc-fix   RES+/Set+ press latch      (L)
    0x40011001  rke-lock  press latch                (L2)
    0x40011002  rke-lock  re-strobe suppress counter (L3)
    0x40011010  bscurrent packed d0 (UB<<7 | val hi)
    0x40011011  bscurrent packed d1 (val lo)
    (tpms-raw-ms is STATELESS -- it needs no scratch byte at all)

REGISTER BUDGET: the shared tail restores only r0, r3, r4.  The standalone
bscurrent cave used r5 as a temp; here it must not, so the UB merge is staged
through the scratch byte itself (write UB, then OR the value bits into it),
which needs no fourth register.

tpms_body genuinely needs two more temps (r5 value, r6 multiplier/const), so it
saves and restores r5/r6 ITSELF inside its own gate -- the shared tail is left
untouched, and the extra pushes cost nothing on the frames that miss the gate.
"""
import os
import sys
import json
import re
import traceback
import pyghidra
import jpype

os.environ["GHIDRA_INSTALL_DIR"] = "/opt/ghidra"
pyghidra.start()
from ghidra.base.project import GhidraProject                            # noqa: E402
from ghidra.app.plugin.assembler import Assemblers                       # noqa: E402
from ghidra.app.plugin.assembler.sleigh.sem import AssemblyPatternBlock  # noqa: E402
from ghidra.program.model.address import AddressSet                      # noqa: E402
from ghidra.app.cmd.disassemble import DisassembleCommand                # noqa: E402
from ghidra.program.model.lang import RegisterValue                      # noqa: E402
from java.math import BigInteger                                         # noqa: E402

ROOT = "/home/gl/Projects/ford/BCM/Research"
HERE = os.path.join(ROOT, "work", "hsw")
os.makedirs(HERE, exist_ok=True)

project = GhidraProject.openProject(os.path.join(ROOT, "ghidra_proj"), "BCM_C1MCA", False)
program = project.openProgram("/", "flash_merged.bin", False)
af = program.getAddressFactory().getDefaultAddressSpace()


def A(x):
    return af.getAddress(x)


asm = Assemblers.getAssembler(program.getLanguage())
JB = jpype.JArray(jpype.JByte)
CTX = AssemblyPatternBlock.fromBytes(0, JB([0x20, 0, 0, 0]))


def asm1(a, l):
    return bytes(int(x) & 0xFF for x in asm.assembleLine(A(a), l, CTX))


def jb(bs):
    return JB([b if b < 128 else b - 256 for b in bs])


CAVE1 = 0x119000        # single-frame packer FUN_000fc218
CAVE2 = 0x119800        # periodic walker    FUN_000fc2f6
H1_AT, RET1 = 0x000FC2C2, 0x000FC2C6
H2_AT, RET2 = 0x000FC440, 0x000FC444
OEM_H1 = bytes([0x5C, 0xEA, 0x00, 0x00])            # e_sth r7,0x0(r10)
OEM_H2 = bytes([0x00, 0xE7, 0xB0, 0x7D])            # se_extzh r7 ; se_sth r7,0x0(r29)

SUPP = 30               # rke-lock suppress window, frames (~1.2 s at ~40 ms)
BSC_SRC_CS = 0xFFFC00A0     # HS 0x150 mailbox
BSC_DST_CS = 0xFFFC41F0     # MS 0x280 mailbox
BSC_SCRATCH = 0x40011010

TPMS_DST_CS = 0xFFFC4200    # MS 0x281 mailbox (CAN1 MB24)
TPMS_PRESS = 0x40002CAA     # RAW pressure bank, u16, +2/corner, 1/20 psi absolute
TPMS_TEMP = 0x40002CBC      # RAW temperature bank, u8, +1/corner
TPMS_STAT = 0x400027E2      # per-corner sensor status, 3 = Fault
TPMS_PMUL, TPMS_PSHIFT = 0xB09, 0xD    # kPa = (raw*2825)>>13
TPMS_TBIAS, TPMS_TCLAMP = 0x10, 0xA5   # degC = (raw-0x10)-40, clamp 0..165
TPMS_TOFFS, TPMS_TBAD = 0x28, 0x80

# ---- heated steering wheel (docs/heated_steering_wheel.md) ----
HSW_LIN32_D2 = 0x400007D6   # LIN 0x32 (wheel module -> BCM) byte 2 image; b3..0 -> 0x40003024 (status)
HSW_MS180_D7 = 0x40000916   # MS 0x180 RX image byte d7 (record mb58 img 0x40000912 mask 0x8F); b3..0 HVAC level
HSW_MS160_D0 = 0x40000944   # MS 0x160 RX image byte d0 (record mb57 img 0x40000944 mask 0xC3); b3..2 gateway level
HSW_LEVEL = 0x40003048      # chart soft-switch level input (2/4/6 -> level 1/2/3)
HSW_STAT_BIT = 0x40         # 0x280 d0 bit 6 (d0 = bscurrent UB<<7 | value 6 bits; bit 6 free)

# R7: the wheel module (SASM F1FT-14C309-AC, /home/gl/Projects/ford/SASM/README.md) reads LIN 0x21 as 3 bytes,
# byte-reversed against the BCM image (the BCM LIN0 TX copier FUN_000faf7a reverses the bytes):
#   BCM 0x40000805 = module byte 0: high nibble = power-pack status routed from HS 0x280 d4 (module needs 8 =
#                    remote-started), low nibble must be 0
#   BCM 0x40000804 = module byte 1: auto-off index / set-point index (OEM)
#   BCM 0x40000803 = module byte 2: bit 4 = request (OEM ON), bit 5 test, bit 6 disable (OEM inhibit)
# 0x805 is also written asynchronously by an OEM routing record, so the override is applied at transmit time:
# the LIN0 TX copier entry (frame descriptor r3, *(r3) = image) branches to CAVE3, which patches the image when
# it is frame 0x21's and the gateway requests heat, then replays the displaced prologue and returns.
LIN_TX = 0x0FAF7A
# STATUS-ONLY release (2026-11-12): SYNC control did not work on the car (R4..R8); the shipped build is r1 + the
# 0x280 d0 bit 6 status block only.  The LIN 0x21 cave below is kept for reference and built only with --control.
CONTROL = "--control" in sys.argv
EDIT_SRC = [
    (LIN_TX, "182106E8", "e_b 0x119e00"),           # was e_stwu r1,-0x18(r1) (FUN_000faf7a prologue)
] if CONTROL else []
DATA_EDITS = []
CAVE3 = 0x119E00
# Scratch: r5, r6, r7, r12 (FUN_000faf7a loads r4/r12 at 0xFAF7E/80, r5/r6/r7 at 0xFAF84..90 before use).
# Probe RAM 0x40011080..84 (proven zero-reference band 0x40010501..0x40013FA0, docs/scratch_ram.md; other mods use
# 0x40011000..02, 0x40011010..11, 0x40011060..62): last data-source pointer seen by the copier + call counter.
# mscan_hsw7.log: staging 0x40000D88.. is a same-order copy of image 0x40000803.. (00 10 50 00), so the override
# uses the same offsets in either buffer: +0 = module byte 2 (b4 request), +2 = module byte 0 (hi = power state).
HSW_PROBE = 0x40011080
CAVE3_SRC = [
    "e_stwu r1,-0x18(r1)",              # displaced OEM prologue
    "e_lwz r12,0x0(r3)",                # frame data source pointer
    "e_lis r5,0x4001",
    "e_stw r12,0x1080(r5)",             # probe: last source pointer
    "e_lbz r7,0x1084(r5)",
    "se_addi r7,0x1",
    "e_stb r7,0x1084(r5)",              # probe: call counter
    "e_lis r5,0x4000",
    "e_add16i r6,r5,0x803",
    "cmplw r12,r6",
    ("BEQ", "HIT"),                     # LIN 0x21 image
    "e_add16i r6,r5,0xd88",
    "cmplw r12,r6",
    ("BNE", "BACK"),                    # not LIN 0x21 staging either
    ("LBL", "HIT"),
    "e_lbz r7,0x944(r5)",               # MS 0x160 d0 image
    "e_andi. r7,r7,0xc",                # gateway level (b3..2) != 0 ?
    ("BEQ", "BACK"),
    "e_lbz r7,0x2(r12)",
    "e_andi. r7,r7,0xf",
    "e_or2i r7,0x80",
    "e_stb r7,0x2(r12)",                # module byte 0: power-pack state 8 (remote-started), low nibble OEM
    "e_lbz r7,0x0(r12)",
    "e_andi. r7,r7,0x8f",
    "e_or2i r7,0x10",
    "e_stb r7,0x0(r12)",                # module byte 2: request 1, test 0, disable 0
    ("LBL", "BACK"),
    ("B", LIN_TX + 4),
]


def asm_labels(base, src):
    """Two-pass assemble of src (strings, ('LBL',n), ('BNE'|'BEQ',lbl), ('B',addr)); returns bytes, text lines."""
    def line(it, labels, a):
        if isinstance(it, str):
            return it
        op, arg = it
        if op == "B":
            return "e_b 0x%x" % arg
        tgt = labels.get(arg, a)
        return "e_%s cr0,0x%x" % (op.lower(), tgt)
    labels = {}
    for _ in range(2):
        a, out, txt = base, b"", []
        for it in src:
            if isinstance(it, tuple) and it[0] == "LBL":
                labels[it[1]] = a
                continue
            ln = line(it, labels, a)
            bb = asm1(a, ln)
            out += bb; txt.append(ln); a += len(bb)
    return out, txt


def hsw_block():
    """Runs inside the bscurrent EMIT gate: r3 = 0x280 mailbox payload base, r0/r4 free."""
    return [
        # ---- status: 0x280 d0 bit 6 = wheel-module nibble != 0 ----
        "e_lis r4,0x%04X" % (HSW_LIN32_D2 >> 16), "e_add16i r4,r4,0x%04X" % (HSW_LIN32_D2 & 0xFFFF),
        "e_lbz r0,0x0(r4)", "e_andi. r0,r0,0xF", ("BEQ", "HSW_ST0"),
        "e_lbz r0,0x0(r3)", "e_or2i r0,0x%X" % HSW_STAT_BIT, "e_stb r0,0x0(r3)",
        ("LBL", "HSW_ST0"),
    ]


def build(cave_addr, ret_addr, items):
    def size(it, a):
        if isinstance(it, tuple):
            k = it[0]
            if k in ("BNE", "BEQ", "BLE", "BGT"):
                return len(asm1(a, "e_%s cr0,0x%X" % (k.lower(), a + 0x400)))
            if k == "B":
                return len(asm1(a, "e_b 0x%X" % (a + 0x400)))
            if k == "BR":
                return len(asm1(a, "e_b 0x%X" % ret_addr))
            if k == "LBL":
                return 0
        return len(asm1(a, it))

    addrs = []
    a = cave_addr
    labels = {}
    for it in items:
        if isinstance(it, tuple) and it[0] == "LBL":
            labels[it[1]] = a
        addrs.append(a)
        a += size(it, a)
    end = a
    out = bytearray()
    for it, a in zip(items, addrs):
        if isinstance(it, tuple):
            k = it[0]
            if k == "LBL":
                continue
            if k in ("BNE", "BEQ", "BLE", "BGT"):
                line = "e_%s cr0,0x%X" % (k.lower(), labels[it[1]])
            elif k == "B":
                line = "e_b 0x%X" % labels[it[1]]
            elif k == "BR":
                line = "e_b 0x%X" % ret_addr
        else:
            line = it
        out += asm1(a, line)
    return bytes(out), end


# ---------------------------------------------------------------- acc-fix
# VERBATIM from work/rke-lock/build_caves.py (git c2eec39^). On-vehicle proven.
def accfix_body(mbreg):
    return [
        "e_stwu r1,-0x10(r1)", "e_stw r0,0xC(r1)", "e_stw r3,0x8(r1)", "e_stw r4,0x4(r1)",
        "e_lis r0,0xFFFC", "e_or2i r0,0x0080", "cmplw %s,r0" % mbreg, ("BNE", "RKE"),
        "e_lis r3,0xFFFC", "e_add16i r3,r3,0x89",
        "e_lbz r0,0x0(r3)", "e_andi. r0,r0,0x40", ("BEQ", "NOTHELD"),
        "e_lis r4,0x4001", "e_add16i r4,r4,0x1000",
        "e_lbz r0,0x0(r4)", "se_cmpi r0,0x0", ("BNE", "APPLY"),
        "e_lis r4,0x4000", "e_add16i r4,r4,0x0707", "e_lbz r0,0x0(r4)",
        "e_andi. r0,r0,0x48", ("BEQ", "SETPLUS"),
        "e_lis r4,0x4000", "e_add16i r4,r4,0x0705", "e_lbz r0,0x0(r4)",
        "se_cmpi r0,0x0", ("BEQ", "SETPLUS"),
        "e_li r0,0x1", "e_lis r4,0x4001", "e_add16i r4,r4,0x1000", "e_stb r0,0x0(r4)",
        ("B", "APPLY"),
        ("LBL", "SETPLUS"),
        "e_li r0,0x2", "e_lis r4,0x4001", "e_add16i r4,r4,0x1000", "e_stb r0,0x0(r4)",
        ("LBL", "APPLY"),
        "e_lbz r0,0x0(r4)", "se_cmpi r0,0x1", ("BNE", "APLUS"),
        "e_lbz r4,0x4(r3)", "e_or2i r4,0x20", "e_stb r4,0x4(r3)", ("B", "RESCLR"),
        ("LBL", "APLUS"),
        "e_lbz r4,0x4(r3)", "e_or2i r4,0x80", "e_stb r4,0x4(r3)",
        ("LBL", "RESCLR"),
        "e_lbz r0,0x0(r3)", "e_and2i. r0,0xBF", "e_stb r0,0x0(r3)",
        ("B", "SKIPRES"),
        ("LBL", "NOTHELD"),
        "e_lis r4,0x4001", "e_add16i r4,r4,0x1000", "e_li r0,0x0", "e_stb r0,0x0(r4)",
        ("LBL", "SKIPRES"),
        "e_lbz r0,0x0(r3)", "e_andi. r0,r0,0x20", ("BEQ", "SKIPLIM"),
        "e_lbz r4,0x5(r3)", "e_and2i. r4,0x9F", "e_or2i r4,0x40", "e_stb r4,0x5(r3)",
        "e_lbz r0,0x0(r3)", "e_and2i. r0,0xDF", "e_stb r0,0x0(r3)",
        ("LBL", "SKIPLIM"), ("B", "DONE"),
    ]


# --------------------------------------------------------------- rke-lock
# VERBATIM from work/rke-lock/build_caves.py (git c2eec39^), except that the
# gate's miss-target and the block's exits now fall through to the BSC block
# instead of jumping straight to DONE.  L2 @0x40011001 press latch,
# L3 @0x40011002 re-strobe suppress countdown.
def rke_body(mbreg):
    return [
        ("LBL", "RKE"),
        "e_lis r0,0xFFFC", "e_or2i r0,0x4090", "cmplw %s,r0" % mbreg, ("BNE", "BSC"),
        "e_lis r3,0x4000", "e_add16i r3,r3,0x0918",
        "e_lis r4,0x4001", "e_add16i r4,r4,0x1001",
        "e_lbz r0,0x7(r3)", "e_andi. r0,r0,0x01", ("BEQ", "RELEASED"),
        "e_lbz r0,0x0(r4)", "se_cmpi r0,0x0", ("BNE", "SUPPRESS"),
        "e_lbz r0,0x1(r3)", "e_andi. r0,r0,0x80", ("BEQ", "SUPPRESS"),
        "e_lis r4,0xFFFC", "e_add16i r4,r4,0x42C8", "e_lbz r0,0x0(r4)",
        "e_andi. r0,r0,0xF0", "e_cmpli cr0,r0,0x40", ("BNE", "SUPPRESS"),
        "e_lis r4,0x4001", "e_add16i r4,r4,0x1001",
        "e_li r0,0x1", "e_stb r0,0xB(%s)" % mbreg,
        "e_lbz r0,0x9(%s)" % mbreg, "e_or2i r0,0x42", "e_stb r0,0x9(%s)" % mbreg,
        "e_li r0,0x1", "e_stb r0,0x0(r4)",
        "e_li r0,0x%X" % SUPP, "e_stb r0,0x1(r4)",
        ("B", "DONE"),
        ("LBL", "RELEASED"),
        "e_li r0,0x0", "e_stb r0,0x0(r4)",
        ("LBL", "SUPPRESS"),
        "e_lis r4,0x4001", "e_add16i r4,r4,0x1001",
        "e_lbz r0,0x1(r4)", "se_cmpi r0,0x0", ("BEQ", "DONE"),
        "e_lbz r0,0xB(%s)" % mbreg, "se_cmpi r0,0x1", ("BNE", "SKIPKILL"),
        "e_lbz r0,0x9(%s)" % mbreg, "e_and2i. r0,0xBF", "e_stb r0,0x9(%s)" % mbreg,
        ("LBL", "SKIPKILL"),
        "e_lbz r0,0x1(r4)", "e_add16i r0,r0,-0x1", "e_stb r0,0x1(r4)",
        ("B", "DONE"),
    ]


# ------------------------------------------------------------ bscurrent-ms
# Mirror battery current from HS 0x150 onto MS 0x280 d0/d1.
#   capture: scratch[0] = UB<<7 | (d0 & 0x3F) ; scratch[1] = d1
#   emit   : 0x280 d0,d1 = scratch[0],scratch[1]
# Only r0/r3/r4 (the registers the shared tail restores).  The UB and the value
# bits are merged THROUGH the scratch byte -- store the UB first, then reload it
# into r3 and OR the value bits in -- so no fourth temp register is needed.
def bsc_body(mbreg):
    return [
        ("LBL", "BSC"),
        # ---- capture side: HS 0x150 mailbox? ----
        "e_lis r0,0x%04X" % (BSC_SRC_CS >> 16),
        "e_or2i r0,0x%04X" % (BSC_SRC_CS & 0xFFFF),
        "cmplw %s,r0" % mbreg, ("BNE", "BSC_EMIT"),
        "e_lis r3,0x%04X" % ((BSC_SRC_CS + 8) >> 16),
        "e_add16i r3,r3,0x%04X" % ((BSC_SRC_CS + 8) & 0xFFFF),
        "e_lis r4,0x%04X" % (BSC_SCRATCH >> 16),
        "e_add16i r4,r4,0x%04X" % (BSC_SCRATCH & 0xFFFF),
        "e_lbz r0,0x1(r3)", "e_stb r0,0x1(r4)",        # d1 = value low 8 bits
        "e_lbz r0,0x2(r3)", "e_andi. r0,r0,0x20",      # HS d2 bit5 = _UB
        "e_slwi r0,r0,0x2", "e_stb r0,0x0(r4)",        # stage UB at bit 7
        "e_lbz r0,0x0(r3)", "e_andi. r0,r0,0x3F",      # value high 6 bits
        "e_lbz r3,0x0(r4)", "se_or r0,r3",             # merge staged UB
        "e_stb r0,0x0(r4)",
        ("B", "DONE"),
        # ---- emit side: MS 0x280 mailbox? ----
        ("LBL", "BSC_EMIT"),
        "e_lis r0,0x%04X" % (BSC_DST_CS >> 16),
        "e_or2i r0,0x%04X" % (BSC_DST_CS & 0xFFFF),
        "cmplw %s,r0" % mbreg, ("BNE", "TPMS"),
        "e_lis r3,0x%04X" % ((BSC_DST_CS + 8) >> 16),
        "e_add16i r3,r3,0x%04X" % ((BSC_DST_CS + 8) & 0xFFFF),
        "e_lis r4,0x%04X" % (BSC_SCRATCH >> 16),
        "e_add16i r4,r4,0x%04X" % (BSC_SCRATCH & 0xFFFF),
        "e_lbz r0,0x0(r4)", "e_stb r0,0x0(r3)",
        "e_lbz r0,0x1(r4)", "e_stb r0,0x1(r3)",
    ] + hsw_block() + [
        ("B", "DONE"),
    ]



# ----------------------------------------------------------------- tpms-raw-ms
# Publish the RAW (pre-barometric-compensation) TPMS pressure + temperature on
# MS-CAN 0x281.  Stateless: every value is read from the live per-corner banks
# at pack time, so unlike acc-fix there is no latch and no scratch RAM.
#   d0..d3 = pressure kPa u8   (0    = invalid / no data / sensor fault)
#   d4..d7 = temperature degC s8 (0x80 = invalid)
# Corner order LF,RF,RR,LR -- the bank index order proven by the FD30..FD33
# readers (FD30->0 FD31->1 FD33->2 FD32->3).
#
# This block needs two temps beyond the shared tail's r0/r3/r4, so it saves and
# restores r5/r6 itself.  No e_mulli in VLE: multiply via e_li + se_mullw.
def tpms_body(mbreg):
    it = [
        ("LBL", "TPMS"),
        "e_lis r0,0x%04X" % (TPMS_DST_CS >> 16),
        "e_or2i r0,0x%04X" % (TPMS_DST_CS & 0xFFFF),
        "cmplw %s,r0" % mbreg, ("BNE", "DONE"),
        # r5/r6 are NOT restored by the shared tail -- save them here
        "e_stwu r1,-0x10(r1)", "e_stw r5,0xC(r1)", "e_stw r6,0x8(r1)",
        "e_lis r3,0x%04X" % ((TPMS_DST_CS + 8) >> 16),
        "e_add16i r3,r3,0x%04X" % ((TPMS_DST_CS + 8) & 0xFFFF),
    ]
    for i in range(4):
        bad, hi, tok, done = ("TB%d" % i), ("TH%d" % i), ("TT%d" % i), ("TD%d" % i)
        it += [
            # ---- status == 3 (Fault) -> invalid ----
            "e_lis r4,0x%04X" % (TPMS_STAT >> 16),
            "e_add16i r4,r4,0x%04X" % ((TPMS_STAT + i) & 0xFFFF),
            "e_lbz r0,0x0(r4)", "e_cmpli cr0,r0,0x3", ("BEQ", bad),
            # ---- raw pressure ----
            "e_lis r4,0x%04X" % (TPMS_PRESS >> 16),
            "e_add16i r4,r4,0x%04X" % ((TPMS_PRESS + 2 * i) & 0xFFFF),
            "e_lhz r5,0x0(r4)",
            "e_cmpli cr0,r5,0x0", ("BEQ", bad),
            "e_li r6,0x%X" % TPMS_PMUL,
            "se_mullw r5,r6",
            "e_srwi r5,r5,0x%X" % TPMS_PSHIFT,
            "e_cmpli cr0,r5,0xFF", ("BLE", hi),
            "e_li r5,0xFF",
            ("LBL", hi),
            "e_stb r5,0x%X(r3)" % i,
            # ---- raw temperature ----
            "e_lis r4,0x%04X" % (TPMS_TEMP >> 16),
            "e_add16i r4,r4,0x%04X" % ((TPMS_TEMP + i) & 0xFFFF),
            "e_lbz r6,0x0(r4)",
            "e_add16i r6,r6,-0x%X" % TPMS_TBIAS,
            "e_andi. r6,r6,0xFF",
            "e_cmpli cr0,r6,0x%X" % TPMS_TCLAMP, ("BGT", tok),
            "e_add16i r6,r6,-0x%X" % TPMS_TOFFS,
            "e_stb r6,0x%X(r3)" % (4 + i),
            ("B", done),
            ("LBL", tok),
            "e_li r6,0x%X" % TPMS_TBAD,
            "e_stb r6,0x%X(r3)" % (4 + i),
            ("B", done),
            # ---- invalid corner ----
            ("LBL", bad),
            "e_li r5,0x0", "e_stb r5,0x%X(r3)" % i,
            "e_li r6,0x%X" % TPMS_TBAD, "e_stb r6,0x%X(r3)" % (4 + i),
            ("LBL", done),
        ]
    it += [
        "e_lwz r5,0xC(r1)", "e_lwz r6,0x8(r1)", "e_add16i r1,r1,0x10",
        ("LBL", "DONE"),
    ]
    return it


# --debug: MS 0x281 (tpms-raw carrier) carries HSW internals instead of TPMS, one test session only.
DEBUG = "--debug" in sys.argv
DEBUG_SRC = [0x40011080,   # d0..d3 probe: last data-source pointer seen by the LIN0 TX copier (BE)
             0x40011081,
             0x40011082,
             0x40011083,
             0x40011084,   # d4 probe: copier call counter
             0x40000803,   # d5 LIN 0x21 image byte 0 (module byte 2: b4 request, b6 disable)
             0x40000805,   # d6 LIN 0x21 image byte 2 (module byte 0: hi = power-pack state)
             0x400007D6]   # d7 LIN 0x32 image byte 2 = module status   # d7 LIN 0x32 image byte 2 = module status (b3..0 set-point index while heating)   # d7 LIN 0x32 image byte 2 = module status (b3..0 set-point index while heating)   # d7 LIN 0x32 byte 2 image from the module (b3..0 status nibble)


def debug_body(mbreg):
    it = [
        ("LBL", "TPMS"),
        "e_lis r0,0x%04X" % (TPMS_DST_CS >> 16),
        "e_or2i r0,0x%04X" % (TPMS_DST_CS & 0xFFFF),
        "cmplw %s,r0" % mbreg, ("BNE", "DONE"),
        "e_lis r3,0x%04X" % ((TPMS_DST_CS + 8) >> 16),
        "e_add16i r3,r3,0x%04X" % ((TPMS_DST_CS + 8) & 0xFFFF),
    ]
    for k, a in enumerate(DEBUG_SRC):
        it += ["e_lis r4,0x%04X" % (a >> 16), "e_add16i r4,r4,0x%04X" % (a & 0xFFFF),
               "e_lbz r0,0x0(r4)", "e_stb r0,0x%X(r3)" % k]
    it += [("LBL", "DONE")]
    return it


def tail(disp_lines):
    return ["e_lwz r0,0xC(r1)", "e_lwz r3,0x8(r1)", "e_lwz r4,0x4(r1)",
            "e_add16i r1,r1,0x10"] + disp_lines + [("BR",)]


def full(mbreg, disp):
    return (accfix_body(mbreg) + rke_body(mbreg) + bsc_body(mbreg)
            + (debug_body(mbreg) if DEBUG else tpms_body(mbreg)) + tail(disp))


def main():
    try:
        c1, e1 = build(CAVE1, RET1, full("r10", ["e_sth r7,0x0(r10)"]))
        h1 = asm1(H1_AT, "e_b 0x%X" % CAVE1)
        c2, e2 = build(CAVE2, RET2, full("r29", ["se_extzh r7", "se_sth r7,0x0(r29)"]))
        h2 = asm1(H2_AT, "e_b 0x%X" % CAVE2)
        c3, c3_txt = asm_labels(CAVE3, CAVE3_SRC) if CONTROL else (b"", [])
        assert CAVE3 >= CAVE2 + len(c2) and CAVE3 + len(c3) < 0x11A000
        edits = []
        mem0 = program.getMemory()
        for ea, oem, line in EDIT_SRC:
            nb = asm1(ea, line)
            ob = bytes.fromhex(oem)
            assert len(nb) == len(ob), "edit 0x%X: size %d != OEM %d" % (ea, len(nb), len(ob))
            cur = bytes(mem0.getByte(A(ea + i)) & 0xFF for i in range(len(ob)))
            assert cur == ob, "edit 0x%X: OEM bytes %s, project has %s" % (ea, ob.hex(), cur.hex())
            edits.append({"addr": ea, "oem": ob.hex().upper(), "new": nb.hex().upper(), "asm": line})
            print("  edit 0x%06X %s -> %s  %s" % (ea, oem, nb.hex().upper(), line))
        for ea, oem, new, why in DATA_EDITS:
            ob, nb = bytes.fromhex(oem), bytes.fromhex(new)
            cur = bytes(mem0.getByte(A(ea + i)) & 0xFF for i in range(len(ob)))
            assert cur == ob and len(nb) == len(ob), "data edit 0x%X: OEM %s, project %s" % (ea, oem, cur.hex())
            edits.append({"addr": ea, "oem": oem, "new": new, "asm": "data: " + why})
            print("  data 0x%06X %s -> %s  %s" % (ea, oem, new, why))
        print("cave1 len=%d end=0x%X ; cave2 len=%d end=0x%X"
              % (len(c1), e1, len(c2), e2))
        assert e1 <= CAVE2, "cave1 overruns cave2 base 0x%X" % CAVE2
        assert e2 < 0x11A000, "cave2 end 0x%X overruns its slot" % e2
        assert e2 < 0x13FFFE, "cave2 outside the sum8-covered app block"

        mem = program.getMemory()
        listing = program.getListing()
        ctxreg = program.getLanguage().getContextBaseRegister()
        pc = program.getProgramContext()
        val = RegisterValue(ctxreg, BigInteger("20000000", 16),
                            BigInteger("FFFFFFFF", 16))
        tid = program.startTransaction("combined roundtrip")
        try:
            listing.clearCodeUnits(A(CAVE1), A(CAVE2 + len(c2) + 4 - 1), False)
            pc.setRegisterValue(A(CAVE1), A(CAVE2 + len(c2) + 4), val)
            mem.setBytes(A(CAVE1), jb(c1))
            mem.setBytes(A(CAVE2), jb(c2))
            for ha, hb in ((H1_AT, h1), (H2_AT, h2)):
                listing.clearCodeUnits(A(ha), A(ha + len(hb) - 1), False)
                mem.setBytes(A(ha), jb(hb))
            if c3:
                listing.clearCodeUnits(A(CAVE3), A(CAVE3 + len(c3) - 1), False)
                pc.setRegisterValue(A(CAVE3), A(CAVE3 + len(c3) - 1), val)
                mem.setBytes(A(CAVE3), jb(c3))
                DisassembleCommand(A(CAVE3), AddressSet(A(CAVE3), A(CAVE3 + len(c3) - 1)), True).applyTo(program)
                got3 = [str(i) for i in listing.getInstructions(AddressSet(A(CAVE3), A(CAVE3 + len(c3) - 1)), True)]
                nrm = lambda s: re.sub(r"0x0*", "0x", s.replace(" ", "").lower())
                print("\n=== CAVE3 ===")
                for g, w in zip(got3, c3_txt):
                    print("  %-34s %s" % (g, "OK" if nrm(g) == nrm(w) else "MISMATCH want " + w))
                assert len(got3) == len(c3_txt) and all(nrm(g) == nrm(w) for g, w in zip(got3, c3_txt))
            for e in edits:
                if e["asm"].startswith("data:"):
                    continue
                nb = bytes.fromhex(e["new"])
                listing.clearCodeUnits(A(e["addr"]), A(e["addr"] + len(nb) - 1), False)
                pc.setRegisterValue(A(e["addr"]), A(e["addr"] + len(nb) - 1), val)
                mem.setBytes(A(e["addr"]), jb(nb))
                DisassembleCommand(A(e["addr"]), AddressSet(A(e["addr"]), A(e["addr"] + len(nb) - 1)),
                                   True).applyTo(program)
                ins = listing.getInstructionAt(A(e["addr"]))
                got = str(ins).lower().replace(" ", "")
                want = e["asm"].lower().replace(" ", "")
                ok = got.replace("0x000", "0x").replace("0x00", "0x") == want.replace("0x000", "0x").replace("0x00", "0x")
                print("  roundtrip 0x%06X %-26s %s" % (e["addr"], ins, "OK" if ok else "MISMATCH want " + e["asm"]))
                assert ok, "edit round-trip mismatch at 0x%X" % e["addr"]
            for lo, hi in ((CAVE1, CAVE1 + len(c1)), (CAVE2, CAVE2 + len(c2)),
                           (H1_AT, H1_AT + 4), (H2_AT, H2_AT + 4)):
                listing.clearCodeUnits(A(lo), A(hi - 1), False)
                DisassembleCommand(A(lo), AddressSet(A(lo), A(hi - 1)),
                                   True).applyTo(program)
            print("\n=== CAVE2 walker (acc-fix + RKE + bscurrent) ===")
            for ins in listing.getInstructions(
                    AddressSet(A(CAVE2), A(CAVE2 + len(c2) - 1)), True):
                b = " ".join("%02X" % (x & 0xFF) for x in ins.getBytes())
                print("  %s %-14s %s" % (ins.getAddress(), b, ins))
            print("\nHOOK1 %s / HOOK2 %s"
                  % (listing.getInstructionAt(A(H1_AT)),
                     listing.getInstructionAt(A(H2_AT))))
        finally:
            program.endTransaction(tid, False)      # discard: round-trip only

        json.dump({"c1": list(c1), "h1": list(h1), "c2": list(c2), "h2": list(h2),
                   "cave1": CAVE1, "cave2": CAVE2,
                   "hook1": H1_AT, "hook2": H2_AT, "ret1": RET1, "ret2": RET2,
                   "oem_h1": list(OEM_H1), "oem_h2": list(OEM_H2),
                   "accfix_gate": 0xFFFC0080, "rke_gate": 0xFFFC4090,
                   "bsc_src_cs": BSC_SRC_CS, "bsc_dst_cs": BSC_DST_CS,
                   "bsc_scratch": BSC_SCRATCH, "supp": SUPP,
                   "tpms_dst_cs": TPMS_DST_CS, "press": TPMS_PRESS,
                   "temp": TPMS_TEMP, "stat": TPMS_STAT,
                   "pmul": TPMS_PMUL, "pshift": TPMS_PSHIFT,
                   "tbias": TPMS_TBIAS, "tclamp": TPMS_TCLAMP,
                   "toffs": TPMS_TOFFS, "tbad": TPMS_TBAD,
                   "hsw_lin32_d2": HSW_LIN32_D2, "hsw_ms180_d7": HSW_MS180_D7,
                   "hsw_ms160_d0": HSW_MS160_D0, "hsw_level": HSW_LEVEL, "hsw_stat_bit": HSW_STAT_BIT,
                   "edits": edits, "c3": list(c3), "cave3": CAVE3, "cave3_src": c3_txt, "hsw_block_len": 8,
                   "debug": DEBUG, "debug_src": DEBUG_SRC},
                  open(os.path.join(HERE, "patch_blobs.json"), "w"), indent=1)
        print("saved patch_blobs.json")
    except Exception:
        traceback.print_exc()
    finally:
        try:
            project.close()
        except Exception:
            pass
    sys.stdout.flush()
    sys.stderr.flush()


if __name__ == "__main__":
    main()

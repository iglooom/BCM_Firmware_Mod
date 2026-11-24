#!/usr/bin/env python3
"""COMBINED build: acc-fix + rke-lock + bscurrent-ms in one pair of caves.

All three mods hook the SAME two generic FlexCAN TX packers (0xFC2C2 single-frame,
0xFC440 periodic walker), so they cannot coexist as separate hooks -- the bodies
are chained behind one hook pair instead:

    accfix_body   gate mbreg == 0xFFFC0080  (HS CAN0 MB0  = 0x030)  -> else RKE
    rke_body      gate mbreg == 0xFFFC4090  (MS CAN1 MB1  = 0x3A )  -> else BSC
    bsc_body      gate mbreg == 0xFFFC00A0  (HS CAN0 MB2  = 0x150) capture
                  gate mbreg == 0xFFFC41F0  (MS CAN1 MB23 = 0x280) emit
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

REGISTER BUDGET: the shared tail restores only r0, r3, r4.  The standalone
bscurrent cave used r5 as a temp; here it must not, so the UB merge is staged
through the scratch byte itself (write UB, then OR the value bits into it),
which needs no fourth register.
"""
import os
import sys
import json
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
HERE = os.path.join(ROOT, "work", "combined-accfix-rkelock-bscurrent")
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


CAVE1 = 0x117100        # single-frame packer FUN_000fc218
CAVE2 = 0x117400        # periodic walker    FUN_000fc2f6
H1_AT, RET1 = 0x000FC2C2, 0x000FC2C6
H2_AT, RET2 = 0x000FC440, 0x000FC444
OEM_H1 = bytes([0x5C, 0xEA, 0x00, 0x00])            # e_sth r7,0x0(r10)
OEM_H2 = bytes([0x00, 0xE7, 0xB0, 0x7D])            # se_extzh r7 ; se_sth r7,0x0(r29)

SUPP = 30               # rke-lock suppress window, frames (~1.2 s at ~40 ms)
BSC_SRC_CS = 0xFFFC00A0     # HS 0x150 mailbox
BSC_DST_CS = 0xFFFC41F0     # MS 0x280 mailbox
BSC_SCRATCH = 0x40011010


def build(cave_addr, ret_addr, items):
    def size(it, a):
        if isinstance(it, tuple):
            k = it[0]
            if k in ("BNE", "BEQ"):
                return len(asm1(a, "e_%s cr0,0x%X"
                                % ("bne" if k == "BNE" else "beq", a + 0x400)))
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
            if k == "BNE":
                line = "e_bne cr0,0x%X" % labels[it[1]]
            elif k == "BEQ":
                line = "e_beq cr0,0x%X" % labels[it[1]]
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
        "cmplw %s,r0" % mbreg, ("BNE", "DONE"),
        "e_lis r3,0x%04X" % ((BSC_DST_CS + 8) >> 16),
        "e_add16i r3,r3,0x%04X" % ((BSC_DST_CS + 8) & 0xFFFF),
        "e_lis r4,0x%04X" % (BSC_SCRATCH >> 16),
        "e_add16i r4,r4,0x%04X" % (BSC_SCRATCH & 0xFFFF),
        "e_lbz r0,0x0(r4)", "e_stb r0,0x0(r3)",
        "e_lbz r0,0x1(r4)", "e_stb r0,0x1(r3)",
        ("LBL", "DONE"),
    ]


def tail(disp_lines):
    return ["e_lwz r0,0xC(r1)", "e_lwz r3,0x8(r1)", "e_lwz r4,0x4(r1)",
            "e_add16i r1,r1,0x10"] + disp_lines + [("BR",)]


def full(mbreg, disp):
    return accfix_body(mbreg) + rke_body(mbreg) + bsc_body(mbreg) + tail(disp)


def main():
    try:
        c1, e1 = build(CAVE1, RET1, full("r10", ["e_sth r7,0x0(r10)"]))
        h1 = asm1(H1_AT, "e_b 0x%X" % CAVE1)
        c2, e2 = build(CAVE2, RET2, full("r29", ["se_extzh r7", "se_sth r7,0x0(r29)"]))
        h2 = asm1(H2_AT, "e_b 0x%X" % CAVE2)
        print("cave1 len=%d end=0x%X ; cave2 len=%d end=0x%X"
              % (len(c1), e1, len(c2), e2))
        assert e1 <= CAVE2, "cave1 overruns cave2 base 0x%X" % CAVE2
        assert e2 < 0x117800, "cave2 end 0x%X overruns its slot" % e2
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
                   "bsc_scratch": BSC_SCRATCH, "supp": SUPP},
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

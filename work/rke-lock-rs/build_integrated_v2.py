#!/usr/bin/env python3
"""Integrated acc-fix + rke-lock + RS-interior, v2 (user-corrected order).

ORDER (fixes the lock-vs-door collision + wrong exit bit):
  1. GATE (on 0x3A walker pass): rising-edge fob LOCK (0x100 d7.0) + key-outside
     (0x100 d1.7) + ign==Run (0x3A0 d0 hi==4) -> ARM RS (0x40011080=magic),
     reset counter, set LOCK_STROBE=4, latch L2. NO lock fired yet.
  2. P1 (counter 0..N-1, N=5, ~300ms): ign-off DARK on 0x80/295/2A0/3A0/415 +
     door-OPEN forced on 0x3A (d0=A0,d1=03 -> IPC RS-entry door signal, d1.7).
  3. P2 (counter>=N): RS bytes; on 0x3A -> (a) EXIT check on the REAL door bit
     0x3A d0 bit5 (0x20: set=closed, clear=open) -> door open => disarm; else
     (b) fire the LOCK strobe (d3=01, d1|=0x42 execute on the FIRST frame only)
     for LOCK_STROBE frames, then STOP touching 0x3A so the real BCM controls
     unlock on entry. Door now shows CLOSED (we no longer force d1) -> lock sticks.

Everything on the walker (FUN_000FC2F6 @ 0xFC440); the single-frame packer cave
carries acc-fix ONLY (0x3A active path is the walker, per rke-lock.md). Engine
untouched (HS-CAN clean). Disarm: 0x40011080=0 or BCM reset.

Scratch: 0x40011000 accfix RES latch ; 0x40011001 L2 press latch ;
  0x40011080 RS arm word ; 0x40011084 phase counter ; 0x40011088 LOCK_STROBE.
Regs r0,r3,r4 (saved in CAVE2 frame); r7 (payload) + r29 (mbreg) untouched.
"""
import os, sys, json, traceback
import pyghidra, jpype
os.environ["GHIDRA_INSTALL_DIR"] = "/opt/ghidra"
pyghidra.start()
from ghidra.base.project import GhidraProject                              # noqa
from ghidra.app.plugin.assembler import Assemblers                         # noqa
from ghidra.app.plugin.assembler.sleigh.sem import AssemblyPatternBlock    # noqa
from ghidra.program.model.address import AddressSet                        # noqa
from ghidra.app.cmd.disassemble import DisassembleCommand                  # noqa
from ghidra.program.model.lang import RegisterValue                        # noqa
from java.math import BigInteger                                           # noqa

ROOT = "/home/gl/Projects/ford/BCM/Research"
HERE = os.path.join(ROOT, "work", "rke-lock-rs")
os.makedirs(HERE, exist_ok=True)

CAVE1 = 0x117100          # single-frame packer: acc-fix ONLY
CAVE2 = 0x117400          # walker: acc-fix + gate -> e_b RSSEQ
RSSEQ = 0x11C000          # RS sequencer + lock + exit + tail
H1_AT = 0x000FC2C2; RET1 = 0x000FC2C6
H2_AT = 0x000FC440; RET2 = 0x000FC444
OEM_H1 = bytes([0x5C, 0xEA, 0x00, 0x00])
OEM_H2 = bytes([0x00, 0xE7, 0xB0, 0x7D])

ARM = 0x40011080; ARM_MAGIC = 0x5A5AA5A5
COUNTER = 0x40011084
STROBE = 0x40011088
L2 = 0x40011001
N = 5
STROBE_N = 4
DOOR_CS = 0xFFFC4090     # 0x3A
IGN_D0 = 0xFFFC42C8      # 0x3A0 d0 image (ign)
RKE_IMG = 0x40000918     # 0x100 RX image base (d7=+7 button, d1=+1 key-out)
IGN_CODE = 0x40002E3F    # internal ign_code_status (never written by us) - escape read
DDM_LATCH = 0x40000931   # 0x30 RX image d7; DDoorLatchStatus bits3-4, bit3(0x08): 1=latched/locked 0=unlatched/open
LOCKED_SEEN = 0x40011089 # scratch: set once latch==locked after our lock; gates door-exit edge

FRAMES = [
    (0xFFFC40D0, [(1, 0x03), (2, 0x01), (3, 0x3E), (4, 0xD9), (5, 0x01), (7, 0x02)],
                 [(1, 0x83), (2, 0x00), (3, 0x3F), (4, 0xD9), (5, 0x00), (7, 0x02)]),
    (0xFFFC4220, [(2, 0x00), (3, 0x00), (6, 0x00), (7, 0x0C)],
                 [(2, 0x64), (3, 0x07), (6, 0x00), (7, 0x0C)]),
    (0xFFFC4230, [(0, 0x06), (4, 0x1E), (5, 0x4C), (7, 0x7F)],
                 [(0, 0x06), (4, 0x1E), (5, 0x4D), (7, 0x74)]),
    (0xFFFC42C0, [(0, 0x11)], [(0, 0x11)]),
    (0xFFFC4300, [(2, 0x1A), (3, 0x21), (4, 0x7C), (6, 0x1C)],
                 [(2, 0x19), (3, 0xF6), (4, 0x7C), (6, 0x8C)]),
]

project = GhidraProject.openProject(os.path.join(ROOT, "ghidra_proj"), "BCM_C1MCA", False)
program = project.openProgram("/", "flash_merged.bin", False)
af = program.getAddressFactory().getDefaultAddressSpace()
def A(x): return af.getAddress(x)
asm = Assemblers.getAssembler(program.getLanguage())
JB = jpype.JArray(jpype.JByte)
CTX = AssemblyPatternBlock.fromBytes(0, JB([0x20, 0, 0, 0]))
def asm1(a, l): return bytes(int(x) & 0xFF for x in asm.assembleLine(A(a), l, CTX))
def jb(bs): return JB([b if b < 128 else b - 256 for b in bs])
def LDR(reg, addr): return ["e_lis %s,0x%04X" % (reg, (addr >> 16) & 0xFFFF),
                            "e_add16i %s,%s,0x%04X" % (reg, reg, addr & 0xFFFF)]


def accfix_body(mbreg):
    return [
      "e_stwu r1,-0x10(r1)", "e_stw r0,0xC(r1)", "e_stw r3,0x8(r1)", "e_stw r4,0x4(r1)",
      "e_lis r0,0xFFFC", "e_or2i r0,0x0080", "cmplw %s,r0" % mbreg, ("BNE", "AF_DONE"),
      "e_lis r3,0xFFFC", "e_add16i r3,r3,0x89",
      "e_lbz r0,0x0(r3)", "e_andi. r0,r0,0x40", ("BEQ", "AF_NOTHELD"),
      "e_lis r4,0x4001", "e_add16i r4,r4,0x1000",
      "e_lbz r0,0x0(r4)", "se_cmpi r0,0x0", ("BNE", "AF_APPLY"),
      "e_lis r4,0x4000", "e_add16i r4,r4,0x0707", "e_lbz r0,0x0(r4)",
      "e_andi. r0,r0,0x48", ("BEQ", "AF_SETPLUS"),
      "e_lis r4,0x4000", "e_add16i r4,r4,0x0705", "e_lbz r0,0x0(r4)",
      "se_cmpi r0,0x0", ("BEQ", "AF_SETPLUS"),
      "e_li r0,0x1", "e_lis r4,0x4001", "e_add16i r4,r4,0x1000", "e_stb r0,0x0(r4)", ("B", "AF_APPLY"),
      ("LBL", "AF_SETPLUS"),
      "e_li r0,0x2", "e_lis r4,0x4001", "e_add16i r4,r4,0x1000", "e_stb r0,0x0(r4)",
      ("LBL", "AF_APPLY"),
      "e_lbz r0,0x0(r4)", "se_cmpi r0,0x1", ("BNE", "AF_APLUS"),
      "e_lbz r4,0x4(r3)", "e_or2i r4,0x20", "e_stb r4,0x4(r3)", ("B", "AF_RESCLR"),
      ("LBL", "AF_APLUS"),
      "e_lbz r4,0x4(r3)", "e_or2i r4,0x80", "e_stb r4,0x4(r3)",
      ("LBL", "AF_RESCLR"),
      "e_lbz r0,0x0(r3)", "e_and2i. r0,0xBF", "e_stb r0,0x0(r3)",
      ("B", "AF_SKIPRES"),
      ("LBL", "AF_NOTHELD"),
      "e_lis r4,0x4001", "e_add16i r4,r4,0x1000", "e_li r0,0x0", "e_stb r0,0x0(r4)",
      ("LBL", "AF_SKIPRES"),
      "e_lbz r0,0x0(r3)", "e_andi. r0,r0,0x20", ("BEQ", "AF_SKIPLIM"),
      "e_lbz r4,0x5(r3)", "e_and2i. r4,0x9F", "e_or2i r4,0x40", "e_stb r4,0x5(r3)",
      "e_lbz r0,0x0(r3)", "e_and2i. r0,0xDF", "e_stb r0,0x0(r3)",
      ("LBL", "AF_SKIPLIM"),
      ("LBL", "AF_DONE"),
    ]


def gate_body(mbreg):
    P = ["e_lis r0,0xFFFC", "e_or2i r0,0x4090", "cmplw %s,r0" % mbreg, ("BNE", "GATE_DONE")]
    P += LDR("r3", RKE_IMG) + LDR("r4", L2)
    P += ["e_lbz r0,0x7(r3)", "e_andi. r0,r0,0x01", ("BEQ", "GATE_REL")]     # button held?
    P += ["e_lbz r0,0x0(r4)", "se_cmpi r0,0x0", ("BNE", "GATE_DONE")]        # already fired?
    P += ["e_lbz r0,0x1(r3)", "e_andi. r0,r0,0x80", ("BEQ", "GATE_DONE")]    # key outside?
    P += LDR("r4", IGN_D0) + ["e_lbz r0,0x0(r4)", "e_andi. r0,r0,0xF0",
                              "e_cmpli cr0,r0,0x40", ("BNE", "GATE_DONE")]    # ign==Run?
    P += LDR("r4", L2) + ["e_li r0,0x1", "e_stb r0,0x0(r4)"]                  # L2=1 (fired)
    P += LDR("r3", ARM) + ["e_lis r0,0x%04X" % ((ARM_MAGIC >> 16) & 0xFFFF),
                           "e_or2i r0,0x%04X" % (ARM_MAGIC & 0xFFFF), "e_stw r0,0x0(r3)"]
    P += LDR("r3", COUNTER) + ["se_li r0,0x0", "e_stw r0,0x0(r3)"]
    P += LDR("r3", STROBE) + ["e_li r0,0x%X" % STROBE_N, "e_stb r0,0x0(r3)"]
    P += LDR("r3", LOCKED_SEEN) + ["se_li r0,0x0", "e_stb r0,0x0(r3)"]   # fresh: not yet locked
    P += [("B", "GATE_DONE"), ("LBL", "GATE_REL")]
    P += LDR("r4", L2) + ["e_li r0,0x0", "e_stb r0,0x0(r4)", ("LBL", "GATE_DONE")]
    return P


def rsseq_body():
    P = LDR("r3", ARM) + ["e_lwz r0,0x0(r3)",
         "e_lis r3,0x%04X" % ((ARM_MAGIC >> 16) & 0xFFFF), "e_or2i r3,0x%04X" % (ARM_MAGIC & 0xFFFF),
         "cmplw r0,r3", ("BEQ", "RS_ARMED")]
    P += LDR("r3", COUNTER) + ["se_li r0,0x0", "e_stw r0,0x0(r3)", ("B", "RS_DONE"), ("LBL", "RS_ARMED")]
    # BACKUP ESCAPE: real ign_code_status (0x40002E3F, we never write it). engine
    # running=6/7; button-off / engine-stop -> <6. If below Run, DISARM + reset so
    # pressing the start/stop button always breaks out (no BCM reset needed).
    P += LDR("r3", IGN_CODE) + ["e_lbz r0,0x0(r3)", "e_cmpli cr0,r0,0x6", ("BGE", "RS_IGNOK")]
    P += LDR("r3", ARM) + ["se_li r0,0x0", "e_stw r0,0x0(r3)"]
    P += LDR("r3", COUNTER) + ["se_li r0,0x0", "e_stw r0,0x0(r3)", ("B", "RS_DONE"), ("LBL", "RS_IGNOK")]
    P += ["e_lis r3,0xFFFC", "e_or2i r3,0x40D0", "cmplw r29,r3", ("BNE", "RS_NOTICK")]
    P += LDR("r3", COUNTER) + ["e_lwz r0,0x0(r3)", "e_cmpli cr0,r0,0xC8", ("BGE", "RS_SKIPINC"),
         "e_add16i r0,r0,0x1", "e_stw r0,0x0(r3)", ("LBL", "RS_SKIPINC"), ("LBL", "RS_NOTICK")]
    P += LDR("r3", COUNTER) + ["e_lwz r0,0x0(r3)", "e_cmpli cr0,r0,0x%X" % N,
         "se_li r4,0x0", ("BLT", "RS_PH"), "se_li r4,0x1", ("LBL", "RS_PH")]
    for idx, (cs, p1, p2) in enumerate(FRAMES):
        nf = "RS_NF%d" % idx; p2l = "RS_P2_%d" % idx
        P += ["e_lis r3,0x%04X" % ((cs >> 16) & 0xFFFF), "e_or2i r3,0x%04X" % (cs & 0xFFFF),
              "cmplw r29,r3", ("BNE", nf), "se_cmpi r4,0x0", ("BNE", p2l)]
        for off, val in p1:
            P += ["e_li r0,0x%X" % val, "e_stb r0,0x%X(r29)" % (0x8 + off)]
        P += [("B", "RS_DONE"), ("LBL", p2l)]
        for off, val in p2:
            P += ["e_li r0,0x%X" % val, "e_stb r0,0x%X(r29)" % (0x8 + off)]
        P += [("B", "RS_DONE"), ("LBL", nf)]
    # DDM door-latch EXIT (edge-gated). 0x30 RX image 0x40000931; DDoorLatchStatus
    # bit3(0x08): 1=latched/locked, 0=unlatched/open. It is ALSO 0 before we lock, so
    # we arm the exit only after seeing latched==1 (LOCKED_SEEN), then exit on 1->0
    # (real driver door opened after the lock). Proven mscan_rkelock1: 0->1 at lock
    # 6.48s, 1->0 at door-open 20.83s.
    P += ["se_cmpi r4,0x0", ("BEQ", "RS_NODOOR")]                   # only in P2
    P += LDR("r4", DDM_LATCH) + ["e_lbz r0,0x0(r4)", "e_andi. r0,r0,0x08", ("BEQ", "RS_UNLATCHED")]
    # latched (locked) -> record LOCKED_SEEN=1, stay
    P += LDR("r3", LOCKED_SEEN) + ["e_li r0,0x1", "e_stb r0,0x0(r3)", ("B", "RS_NODOOR"),
          ("LBL", "RS_UNLATCHED")]
    # unlatched: only exit if we had already locked (LOCKED_SEEN==1)
    P += LDR("r3", LOCKED_SEEN) + ["e_lbz r0,0x0(r3)", "se_cmpi r0,0x0", ("BEQ", "RS_NODOOR")]
    P += LDR("r3", ARM) + ["se_li r0,0x0", "e_stw r0,0x0(r3)"]
    P += LDR("r3", COUNTER) + ["se_li r0,0x0", "e_stw r0,0x0(r3)"]
    P += LDR("r3", LOCKED_SEEN) + ["se_li r0,0x0", "e_stb r0,0x0(r3)", ("B", "RS_DONE"), ("LBL", "RS_NODOOR")]
    # 0x3A: P1 door-open pulse ; P2 lock strobe
    P += ["e_lis r3,0xFFFC", "e_or2i r3,0x4090", "cmplw r29,r3", ("BNE", "RS_DONE"),
          "se_cmpi r4,0x0", ("BNE", "RS_LOCK"),
          "e_li r0,0xA0", "e_stb r0,0x8(r29)", "e_li r0,0x3", "e_stb r0,0x9(r29)", ("B", "RS_DONE"),
          ("LBL", "RS_LOCK")]
    P += LDR("r3", STROBE) + ["e_lbz r0,0x0(r3)", "se_cmpi r0,0x0", ("BEQ", "RS_DONE"),
          "e_li r0,0x1", "e_stb r0,0xB(r29)"]
    P += LDR("r3", STROBE) + ["e_lbz r0,0x0(r3)", "se_cmpi r0,0x%X" % STROBE_N, ("BNE", "RS_SDEC"),
          "e_lbz r0,0x9(r29)", "e_or2i r0,0x42", "e_stb r0,0x9(r29)", ("LBL", "RS_SDEC")]
    P += LDR("r3", STROBE) + ["e_lbz r0,0x0(r3)", "e_add16i r0,r0,-0x1", "e_stb r0,0x0(r3)",
          ("LBL", "RS_DONE")]
    return P


def tail(disp):
    return ["e_lwz r0,0xC(r1)", "e_lwz r3,0x8(r1)", "e_lwz r4,0x4(r1)",
            "e_add16i r1,r1,0x10"] + disp + [("BRRET",)]


def build(base, items, ret_addr, targets):
    def size(it, a):
        if isinstance(it, tuple):
            k = it[0]
            if k in ("BNE", "BEQ", "BLT", "BGE"):
                return len(asm1(a, "e_%s cr0,0x%X" % ({"BNE": "bne", "BEQ": "beq", "BLT": "blt", "BGE": "bge"}[k], a + 0x800)))
            if k == "B":  return len(asm1(a, "e_b 0x%X" % (a + 0x800)))
            if k == "BREXT": return len(asm1(a, "e_b 0x%X" % targets[it[1]]))
            if k == "BRRET": return len(asm1(a, "e_b 0x%X" % ret_addr))
            if k == "LBL": return 0
        return len(asm1(a, it))
    addrs = []; a = base; labels = {}
    for it in items:
        if isinstance(it, tuple) and it[0] == "LBL": labels[it[1]] = a
        addrs.append(a); a += size(it, a)
    end = a; out = bytearray()
    for it, a in zip(items, addrs):
        if isinstance(it, tuple):
            k = it[0]
            if k == "LBL": continue
            if k in ("BNE", "BEQ", "BLT", "BGE"):
                line = "e_%s cr0,0x%X" % ({"BNE": "bne", "BEQ": "beq", "BLT": "blt", "BGE": "bge"}[k], labels[it[1]])
            elif k == "B": line = "e_b 0x%X" % labels[it[1]]
            elif k == "BREXT": line = "e_b 0x%X" % targets[it[1]]
            elif k == "BRRET": line = "e_b 0x%X" % ret_addr
        else:
            line = it
        out += asm1(a, line)
    return bytes(out), end


def main():
    try:
        items1 = accfix_body("r10") + tail(["e_sth r7,0x0(r10)"])
        c1, e1 = build(CAVE1, items1, RET1, {})
        h1 = asm1(H1_AT, "e_b 0x%X" % CAVE1)
        items2 = accfix_body("r29") + gate_body("r29") + [("BREXT", "RSSEQ")]
        c2, e2 = build(CAVE2, items2, RET2, {"RSSEQ": RSSEQ})
        h2 = asm1(H2_AT, "e_b 0x%X" % CAVE2)
        itemsR = rsseq_body() + tail(["se_extzh r7", "se_sth r7,0x0(r29)"])
        cR, eR = build(RSSEQ, itemsR, RET2, {})
        print("CAVE1 %dB e=0x%X ; CAVE2 %dB e=0x%X ; RSSEQ %dB e=0x%X" % (len(c1), e1, len(c2), e2, len(cR), eR))
        assert e1 <= CAVE2 and e2 <= 0x117700 and eR <= 0x11D000
        mem = program.getMemory(); listing = program.getListing()
        ctxreg = program.getLanguage().getContextBaseRegister(); pc = program.getProgramContext()
        val = RegisterValue(ctxreg, BigInteger("20000000", 16), BigInteger("FFFFFFFF", 16))
        tid = program.startTransaction("v")
        try:
            for lo, blob, hi in ((CAVE1, c1, e1), (CAVE2, c2, e2), (RSSEQ, cR, eR)):
                listing.clearCodeUnits(A(lo), A(hi + 4 - 1), False)
                pc.setRegisterValue(A(lo), A(hi + 4), val); mem.setBytes(A(lo), jb(blob))
            for ha, hb in ((H1_AT, h1), (H2_AT, h2)):
                listing.clearCodeUnits(A(ha), A(ha + 3), False); mem.setBytes(A(ha), jb(hb))
            for lo, hi in ((CAVE1, e1), (CAVE2, e2), (RSSEQ, eR), (H1_AT, H1_AT + 4), (H2_AT, H2_AT + 4)):
                listing.clearCodeUnits(A(lo), A(hi - 1), False)
                DisassembleCommand(A(lo), AddressSet(A(lo), A(hi - 1)), True).applyTo(program)
            print("CAVE2 last:", listing.getInstructionAt(A(e2 - 4)))
            print("HOOK1:", listing.getInstructionAt(A(H1_AT)), "| HOOK2:", listing.getInstructionAt(A(H2_AT)))
        finally:
            program.endTransaction(tid, False)
        json.dump({"cave1": CAVE1, "c1": list(c1), "cave2": CAVE2, "c2": list(c2),
                   "rsseq": RSSEQ, "cR": list(cR), "h1": list(h1), "h2": list(h2),
                   "h1_at": H1_AT, "h2_at": H2_AT, "oem_h1": list(OEM_H1), "oem_h2": list(OEM_H2),
                   "arm": ARM, "arm_magic": ARM_MAGIC, "counter": COUNTER, "strobe": STROBE, "N": N},
                  open(os.path.join(HERE, "patch_blobs.json"), "w"), indent=1)
        print("saved patch_blobs.json")
    except Exception:
        traceback.print_exc()
    finally:
        try: project.close()
        except Exception: pass
    sys.stdout.flush(); sys.stderr.flush()


if __name__ == "__main__":
    main()

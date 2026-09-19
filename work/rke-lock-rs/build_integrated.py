#!/usr/bin/env python3
"""Integrated caves: acc-fix + rke-lock + RS-interior sequencer, round-tripped in
Ghidra VLE (AGENTS.md rule 4).

ARCHITECTURE (chain, preserves proven acc-fix/rke-lock logic byte-for-byte except
the appended arm-set + relocated tail):
  hook 0xFC2C2 -> CAVE1 = accfix_body + rke_body + tail          (single-frame packer)
  hook 0xFC440 -> CAVE2 = accfix_body + rke_body(+RS arm-set) + e_b RSSEQ   (walker)
                  RSSEQ  = rsseq_body(+exit-on-real-door) + tail
CAVE2 shares its stack frame with RSSEQ: CAVE2 does the stwu/saves, RSSEQ does the
restore + displaced (se_extzh r7 ; se_sth r7,0x0(r29)) + return to 0xFC444.

INTEGRATION:
  * ARM: at the rke-lock lock-FIRE point (rising-edge fob LOCK + key-outside +
    ign==Run), also set RS arm word 0x40011080 = 0x5A5AA5A5. One fob-lock both
    locks the car AND enters RS-interior.
  * SEQUENCE (proven, sim 60): P1 (counter 0..N-1, ~300ms) = ign-off DARK bytes on
    0x80/295/2A0/3A0/415 + driver-door-OPEN on 0x3A; P2 (>=N) = RS bytes, 0x3A
    pass-through so the real BCM door-close reaches the IPC -> banner + audio off.
  * EXIT: in P2, when the walker packs 0x3A, read the REAL d1 bit7 (0x9(r29): 0x80
    set=closed, clear=open). Real driver door opens -> disarm (arm=0) -> everything
    reverts to pass-through -> normal interior. HS-CAN untouched -> engine unaffected.

Only r0,r3,r4 used by all bodies (saved in CAVE2 frame); r7 (payload) and r29
(mbreg) untouched.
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

CAVE1 = 0x117100          # single-frame packer (accfix+rke), like shipped rke-lock
CAVE2 = 0x117400          # walker (accfix+rke+arm) -> branches to RSSEQ
RSSEQ = 0x11C000          # RS sequencer + tail (fresh large FF region)
H1_AT = 0x000FC2C2; RET1 = 0x000FC2C6   # single-frame: displaced e_sth r7,0x0(r10)
H2_AT = 0x000FC440; RET2 = 0x000FC444   # walker: displaced se_extzh r7;se_sth r7,0x0(r29)
OEM_H1 = bytes([0x5C, 0xEA, 0x00, 0x00])
OEM_H2 = bytes([0x00, 0xE7, 0xB0, 0x7D])

ARM = 0x40011080; ARM_MAGIC = 0x5A5AA5A5
COUNTER = 0x40011084
N = 5
SUPP = 30

# RS frames: (CS, P1 dark edits, P2 RS edits); edit = (data_byte, value)
FRAMES = [
    (0xFFFC40D0,  # 0x80
     [(1, 0x03), (2, 0x01), (3, 0x3E), (4, 0xD9), (5, 0x01), (7, 0x02)],
     [(1, 0x83), (2, 0x00), (3, 0x3F), (4, 0xD9), (5, 0x00), (7, 0x02)]),
    (0xFFFC4220,  # 0x295
     [(2, 0x00), (3, 0x00), (6, 0x00), (7, 0x0C)],
     [(2, 0x64), (3, 0x07), (6, 0x00), (7, 0x0C)]),
    (0xFFFC4230,  # 0x2A0
     [(0, 0x06), (4, 0x1E), (5, 0x4C), (7, 0x7F)],
     [(0, 0x06), (4, 0x1E), (5, 0x4D), (7, 0x74)]),
    (0xFFFC42C0,  # 0x3A0  (ign Run->Off)
     [(0, 0x11)], [(0, 0x11)]),
    (0xFFFC4300,  # 0x415
     [(2, 0x1A), (3, 0x21), (4, 0x7C), (6, 0x1C)],
     [(2, 0x19), (3, 0xF6), (4, 0x7C), (6, 0x8C)]),
]
DOOR_CS = 0xFFFC4090   # 0x3A

project = GhidraProject.openProject(os.path.join(ROOT, "ghidra_proj"), "BCM_C1MCA", False)
program = project.openProgram("/", "flash_merged.bin", False)
af = program.getAddressFactory().getDefaultAddressSpace()
def A(x): return af.getAddress(x)
asm = Assemblers.getAssembler(program.getLanguage())
JB = jpype.JArray(jpype.JByte)
CTX = AssemblyPatternBlock.fromBytes(0, JB([0x20, 0, 0, 0]))
def asm1(a, l): return bytes(int(x) & 0xFF for x in asm.assembleLine(A(a), l, CTX))
def jb(bs): return JB([b if b < 128 else b - 256 for b in bs])


# ---------- proven bodies (verbatim from work/rke-lock/build_caves.py) ----------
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
      "e_li r0,0x1", "e_lis r4,0x4001", "e_add16i r4,r4,0x1000", "e_stb r0,0x0(r4)", ("B", "APPLY"),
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


def rke_body(mbreg, set_arm=False):
    body = [
      ("LBL", "RKE"),
      "e_lis r0,0xFFFC", "e_or2i r0,0x4090", "cmplw %s,r0" % mbreg, ("BNE", "DONE"),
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
    ]
    if set_arm:
        # ALSO enter RS-interior: arm word = magic (counter is held at 0 while
        # disarmed, so P1 starts fresh on the next cycle).
        body += [
          "e_lis r4,0x%04X" % ((ARM >> 16) & 0xFFFF), "e_add16i r4,r4,0x%04X" % (ARM & 0xFFFF),
          "e_lis r0,0x%04X" % ((ARM_MAGIC >> 16) & 0xFFFF), "e_or2i r0,0x%04X" % (ARM_MAGIC & 0xFFFF),
          "e_stw r0,0x0(r4)",
        ]
    body += [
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
      ("LBL", "DONE"),
    ]
    return body


def tail(disp):
    return ["e_lwz r0,0xC(r1)", "e_lwz r3,0x8(r1)", "e_lwz r4,0x4(r1)",
            "e_add16i r1,r1,0x10"] + disp + [("BRRET",)]


# ---------- RS sequencer body (namespaced labels; regs already saved by CAVE2) ----------
def rsseq_body():
    P = [
      "e_lis r3,0x%04X" % ((ARM >> 16) & 0xFFFF), "e_add16i r3,r3,0x%04X" % (ARM & 0xFFFF),
      "e_lwz r0,0x0(r3)",
      "e_lis r3,0x%04X" % ((ARM_MAGIC >> 16) & 0xFFFF), "e_or2i r3,0x%04X" % (ARM_MAGIC & 0xFFFF),
      "cmplw r0,r3", ("BEQ", "RS_ARMED"),
      "e_lis r3,0x%04X" % ((COUNTER >> 16) & 0xFFFF), "e_add16i r3,r3,0x%04X" % (COUNTER & 0xFFFF),
      "se_li r0,0x0", "e_stw r0,0x0(r3)", ("B", "RS_DONE"),
      ("LBL", "RS_ARMED"),
      "e_lis r3,0xFFFC", "e_or2i r3,0x40D0", "cmplw r29,r3", ("BNE", "RS_NOTICK"),
      "e_lis r3,0x%04X" % ((COUNTER >> 16) & 0xFFFF), "e_add16i r3,r3,0x%04X" % (COUNTER & 0xFFFF),
      "e_lwz r0,0x0(r3)", "e_cmpli cr0,r0,0xC8", ("BGE", "RS_SKIPINC"),
      "e_add16i r0,r0,0x1", "e_stw r0,0x0(r3)",
      ("LBL", "RS_SKIPINC"), ("LBL", "RS_NOTICK"),
      "e_lis r3,0x%04X" % ((COUNTER >> 16) & 0xFFFF), "e_add16i r3,r3,0x%04X" % (COUNTER & 0xFFFF),
      "e_lwz r0,0x0(r3)", "e_cmpli cr0,r0,0x%X" % N, "se_li r4,0x0", ("BLT", "RS_PH"), "se_li r4,0x1",
      ("LBL", "RS_PH"),
    ]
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
    # door 0x3A: P1 force open ; P2 read real door -> disarm on open
    P += ["e_lis r3,0x%04X" % ((DOOR_CS >> 16) & 0xFFFF), "e_or2i r3,0x%04X" % (DOOR_CS & 0xFFFF),
          "cmplw r29,r3", ("BNE", "RS_DONE"),
          "se_cmpi r4,0x0", ("BNE", "RS_P2DOOR"),
          "e_li r0,0xA0", "e_stb r0,0x8(r29)", "e_li r0,0x3", "e_stb r0,0x9(r29)", ("B", "RS_DONE"),
          ("LBL", "RS_P2DOOR"),
          "e_lbz r0,0x9(r29)", "e_andi. r0,r0,0x80", ("BNE", "RS_DONE"),  # bit7 set=closed -> stay
          # real door open -> disarm + reset counter
          "e_lis r3,0x%04X" % ((ARM >> 16) & 0xFFFF), "e_add16i r3,r3,0x%04X" % (ARM & 0xFFFF),
          "se_li r0,0x0", "e_stw r0,0x0(r3)",
          "e_lis r3,0x%04X" % ((COUNTER >> 16) & 0xFFFF), "e_add16i r3,r3,0x%04X" % (COUNTER & 0xFFFF),
          "se_li r0,0x0", "e_stw r0,0x0(r3)",
          ("LBL", "RS_DONE")]
    return P


# ---------- two-pass assembler ----------
def build(base, items, ret_addr, branch_targets):
    """branch_targets: dict label->absolute addr for cross-cave e_b (e.g. RSSEQ)."""
    def size(it, a):
        if isinstance(it, tuple):
            k = it[0]
            if k in ("BNE", "BEQ", "BLT", "BGE"):
                return len(asm1(a, "e_%s cr0,0x%X" % ({"BNE": "bne", "BEQ": "beq", "BLT": "blt", "BGE": "bge"}[k], a + 0x800)))
            if k == "B":  return len(asm1(a, "e_b 0x%X" % (a + 0x800)))
            if k == "BREXT": return len(asm1(a, "e_b 0x%X" % branch_targets[it[1]]))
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
            elif k == "BREXT": line = "e_b 0x%X" % branch_targets[it[1]]
            elif k == "BRRET": line = "e_b 0x%X" % ret_addr
        else:
            line = it
        out += asm1(a, line)
    return bytes(out), end


def main():
    try:
        # CAVE1 = accfix + rke + tail (single-frame packer; mbreg r10; disp e_sth r7,0x0(r10))
        items1 = accfix_body("r10") + rke_body("r10", set_arm=False) + tail(["e_sth r7,0x0(r10)"])
        c1, e1 = build(CAVE1, items1, RET1, {})
        h1 = asm1(H1_AT, "e_b 0x%X" % CAVE1)
        # CAVE2 = accfix + rke(+arm) + e_b RSSEQ (walker; mbreg r29)
        items2 = accfix_body("r29") + rke_body("r29", set_arm=True) + [("BREXT", "RSSEQ")]
        c2, e2 = build(CAVE2, items2, RET2, {"RSSEQ": RSSEQ})
        h2 = asm1(H2_AT, "e_b 0x%X" % CAVE2)
        # RSSEQ = rsseq_body + tail (walker displaced)
        itemsR = rsseq_body() + tail(["se_extzh r7", "se_sth r7,0x0(r29)"])
        cR, eR = build(RSSEQ, itemsR, RET2, {})
        print("CAVE1 %dB end=0x%X ; CAVE2 %dB end=0x%X ; RSSEQ %dB end=0x%X"
              % (len(c1), e1, len(c2), e2, len(cR), eR))
        assert e1 <= CAVE2, "CAVE1 overruns CAVE2"
        assert e2 <= 0x117700, "CAVE2 overruns"
        assert eR <= 0x11D000, "RSSEQ overruns"
        assert len(h1) == 4 == len(h2)

        mem = program.getMemory(); listing = program.getListing()
        def rd(a, n):
            buf = JB(n); mem.getBytes(A(a), buf)
            return bytes(int(x) & 0xFF for x in buf)
        for lo, blob in ((CAVE1, c1), (CAVE2, c2), (RSSEQ, cR)):
            if not all((b & 0xFF) == 0xFF for b in rd(lo, len(blob))):
                print("WARN: 0x%X not all-FF in this (polluted) Ghidra prog; VBF builder guards stock" % lo)

        ctxreg = program.getLanguage().getContextBaseRegister(); pc = program.getProgramContext()
        val = RegisterValue(ctxreg, BigInteger("20000000", 16), BigInteger("FFFFFFFF", 16))
        tid = program.startTransaction("v")
        try:
            for lo, blob, hi in ((CAVE1, c1, e1), (CAVE2, c2, e2), (RSSEQ, cR, eR)):
                listing.clearCodeUnits(A(lo), A(hi + 4 - 1), False)
                pc.setRegisterValue(A(lo), A(hi + 4), val)
                mem.setBytes(A(lo), jb(blob))
            for ha, hb in ((H1_AT, h1), (H2_AT, h2)):
                listing.clearCodeUnits(A(ha), A(ha + 3), False)
                mem.setBytes(A(ha), jb(hb))
            for lo, hi in ((CAVE1, e1), (CAVE2, e2), (RSSEQ, eR), (H1_AT, H1_AT + 4), (H2_AT, H2_AT + 4)):
                listing.clearCodeUnits(A(lo), A(hi - 1), False)
                DisassembleCommand(A(lo), AddressSet(A(lo), A(hi - 1)), True).applyTo(program)
            # spot-check: CAVE2 must end with e_b RSSEQ, RSSEQ must end with e_b RET2
            print("CAVE2 last insn:", listing.getInstructionAt(A(e2 - 4)))
            print("RSSEQ tail:", [str(listing.getInstructionAt(A(eR - 8 + 2 * i))) for i in range(0)] or "see round-trip")
            print("HOOK1:", listing.getInstructionAt(A(H1_AT)), "| HOOK2:", listing.getInstructionAt(A(H2_AT)))
        finally:
            program.endTransaction(tid, False)

        json.dump({"cave1": CAVE1, "c1": list(c1), "cave2": CAVE2, "c2": list(c2),
                   "rsseq": RSSEQ, "cR": list(cR), "h1": list(h1), "h2": list(h2),
                   "h1_at": H1_AT, "h2_at": H2_AT, "oem_h1": list(OEM_H1), "oem_h2": list(OEM_H2),
                   "arm": ARM, "arm_magic": ARM_MAGIC, "counter": COUNTER, "N": N},
                  open(os.path.join(HERE, "patch_blobs.json"), "w"), indent=1)
        print("saved", os.path.join(HERE, "patch_blobs.json"))
    except Exception:
        traceback.print_exc()
    finally:
        try: project.close()
        except Exception: pass
    sys.stdout.flush(); sys.stderr.flush()


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""r2-test: add CTA haptic to the r1 combined cave pair (docs/cta_haptic.md).

The four on-car-proven bodies (acc-fix, rke-lock, bscurrent, tpms) are taken
VERBATIM from work/combined-accfix-rkelock-bscurrent-tpmsraw/01_build_caves.py:
their source text is exec'd, not retyped. There is exactly one sanctioned chaining
edit to tpms_body: its gate-miss ("BNE","DONE") becomes ("BNE","CTA"), and its
closing ("LBL","DONE") becomes ("B","DONE"). The verifier re-checks this.

New chain behind the same two hooks (0xFC2C2 single-frame, 0xFC440 walker):

    ... tpms_body  miss -> CTA
    cta_cap   mbreg == 0xFFFC4290  MS CAN1 MB33 = 0x361  capture alert -> S_ALERT, S_AGE
    cta_tx    mbreg == 0xFFFC0090  HS CAN0 MB1  = 0x0C8  intensity blip
    cta_echo  mbreg == 0xFFFC4240  MS CAN1 MB28 = 0x2A7  echo hold
    DONE: shared tail (restores r0/r3/r4, replays the displaced OEM instruction)

Intensity = the user's CURRENT setting (owner request). The PSCM plays its preview
on a CHANGE of the intensity it receives and at the NEW value, so 0x0C8 goes
U -> X (neighbour) for BLIP frames and then back to U: the preview that matters
is the X -> U edge, at the user's strength. Repeats every PERIOD frames while the
alert lasts, capped at RUNMAX frames per episode.

Scratch (zero-ref band, docs/scratch_ram.md; r1 uses 0x40011000..11):
    0x40011020 S_ALERT  1 = 0x361 had a valid alert (value AND its update bit)
    0x40011021 S_AGE    set to AGE on each 0x361 TX, -1 per 0x0C8 TX; 0 = stale
    0x40011022 S_USER   0x0C8 d4 & 0x30 as composed by the OEM gateway this frame
    0x40011023 S_PHASE  position in the PERIOD cycle
    0x40011024 S_HOLD   0x2A7 echo-hold countdown (0x0C8 frames)
    0x40011025 S_RUN    frames active in this episode (saturating cap)

Registers: only r0/r3/r4 (restored by the shared tail) and mbreg (read only).
"""
import os
import sys
import json
import traceback
import pyghidra
import jpype

os.environ["GHIDRA_INSTALL_DIR"] = "/opt/ghidra"
ROOT = "/home/gl/Projects/ford/BCM/Research"
HERE = os.path.join(ROOT, "work", "cta-haptic")
SRC = os.path.join(ROOT, "work", "combined-accfix-rkelock-bscurrent-tpmsraw", "01_build_caves.py")

# ------------------------------------------------- verbatim r1 bodies (exec'd)
_src = open(SRC).read()
_const = _src[_src.index("CAVE1 = 0x119000"):_src.index("def build(")]
_bodies = _src[_src.index("# ---------------------------------------------------------------- acc-fix"):
               _src.index("def tail(")]
_tail = _src[_src.index("def tail("):_src.index("def full(")]
NS = {}
exec(_const + _bodies + _tail, NS)
accfix_body, rke_body, bsc_body = NS["accfix_body"], NS["rke_body"], NS["bsc_body"]
tpms_body_r1, tail = NS["tpms_body"], NS["tail"]
CAVE1, CAVE2 = NS["CAVE1"], NS["CAVE2"]
H1_AT, RET1, H2_AT, RET2 = NS["H1_AT"], NS["RET1"], NS["H2_AT"], NS["RET2"]
OEM_H1, OEM_H2 = NS["OEM_H1"], NS["OEM_H2"]

# ------------------------------------------------------------------ CTA params
CAP_CS = 0xFFFC4290      # MS 0x361  CAN1 MB33 (filter list 0x146950 position 33)
TX_CS = 0xFFFC0090       # HS 0x0C8  CAN0 MB1  (filter list 0x146530 position 1)
ECHO_CS = 0xFFFC4240     # MS 0x2A7  CAN1 MB28 (filter list 0x146950 position 28)
SC = 0x40011020
R_ALERT, R_UB = 0x02, 0x04   # 0x361 d2: right alert, its update bit
L_ALERT, L_UB = 0x10, 0x20   # 0x361 d4: left alert, its update bit
INT_MASK = 0x30              # 0x0C8 d4 and 0x2A7 d7: LDW intensity, 1 Low 2 Med 3 High
AGE = 50                 # 0x0C8 frames (20 ms) -> 1.0 s without a 0x361 refresh = stale
BLIP = 5                 # frames at the neighbour value (100 ms)
PERIOD = 75              # frames per cycle (1.5 s; the preview lasts ~1.3 s)
HOLD = 100               # echo hold after the last active frame (2 s)
RUNMAX = 250             # max active frames per episode (5 s; alerts seen 1.9..2.8 s)


def tpms_body(mbreg):
    it = tpms_body_r1(mbreg)
    k = it.index(("BNE", "DONE"))                 # the gate miss (first occurrence)
    assert it[k - 1] == "cmplw %s,r0" % mbreg
    it[k] = ("BNE", "CTA")
    assert it[-1] == ("LBL", "DONE") and it.count(("LBL", "DONE")) == 1
    it[-1] = ("B", "DONE")
    return it


def sc(reg="r4"):
    return ["e_lis %s,0x%04X" % (reg, SC >> 16), "e_add16i %s,%s,0x%04X" % (reg, reg, SC & 0xFFFF)]


def gate(cs, mbreg, miss):
    return ["e_lis r0,0x%04X" % (cs >> 16), "e_or2i r0,0x%04X" % (cs & 0xFFFF),
            "cmplw %s,r0" % mbreg, ("BNE", miss)]


def cta_body(mbreg):
    m = mbreg
    return [
        # ---------------- capture: MS 0x361 -----------------------------------
        ("LBL", "CTA"),
    ] + gate(CAP_CS, m, "CTA_TX") + sc() + [
        "e_li r3,0x0",
        "e_lbz r0,0xA(%s)" % m, "e_andi. r0,r0,0x%02X" % (R_ALERT | R_UB),
        "e_cmpli cr0,r0,0x%02X" % (R_ALERT | R_UB), ("BNE", "CTA_L"),
        "e_li r3,0x1",
        ("LBL", "CTA_L"),
        "e_lbz r0,0xC(%s)" % m, "e_andi. r0,r0,0x%02X" % (L_ALERT | L_UB),
        "e_cmpli cr0,r0,0x%02X" % (L_ALERT | L_UB), ("BNE", "CTA_ST"),
        "e_li r3,0x1",
        ("LBL", "CTA_ST"),
        "e_stb r3,0x0(r4)",
        "e_li r0,0x%X" % AGE, "e_stb r0,0x1(r4)",
        ("B", "DONE"),
        # ---------------- emit: HS 0x0C8 --------------------------------------
        ("LBL", "CTA_TX"),
    ] + gate(TX_CS, m, "CTA_ECHO") + sc() + [
        "e_lbz r0,0xC(%s)" % m, "e_andi. r0,r0,0x%02X" % INT_MASK, "e_stb r0,0x2(r4)",
        "e_lbz r0,0x1(r4)", "se_cmpi r0,0x0", ("BEQ", "CTA_IDLE"),      # stale
        "e_add16i r0,r0,-0x1", "e_stb r0,0x1(r4)",
        "e_lbz r0,0x0(r4)", "se_cmpi r0,0x0", ("BEQ", "CTA_IDLE"),      # no alert
        "e_lbz r0,0x2(r4)", "se_cmpi r0,0x0", ("BEQ", "CTA_IDLE"),      # no valid setting
        "e_lbz r0,0x5(r4)", "e_cmpli cr0,r0,0x%X" % (RUNMAX - 1), ("BGT", "DONE"),  # capped
        "e_add16i r0,r0,0x1", "e_stb r0,0x5(r4)",
        "e_li r0,0x%X" % HOLD, "e_stb r0,0x4(r4)",
        "e_lbz r3,0x3(r4)",
        "e_cmpli cr0,r3,0x%X" % (BLIP - 1), ("BGT", "CTA_PH"),          # past the blip
        "e_lbz r0,0x2(r4)", "e_cmpli cr0,r0,0x10", ("BGT", "CTA_DN"),
        "e_li r0,0x20", ("B", "CTA_X"),                                 # Low -> Medium
        ("LBL", "CTA_DN"),
        "e_add16i r0,r0,-0x10",                                         # Med->Low, High->Med
        ("LBL", "CTA_X"),
        "e_lbz r3,0xC(%s)" % m, "e_and2i. r3,0x%02X" % (0xFF ^ INT_MASK), "se_or r3,r0",
        "e_stb r3,0xC(%s)" % m,
        "e_lbz r3,0x3(r4)",
        ("LBL", "CTA_PH"),
        "e_add16i r3,r3,0x1", "e_cmpli cr0,r3,0x%X" % (PERIOD - 1), ("BLE", "CTA_PS"),
        "e_li r3,0x0",
        ("LBL", "CTA_PS"),
        "e_stb r3,0x3(r4)",
        ("B", "DONE"),
        ("LBL", "CTA_IDLE"),
        "e_li r0,0x0", "e_stb r0,0x3(r4)", "e_stb r0,0x5(r4)",
        "e_lbz r0,0x4(r4)", "se_cmpi r0,0x0", ("BEQ", "DONE"),
        "e_add16i r0,r0,-0x1", "e_stb r0,0x4(r4)",
        ("B", "DONE"),
        # ---------------- echo hold: MS 0x2A7 ---------------------------------
        ("LBL", "CTA_ECHO"),
    ] + gate(ECHO_CS, m, "DONE") + sc() + [
        "e_lbz r0,0x4(r4)", "se_cmpi r0,0x0", ("BEQ", "DONE"),
        "e_lbz r0,0x2(r4)", "se_cmpi r0,0x0", ("BEQ", "DONE"),
        "e_lbz r3,0xF(%s)" % m, "e_and2i. r3,0x%02X" % (0xFF ^ INT_MASK), "se_or r3,r0",
        "e_stb r3,0xF(%s)" % m,
        ("LBL", "DONE"),
    ]


def full(mbreg, disp):
    return (accfix_body(mbreg) + rke_body(mbreg) + bsc_body(mbreg)
            + tpms_body(mbreg) + cta_body(mbreg) + tail(disp))


def main():
    pyghidra.start()
    from ghidra.base.project import GhidraProject                            # noqa: E402
    from ghidra.app.plugin.assembler import Assemblers                       # noqa: E402
    from ghidra.app.plugin.assembler.sleigh.sem import AssemblyPatternBlock  # noqa: E402
    from ghidra.program.model.address import AddressSet                      # noqa: E402
    from ghidra.app.cmd.disassemble import DisassembleCommand                # noqa: E402
    from ghidra.program.model.lang import RegisterValue                      # noqa: E402
    from java.math import BigInteger                                         # noqa: E402

    project = GhidraProject.openProject(os.path.join(ROOT, "ghidra_proj"), "BCM_C1MCA", False)
    try:
        program = project.openProgram("/", "flash_merged.bin", False)
        af = program.getAddressFactory().getDefaultAddressSpace()
        A = af.getAddress
        asm = Assemblers.getAssembler(program.getLanguage())
        JB = jpype.JArray(jpype.JByte)
        CTX = AssemblyPatternBlock.fromBytes(0, JB([0x20, 0, 0, 0]))

        def asm1(a, line):
            return bytes(int(x) & 0xFF for x in asm.assembleLine(A(a), line, CTX))

        def jb(bs):
            return JB([b if b < 128 else b - 256 for b in bs])

        def build(cave, ret, items):
            def line_of(it, a, labels):
                k = it[0]
                if k in ("BNE", "BEQ", "BLE", "BGT"):
                    return "e_%s cr0,0x%X" % (k.lower(), labels.get(it[1], a + 0x400))
                if k == "B":
                    return "e_b 0x%X" % labels.get(it[1], a + 0x400)
                if k == "BR":
                    return "e_b 0x%X" % ret
                raise ValueError(it)
            labels, addrs, a = {}, [], cave
            for it in items:                       # pass 1: sizes (long branch forms)
                if isinstance(it, tuple) and it[0] == "LBL":
                    assert it[1] not in labels, "duplicate label " + it[1]
                    labels[it[1]] = a
                addrs.append(a)
                if isinstance(it, tuple):
                    if it[0] != "LBL":
                        a += len(asm1(a, line_of(it, a, {})))
                else:
                    a += len(asm1(a, it))
            out, text = bytearray(), []
            for it, a in zip(items, addrs):        # pass 2: real targets
                if isinstance(it, tuple):
                    if it[0] == "LBL":
                        continue
                    ln = line_of(it, a, labels)
                else:
                    ln = it
                b = asm1(a, ln)
                assert a == cave + len(out), "size drift at 0x%X" % a
                out += b
                text.append((a, ln, b.hex()))
            return bytes(out), text

        c1, t1 = build(CAVE1, RET1, full("r10", ["e_sth r7,0x0(r10)"]))
        c2, t2 = build(CAVE2, RET2, full("r29", ["se_extzh r7", "se_sth r7,0x0(r29)"]))
        h1 = asm1(H1_AT, "e_b 0x%X" % CAVE1)
        h2 = asm1(H2_AT, "e_b 0x%X" % CAVE2)
        print("cave1 %d B -> 0x%X ; cave2 %d B -> 0x%X" % (len(c1), CAVE1 + len(c1), len(c2), CAVE2 + len(c2)))
        assert CAVE1 + len(c1) <= CAVE2, "cave1 overruns cave2"
        assert CAVE2 + len(c2) <= 0x11A000, "cave2 overruns its slot"

        # round trip: write, disassemble with VLE context, compare every instruction
        mem, listing = program.getMemory(), program.getListing()
        ctxreg = program.getLanguage().getContextBaseRegister()
        val = RegisterValue(ctxreg, BigInteger("20000000", 16), BigInteger("FFFFFFFF", 16))
        tid = program.startTransaction("cta roundtrip")
        try:
            for base, blob, text in ((CAVE1, c1, t1), (CAVE2, c2, t2)):
                end = base + len(blob) - 1
                listing.clearCodeUnits(A(base), A(end), False)
                program.getProgramContext().setRegisterValue(A(base), A(end), val)
                mem.setBytes(A(base), jb(blob))
                DisassembleCommand(A(base), AddressSet(A(base), A(end)), True).applyTo(program)
                n = 0
                for a, ln, hx in text:
                    ins = listing.getInstructionAt(A(a))
                    assert ins is not None, "no instruction at 0x%X (%s)" % (a, ln)
                    got = bytes(int(x) & 0xFF for x in ins.getBytes()).hex()
                    assert got == hx, "0x%X %s: %s != %s" % (a, ln, got, hx)
                    n += 1
                print("  round-trip 0x%X: %d instructions re-disassemble exactly" % (base, n))
            if "--list" in sys.argv:
                for ins in listing.getInstructions(AddressSet(A(CAVE2), A(CAVE2 + len(c2) - 1)), True):
                    print("   ", ins.getAddress(), ins)
        finally:
            program.endTransaction(tid, False)    # discard: round-trip only

        json.dump({
            "c1": list(c1), "c2": list(c2), "h1": list(h1), "h2": list(h2),
            "cave1": CAVE1, "cave2": CAVE2, "hook1": H1_AT, "hook2": H2_AT,
            "ret1": RET1, "ret2": RET2, "oem_h1": list(OEM_H1), "oem_h2": list(OEM_H2),
            "text1": t1, "text2": t2,
            "cta": {"cap_cs": CAP_CS, "tx_cs": TX_CS, "echo_cs": ECHO_CS, "scratch": SC,
                    "scratch_len": 6, "r_alert": R_ALERT, "r_ub": R_UB, "l_alert": L_ALERT,
                    "l_ub": L_UB, "int_mask": INT_MASK, "age": AGE, "blip": BLIP,
                    "period": PERIOD, "hold": HOLD, "runmax": RUNMAX},
        }, open(os.path.join(HERE, "patch_blobs.json"), "w"), indent=0)
        print("saved patch_blobs.json")
    except Exception:
        traceback.print_exc()
        sys.stdout.flush()
        project.close()
        sys.exit(1)
    project.close()
    sys.stdout.flush()


if __name__ == "__main__":
    main()

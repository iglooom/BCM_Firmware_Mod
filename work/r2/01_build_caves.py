#!/usr/bin/env python3
"""r2 caves = r1 + HSW status (work/hsw, on-car proven) + CTA haptic (work/cta-haptic, on-car proven).

Nothing is retyped. Both proven builds are taken from their builder sources:

  * acc-fix, rke-lock, bscurrent(+HSW status block), tpms bodies, hsw_block and the shared
    tail: exec'd from work/hsw/01_build_caves.py (its status-only configuration: CONTROL and
    DEBUG are False, so no LIN cave and no in-place edits exist in r2).
  * CTA parameters, the sanctioned tpms chaining edit and cta_body: exec'd from
    work/cta-haptic/02_build_caves.py.

Chain (same two hooks 0xFC2C2 / 0xFC440, same caves 0x119000 / 0x119800):

    accfix 0x030 -> rke 0x3A -> bsc 0x150 capture / 0x280 emit (+HSW d0 b6) -> tpms 0x281
      -> cta 0x361 capture -> 0x0C8 blip -> 0x2A7 echo hold -> DONE (shared tail)

Scratch: r1 0x40011000..11 ; CTA 0x40011020..25 ; HSW status-only uses none.
Writes patch_blobs.json next to this script. Ghidra project ghidra_proj opened writable,
every change rolled back (round-trip only).
"""
import os
import sys
import json
import traceback
import jpype
import pyghidra

sys.dont_write_bytecode = True
os.environ["GHIDRA_INSTALL_DIR"] = "/opt/ghidra"
ROOT = "/home/gl/Projects/ford/BCM/Research"
HERE = os.path.dirname(os.path.abspath(__file__))
HSW_SRC = os.path.join(ROOT, "work", "hsw", "01_build_caves.py")
CTA_SRC = os.path.join(ROOT, "work", "cta-haptic", "02_build_caves.py")


def cut(src, start, end):
    i = src.index(start)
    return src[i:src.index(end, i)]


NS: dict = {"sys": sys}
_h = open(HSW_SRC).read()
exec(cut(_h, "CAVE1 = 0x119000", "# R7: the wheel module"), NS)      # constants incl. HSW_*
NS["CONTROL"] = NS["DEBUG"] = False
exec(cut(_h, "def hsw_block():", "def build("), NS)
exec(cut(_h, "# ---------------------------------------------------------------- acc-fix",
         "# --debug: MS 0x281"), NS)
exec(cut(_h, "def tail(", "def full("), NS)
_c = open(CTA_SRC).read()
exec(cut(_c, "# ------------------------------------------------------------------ CTA params",
         "def full("), NS)                   # CTA constants, tpms_body (chained wrapper), sc, gate, cta_body
# the wrapper calls tpms_body_r1: bind it to the HSW source's tpms_body (r1-identical; V3 checks it)
exec(cut(_h, "def tpms_body(", "# --debug: MS 0x281").replace("def tpms_body(", "def tpms_body_r1(", 1), NS)

# r2 deviation from the CTA test build (owner request): at most TWO vibrations per alert event.
# Dips start at phase 0 and at PERIOD (75); the episode cap stops the third one at 150. Any cap
# in 80..150 gives the same two dips; 100 frames (2.0 s) leaves margin on both sides. A new event
# (alert cleared in at least one 0x361 frame) resets the counter.
assert NS["RUNMAX"] == 250 and NS["PERIOD"] == 75 and NS["BLIP"] == 5
NS["RUNMAX"] = 100
assert NS["PERIOD"] + NS["BLIP"] <= NS["RUNMAX"] < 2 * NS["PERIOD"]

CAVE1, CAVE2 = NS["CAVE1"], NS["CAVE2"]
H1_AT, RET1, H2_AT, RET2 = NS["H1_AT"], NS["RET1"], NS["H2_AT"], NS["RET2"]


def full(mbreg, disp):
    return (NS["accfix_body"](mbreg) + NS["rke_body"](mbreg) + NS["bsc_body"](mbreg)
            + NS["tpms_body"](mbreg) + NS["cta_body"](mbreg) + NS["tail"](disp))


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
        A = program.getAddressFactory().getDefaultAddressSpace().getAddress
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
            for it in items:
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
            for it, a in zip(items, addrs):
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
            return bytes(out), text, labels

        c1, t1, l1 = build(CAVE1, RET1, full("r10", ["e_sth r7,0x0(r10)"]))
        c2, t2, l2 = build(CAVE2, RET2, full("r29", ["se_extzh r7", "se_sth r7,0x0(r29)"]))
        h1 = asm1(H1_AT, "e_b 0x%X" % CAVE1)
        h2 = asm1(H2_AT, "e_b 0x%X" % CAVE2)
        print("cave1 %d B -> 0x%X ; cave2 %d B -> 0x%X"
              % (len(c1), CAVE1 + len(c1), len(c2), CAVE2 + len(c2)))
        assert CAVE1 + len(c1) <= CAVE2, "cave1 overruns cave2"
        assert CAVE2 + len(c2) <= 0x11A000, "cave2 overruns its slot"

        mem, listing = program.getMemory(), program.getListing()
        ctxreg = program.getLanguage().getContextBaseRegister()
        val = RegisterValue(ctxreg, BigInteger("20000000", 16), BigInteger("FFFFFFFF", 16))
        tid = program.startTransaction("r2 roundtrip")
        try:
            for base, blob, text in ((CAVE1, c1, t1), (CAVE2, c2, t2)):
                end = base + len(blob) - 1
                listing.clearCodeUnits(A(base), A(end), False)
                program.getProgramContext().setRegisterValue(A(base), A(end), val)
                mem.setBytes(A(base), jb(blob))
                DisassembleCommand(A(base), AddressSet(A(base), A(end)), True).applyTo(program)
                for a, ln, hx in text:
                    ins = listing.getInstructionAt(A(a))
                    assert ins is not None, "no instruction at 0x%X (%s)" % (a, ln)
                    got = bytes(int(x) & 0xFF for x in ins.getBytes()).hex()
                    assert got == hx, "0x%X %s: %s != %s" % (a, ln, got, hx)
                print("  round-trip 0x%X: %d instructions re-disassemble exactly" % (base, len(text)))
        finally:
            program.endTransaction(tid, False)

        keys = ("CAP_CS", "TX_CS", "ECHO_CS", "SC", "R_ALERT", "R_UB", "L_ALERT", "L_UB",
                "INT_MASK", "AGE", "BLIP", "PERIOD", "HOLD", "RUNMAX")
        cta = {k.lower(): NS[k] for k in keys}
        cta["scratch"], cta["scratch_len"] = cta.pop("sc"), 6
        json.dump({
            "c1": list(c1), "c2": list(c2), "h1": list(h1), "h2": list(h2),
            "cave1": CAVE1, "cave2": CAVE2, "hook1": H1_AT, "hook2": H2_AT,
            "ret1": RET1, "ret2": RET2,
            "oem_h1": list(NS["OEM_H1"]), "oem_h2": list(NS["OEM_H2"]),
            "labels1": {k: v for k, v in l1.items()}, "labels2": {k: v for k, v in l2.items()},
            "text1": t1, "text2": t2, "cta": cta,
            "hsw": {"lin32_d2": NS["HSW_LIN32_D2"], "stat_bit": NS["HSW_STAT_BIT"],
                    "bsc_dst_cs": NS["BSC_DST_CS"], "bsc_scratch": NS["BSC_SCRATCH"]},
            "sources": {"hsw": HSW_SRC, "cta": CTA_SRC},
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

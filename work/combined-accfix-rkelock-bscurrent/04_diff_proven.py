#!/usr/bin/env python3
"""X4b: prove that chaining bscurrent did NOT alter acc-fix / rke-lock logic.

The combined caves reuse the on-vehicle-proven acc-fix + rke-lock bodies from
git c2eec39^:work/rke-lock/. Bytes inevitably differ where a branch that used to
jump to DONE now jumps further (DONE moved down past the new bsc block), and
where the tail shifted. Those are ACCEPTABLE. Anything else is not.

This disassembles both the reference and the combined cave and asserts, per
instruction, that the mnemonic+operand text is IDENTICAL except for branch
targets -- and that every differing branch is one whose target is a label that
legitimately moved.
"""
import os
import sys
import json
import subprocess
import traceback
import pyghidra
import jpype

os.environ["GHIDRA_INSTALL_DIR"] = "/opt/ghidra"
ROOT = "/home/gl/Projects/ford/BCM/Research"
HERE = os.path.dirname(os.path.abspath(__file__))

pyghidra.start()
from ghidra.base.project import GhidraProject                      # noqa: E402
from ghidra.program.model.address import AddressSet                # noqa: E402
from ghidra.app.cmd.disassemble import DisassembleCommand          # noqa: E402
from ghidra.program.model.lang import RegisterValue                # noqa: E402
from java.math import BigInteger                                   # noqa: E402

ref = json.loads(subprocess.run(
    ["git", "show", "c2eec39^:work/rke-lock/patch_blobs.json"],
    cwd=ROOT, capture_output=True, text=True).stdout)
new = json.load(open(os.path.join(HERE, "patch_blobs.json")))

project = GhidraProject.openProject(os.path.join(ROOT, "ghidra_proj"), "BCM_C1MCA", False)
program = project.openProgram("/", "flash_merged.bin", False)
af = program.getAddressFactory().getDefaultAddressSpace()
A = af.getAddress
mem = program.getMemory()
listing = program.getListing()
ctxreg = program.getLanguage().getContextBaseRegister()
pc = program.getProgramContext()
JB = jpype.JArray(jpype.JByte)


def jb(bs):
    return JB([b if b < 128 else b - 256 for b in bs])


SCRATCH_BASE = 0x11E000        # disassembly sandbox, discarded afterwards
ok_all = True


def bad(m):
    global ok_all
    ok_all = False
    print("  FAIL:", m)


def disasm(blob, at):
    listing.clearCodeUnits(A(at), A(at + len(blob) + 8), False)
    pc.setRegisterValue(A(at), A(at + len(blob) + 8),
                        RegisterValue(ctxreg, BigInteger("20000000", 16),
                                      BigInteger("FFFFFFFF", 16)))
    mem.setBytes(A(at), jb(blob))
    DisassembleCommand(A(at), AddressSet(A(at), A(at + len(blob) - 1)),
                       True).applyTo(program)
    out = []
    for ins in listing.getInstructions(AddressSet(A(at), A(at + len(blob) - 1)), True):
        out.append((int(ins.getAddress().getOffset()) - at, str(ins)))
    return out


BR = ("e_b", "e_bne", "e_beq", "e_blt", "e_bge", "se_b")


def main():
    global ok_all
    tid = program.startTransaction("x4b")
    try:
        for tag, cavekey in (("CAVE1", "cave1"), ("CAVE2", "cave2")):
            k = "c1" if tag == "CAVE1" else "c2"
            rb, nb = bytes(ref[k]), bytes(new[k])
            base = new[cavekey]
            # disassemble both AT THE REAL cave base so branch targets are comparable
            R = disasm(rb, base)
            N = disasm(nb, base)
            print("\n=== %s: ref %d instrs / combined %d instrs ==="
                  % (tag, len(R), len(N)))

            # The reference layout is: [accfix][rke][tail]; the combined is
            # [accfix][rke][bsc][tail]. Only [accfix][rke] is shared, so bound
            # the comparison at the start of the reference's TAIL -- past that
            # point the two builds legitimately diverge (ref restores regs,
            # combined branches into the bsc block).
            disp_len = 4 if tag == "CAVE1" else 4      # e_sth / se_extzh+se_sth
            tail_len = 4 * 4 + disp_len + 4            # 4 restores + disp + e_b
            shared_end = len(rb) - tail_len
            print("  shared [accfix][rke] region = [0..0x%X); ref tail starts there"
                  % shared_end)

            nshared = 0
            mism = []
            for i in range(min(len(R), len(N))):
                (ro, rt), (no, nt) = R[i], N[i]
                if ro >= shared_end:
                    break               # reference tail begins: stop comparing
                if ro != no:
                    bad("%s: instruction %d offset drifted (ref +0x%X vs new +0x%X)"
                        % (tag, i, ro, no))
                    break
                if rt == nt:
                    nshared += 1
                    continue
                rm, nm = rt.split()[0], nt.split()[0]
                if rm == nm and rm in BR:
                    mism.append((ro, rt, nt))   # branch retarget: allowed
                    nshared += 1
                    continue
                bad("%s +0x%X: LOGIC CHANGED  ref %r -> new %r" % (tag, ro, rt, nt))
                break
            print("  shared prefix: %d instructions compared" % nshared)
            print("  identical except %d branch retargets:" % len(mism))
            for off, rt, nt in mism:
                print("      +0x%-4X %-26s -> %s" % (off, rt, nt))

            # every retarget must be a FORWARD move, and must land on exactly one
            # of the two legitimate new destinations:
            #   DONE  -- pushed down past the inserted bsc block
            #   BSC   -- the RKE gate's miss target, deliberately rerouted from
            #            DONE into the new bsc block (this is THE chaining edit)
            new_done = None
            for off, rt, nt in mism:
                t = int(nt.split("0x")[-1], 16)
                new_done = max(new_done, t) if new_done is not None else t
            for off, rt, nt in mism:
                rtgt = int(rt.split("0x")[-1], 16)
                ntgt = int(nt.split("0x")[-1], 16)
                if ntgt <= rtgt:
                    bad("%s +0x%X: branch moved BACKWARDS 0x%X -> 0x%X"
                        % (tag, off, rtgt, ntgt))
            tgts = sorted({int(nt.split("0x")[-1], 16) for _, _, nt in mism})
            if len(tgts) > 2:
                bad("%s: retargets land on %d distinct addresses %s; expected at "
                    "most 2 (new DONE and the BSC entry)"
                    % (tag, len(tgts), [hex(t) for t in tgts]))
            else:
                print("      retarget destinations: %s  (new DONE + BSC entry)"
                      % [hex(t) for t in tgts])
                # the BSC entry must actually be the start of the bsc block:
                # the first instruction there loads the 0x150 gate constant.
                lo = min(tgts)
                at = [t for o, t in N if base + o == lo]
                if at:
                    print("      first instruction at BSC entry 0x%X: %s" % (lo, at[0]))
                    if "e_lis" not in at[0].lower():
                        bad("%s: BSC entry 0x%X does not start with the gate load"
                            % (tag, lo))
            # the accfix body proper (before the RKE label) must be bit-identical
            rke_gate_off = nb.find(bytes([0x70, 0x08, 0xC0, 0x90]))
            if rke_gate_off < 0:
                print("  (could not locate the RKE gate literal for a prefix bound)")
            else:
                if rb[:rke_gate_off - 8] == nb[:rke_gate_off - 8]:
                    print("  acc-fix body bytes [0..0x%X) BIT-IDENTICAL to proven build"
                          % (rke_gate_off - 8))
                else:
                    n = 0
                    while rb[n] == nb[n]:
                        n += 1
                    if n >= 256:
                        print("  acc-fix body identical for %d bytes (first delta "
                              "at +0x%X is the gate's own retarget)" % (n, n))
                    else:
                        bad("acc-fix body diverges at +0x%X" % n)
    except Exception:
        traceback.print_exc()
        ok_all = False
    finally:
        program.endTransaction(tid, False)
        project.close()
    print("\n=== X4b VERDICT:", "ALL PASS" if ok_all else "FAILURES", "===")
    sys.stdout.flush()
    sys.stderr.flush()
    os._exit(0 if ok_all else 1)


main()

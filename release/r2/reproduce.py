#!/usr/bin/env python3
"""Reproduce BCM firmware release r2 from pinned OEM inputs and byte-compare.

    python3 release/r2/reproduce.py            # check only (default, writes nothing)
    python3 release/r2/reproduce.py --write    # (re)generate the release artifacts

Inputs (all hash-pinned):
  JV6T-14C094-AD.VBF                         OEM application VBF (repo root)
  work/flash_merged.bin                      OEM flat image (F124 @0xC000, app @0x10000, F10A @0x140000)
  release/r2/inputs/combined_patch_blobs.json   r1 layer 1: hooks + caves of the 4 TX-mailbox mods
  release/r2/inputs/r2_patch_blobs.json         r2 caves: r1 bodies + HSW status block + CTA haptic

Steps (no Ghidra needed):
  1. OEM VBF + combined blobs          -> combined build      (sha c47b962d...)
  2. + 5 lockless-RS byte edits         -> r1                  (sha 1d17b352...)
  3. r1 caves -> r2 caves (guard: cave = r1 blob + 0xFF fill)  -> r2
  every step repairs sum8 -> per-block CRC-16 -> file CRC-32
  4. r2 app block overlaid on flash_merged.bin -> r2 merged image
"""
import importlib.util
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.dont_write_bytecode = True
# r1 pipeline (parse/patch/repair/verify + steps 1-2), loaded by explicit path
_spec = importlib.util.spec_from_file_location("r1_reproduce", os.path.join(ROOT, "release", "r1", "reproduce.py"))
assert _spec and _spec.loader
r1 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(r1)

R1_SHA = "1d17b352d6c7326685dd2ed26ffc9e7ef4665443a0d096c0a0f7ce8a2c5b69e5"
R1_BLOBS = os.path.join(HERE, "inputs", "combined_patch_blobs.json")
R1_BLOBS_SHA = "7fe22496a59b18adc414c8e247935b22f727b78b467f58cc405cc80b2526e348"
R2_BLOBS = os.path.join(HERE, "inputs", "r2_patch_blobs.json")
OUT_VBF = os.path.join(HERE, "JV6T-14C094-AD_r2.VBF")
OUT_BIN = os.path.join(HERE, "JV6T-14C094-AD_r2_merged.bin")


def build():
    assert r1.sha(open(R1_BLOBS, "rb").read()) == R1_BLOBS_SHA, "r1 blobs hash mismatch"
    setattr(r1, "BLOBS", R1_BLOBS)
    r1_vbf, _ = r1.build()                       # steps 1-2, asserts combined sha internally
    assert r1.sha(r1_vbf) == R1_SHA, "step 2 does not reproduce r1"
    print("  step 2 r1 reproduced               %s" % R1_SHA[:16])

    d = bytearray(r1_vbf)
    ds, blocks = r1.parse(d)
    old = json.load(open(R1_BLOBS))
    new = json.load(open(R2_BLOBS))
    for k in ("cave1", "cave2", "hook1", "hook2", "h1", "h2"):
        assert old[k] == new[k], "r2 must keep r1's hooks and cave bases: " + k
    for k in ("1", "2"):
        oc, nc = bytes(old["c" + k]), bytes(new["c" + k])
        r1.patch(d, blocks, new["cave" + k], oc + b"\xFF" * (len(nc) - len(oc)), nc)
    assert new["cave1"] + len(new["c1"]) <= new["cave2"] and new["cave2"] + len(new["c2"]) <= 0x11A000
    r1.repair(d, ds, blocks)
    r1.verify_vbf(d)
    print("  step 3 r2 caves applied            %s" % r1.sha(d)[:16])

    img = bytearray(open(r1.OEM_IMG, "rb").read())
    assert r1.sha(img) == r1.OEM_IMG_SHA, "flash_merged.bin hash mismatch"
    img[r1.APP_LO:r1.APP_HI] = r1.flat_app(d, blocks)
    print("  step 4 merged image built          %s" % r1.sha(img)[:16])
    return bytes(d), bytes(img)


def main():
    write = "--write" in sys.argv[1:]
    vbf, img = build()
    if write:
        open(OUT_VBF, "wb").write(vbf)
        open(OUT_BIN, "wb").write(img)
        print("WROTE", OUT_VBF, "\nWROTE", OUT_BIN)
        return 0
    ok = True
    for path, want in ((OUT_VBF, vbf), (OUT_BIN, img)):
        have = open(path, "rb").read() if os.path.exists(path) else b""
        same = have == want
        ok &= same
        print("  [%s] %s  %s" % ("MATCH" if same else "DIFFER", os.path.basename(path), r1.sha(want)))
    print("RESULT:", "REPRODUCED" if ok else "MISMATCH")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())

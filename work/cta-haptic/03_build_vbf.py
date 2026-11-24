#!/usr/bin/env python3
"""r2-test CTA haptic: patch release r1 VBF with the extended cave pair.

Input : release/r1/JV6T-14C094-AD_r1.VBF (sha-pinned) + patch_blobs.json (02_build_caves.py)
Guards: both hooks must already be the r1 e_b to the same caves; each cave region
        must hold exactly the r1 blob (release/r1/inputs/combined_patch_blobs.json)
        followed by 0xFF up to the new length.
Repair: sum8 -> every block CRC-16 -> file CRC-32 (reuses release/r1/reproduce.py).
"""
import hashlib
import importlib.util
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = "/home/gl/Projects/ford/BCM/Research"
R1_VBF = os.path.join(ROOT, "release", "r1", "JV6T-14C094-AD_r1.VBF")
R1_SHA = "1d17b352d6c7326685dd2ed26ffc9e7ef4665443a0d096c0a0f7ce8a2c5b69e5"
R1_BLOBS = os.path.join(ROOT, "release", "r1", "inputs", "combined_patch_blobs.json")
OUT = os.path.join(HERE, "JV6T-14C094-AD_r2test-ctahaptic.VBF")

spec = importlib.util.spec_from_file_location("r1rep", os.path.join(ROOT, "release", "r1", "reproduce.py"))
r1 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(r1)


def main():
    src = open(R1_VBF, "rb").read()
    assert hashlib.sha256(src).hexdigest() == R1_SHA, "r1 VBF hash mismatch"
    d = bytearray(src)
    ds, blocks = r1.parse(d)
    r1.verify_vbf(d)
    old = json.load(open(R1_BLOBS))
    new = json.load(open(os.path.join(HERE, "patch_blobs.json")))
    for k in ("cave1", "cave2", "hook1", "hook2"):
        assert old[k] == new[k], k
    for k in ("h1", "h2"):
        assert old[k] == new[k], "hook bytes changed: " + k
    for at, h in ((new["hook1"], new["h1"]), (new["hook2"], new["h2"])):
        o = r1.fo(blocks, at)
        assert bytes(d[o:o + 4]) == bytes(h), "hook 0x%X is not the r1 branch" % at
    for k in ("1", "2"):
        at, oc, nc = new["cave" + k], bytes(old["c" + k]), bytes(new["c" + k])
        assert len(nc) > len(oc)
        expect = oc + b"\xFF" * (len(nc) - len(oc))
        r1.patch(d, blocks, at, expect, nc)
        print("  cave%s 0x%06X: %d -> %d B" % (k, at, len(oc), len(nc)))
    r1.repair(d, ds, blocks)
    r1.verify_vbf(d)
    open(OUT, "wb").write(bytes(d))
    print("WROTE", OUT)
    print("sha256", hashlib.sha256(bytes(d)).hexdigest())


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Build the guarded ignition-OFF/output-hold test VBF with vbftool."""
import hashlib
import json
import os
import subprocess
import sys

ROOT = "/home/gl/Projects/ford/BCM/Research"
HERE = os.path.join(ROOT, "work", "ign-relay")
SOURCE = os.path.join(ROOT, "JV6T-14C094-AD.VBF")
OUTPUT = os.path.join(HERE, "JV6T-14C094-AD_ignoff-hold-bench.VBF")
INFO = os.path.join(HERE, "build_info_hold_outputs.json")
VBFTOOL = os.path.expanduser(
    "~/.hermes/skills/software-development/vbf-firmware-container/scripts/vbftool.py")
EXPECTED_SOURCE_SHA256 = (
    "1569cde589ec546f801457580ccf6a063f1dc8d832bde020357a522014a13d7d")


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def main():
    if sha256(SOURCE) != EXPECTED_SOURCE_SHA256:
        raise SystemExit("source VBF hash mismatch")

    with open(os.path.join(ROOT, "work", "peek", "peek_blobs.json")) as fh:
        peek = json.load(fh)
    with open(os.path.join(ROOT, "work", "rs-trigger", "rs_blobs.json")) as fh:
        poke = json.load(fh)
    with open(os.path.join(HERE, "hold_outputs_blobs.json")) as fh:
        hold = json.load(fh)

    # The poke dispatcher replaces four bytes inside the peek cave. Build one
    # final, non-overlapping cave edit so vbftool can guard the stock FF span.
    peek_cave = bytearray(peek["cave"])
    tail_off = poke["peek_tail_addr"] - peek["cave_addr"]
    tail_old = bytes(poke["peek_tail_old"])
    tail_new = bytes(poke["peek_tail_new"])
    if bytes(peek_cave[tail_off:tail_off + len(tail_old)]) != tail_old:
        raise SystemExit("peek->poke chain guard mismatch in generated peek cave")
    peek_cave[tail_off:tail_off + len(tail_new)] = tail_new

    edits = [
        ("peek hook", peek["hook_addr"], bytes(peek["oem_hook_bytes"]),
         bytes(peek["hook"])),
        ("peek+chain cave", peek["cave_addr"], b"\xFF" * len(peek_cave),
         bytes(peek_cave)),
        ("poke cave", poke["cave_addr"], b"\xFF" * len(poke["cave"]),
         bytes(poke["cave"])),
    ]
    for name in ("latch", "pcm", "ign"):
        blob = hold["hooks"][name]
        edits.append((name + " hook", blob["hook_addr"],
                      bytes(blob["oem_hook"]), bytes(blob["hook"])))
        edits.append((name + " cave", blob["cave_addr"],
                      b"\xFF" * len(blob["cave"]), bytes(blob["cave"])))

    spans = sorted((addr, addr + len(new), name)
                   for name, addr, _old, new in edits)
    for (_a0, e0, n0), (a1, _e1, n1) in zip(spans, spans[1:]):
        if e0 > a1:
            raise SystemExit("overlapping edits: %s / %s" % (n0, n1))

    cmd = [sys.executable, VBFTOOL, "patch", SOURCE, "-o", OUTPUT,
           "--sum8-at", "0x13FFFE", "--sum8-start", "0x10000",
           "--sum8-end", "0x13FFFE", "--sum8-img-end", "0x140000"]
    for name, addr, old, new in edits:
        print("%-18s 0x%06X %4d bytes" % (name, addr, len(new)))
        cmd.extend(["--expect", "0x%X=%s" % (addr, old.hex()),
                    "--set", "0x%X=%s" % (addr, new.hex())])

    proc = subprocess.run(cmd, cwd=ROOT, text=True, capture_output=True)
    if proc.stdout:
        print(proc.stdout, end="")
    if proc.stderr:
        print(proc.stderr, end="", file=sys.stderr)
    if proc.returncode:
        raise SystemExit("vbftool patch failed (%d)" % proc.returncode)

    out_sha = sha256(OUTPUT)
    info = {
        "source": SOURCE,
        "source_sha256": EXPECTED_SOURCE_SHA256,
        "vbf": OUTPUT,
        "sha256": out_sha,
        "target": hold["target"],
        "magic": hold["magic"],
        "off_tick_limit": hold["off_tick_limit"],
        "scratch": hold["scratch"],
        "edits": [
            {"name": name, "address": addr, "length": len(new),
             "expected_sha256": hashlib.sha256(old).hexdigest(),
             "new_sha256": hashlib.sha256(new).hexdigest()}
            for name, addr, old, new in edits
        ],
    }
    with open(INFO, "w") as fh:
        json.dump(info, fh, indent=1)
    print("WROTE", OUTPUT)
    print("sha256", out_sha)
    print("metadata", INFO)


if __name__ == "__main__":
    main()

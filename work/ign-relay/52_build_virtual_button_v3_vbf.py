#!/usr/bin/env python3
"""Build V3: proven output holds plus measured two-pulse button waveform."""
import hashlib
import json
import os
import subprocess
import sys

ROOT = "/home/gl/Projects/ford/BCM/Research"
HERE = os.path.join(ROOT, "work", "ign-relay")
SOURCE = os.path.join(ROOT, "JV6T-14C094-AD.VBF")
OUTPUT = os.path.join(HERE, "JV6T-14C094-AD_ignoff-hold-v3.VBF")
INFO = os.path.join(HERE, "build_info_virtual_button_v3.json")
VBFTOOL = os.path.expanduser(
    "~/.hermes/skills/software-development/vbf-firmware-container/scripts/vbftool.py")
SOURCE_SHA = "1569cde589ec546f801457580ccf6a063f1dc8d832bde020357a522014a13d7d"


def sha(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


def main():
    if sha(SOURCE) != SOURCE_SHA:
        raise SystemExit("source hash mismatch")
    peek = json.load(open(os.path.join(ROOT, "work", "peek", "peek_blobs.json")))
    poke = json.load(open(os.path.join(ROOT, "work", "rs-trigger", "rs_blobs.json")))
    hold = json.load(open(os.path.join(HERE, "hold_outputs_blobs.json")))
    button = json.load(open(os.path.join(HERE, "virtual_button_v3_blobs.json")))

    peek_cave = bytearray(peek["cave"])
    off = poke["peek_tail_addr"] - peek["cave_addr"]
    old, new = bytes(poke["peek_tail_old"]), bytes(poke["peek_tail_new"])
    if bytes(peek_cave[off:off + 4]) != old:
        raise SystemExit("peek chain guard")
    peek_cave[off:off + 4] = new

    edits = [
        ("peek hook", peek["hook_addr"], bytes(peek["oem_hook_bytes"]), bytes(peek["hook"])),
        ("peek+chain cave", peek["cave_addr"], b"\xFF" * len(peek_cave), bytes(peek_cave)),
        ("poke cave", poke["cave_addr"], b"\xFF" * len(poke["cave"]), bytes(poke["cave"])),
    ]
    for name in ("latch", "pcm"):
        b = hold["hooks"][name]
        edits += [(name + " hook", b["hook_addr"], bytes(b["oem_hook"]), bytes(b["hook"])),
                  (name + " cave", b["cave_addr"], b"\xFF" * len(b["cave"]), bytes(b["cave"]))]
    edits += [("button hook", button["hook_addr"], bytes(button["oem_hook"]), bytes(button["hook"])),
              ("button cave", button["cave_addr"], b"\xFF" * len(button["cave"]), bytes(button["cave"]))]

    spans = sorted((a, a + len(n), name) for name, a, _o, n in edits)
    for (_a, end, n0), (start, _e, n1) in zip(spans, spans[1:]):
        if end > start:
            raise SystemExit("overlap %s/%s" % (n0, n1))

    cmd = [sys.executable, VBFTOOL, "patch", SOURCE, "-o", OUTPUT,
           "--sum8-at", "0x13FFFE", "--sum8-start", "0x10000",
           "--sum8-end", "0x13FFFE", "--sum8-img-end", "0x140000"]
    for name, addr, old_bytes, new_bytes in edits:
        print("%-18s 0x%06X %4dB" % (name, addr, len(new_bytes)))
        cmd += ["--expect", "0x%X=%s" % (addr, old_bytes.hex()),
                "--set", "0x%X=%s" % (addr, new_bytes.hex())]
    proc = subprocess.run(cmd, cwd=ROOT, text=True, capture_output=True)
    print(proc.stdout, end="")
    if proc.stderr:
        print(proc.stderr, file=sys.stderr, end="")
    if proc.returncode:
        raise SystemExit(proc.returncode)

    info = {"source": SOURCE, "source_sha256": SOURCE_SHA,
            "vbf": OUTPUT, "sha256": sha(OUTPUT),
            "magic": button["magic"], "button_pressed": button["button_pressed"],
            "press_ticks": button["press_ticks"], "gap_ticks": button["gap_ticks"],
            "total_ticks": button["total_ticks"],
            "real_button_cell": button["real_button_cell"],
            "button_shadow": button["button_shadow"],
            "edits": [{"name": n, "address": a, "length": len(nb),
                       "old_sha256": hashlib.sha256(ob).hexdigest(),
                       "new_sha256": hashlib.sha256(nb).hexdigest()}
                      for n, a, ob, nb in edits]}
    json.dump(info, open(INFO, "w"), indent=1)
    print("WROTE", OUTPUT)
    print("sha256", info["sha256"])


if __name__ == "__main__":
    main()

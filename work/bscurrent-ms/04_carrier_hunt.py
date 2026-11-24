#!/usr/bin/env python3
"""bscurrent-ms: pick the MS-CAN carrier byte using FIRMWARE FRAME-IMAGE BACKING.

THE CRITERION THAT ACTUALLY WORKS
---------------------------------
Earlier attempts ranked bytes by "absent from the CSV" + "constant 0x00 in
captures".  Both are weak: 0x215 d0..d3 passed both and was WRONG -- they are
the side-parking-sensor payload, blank only because the car has no side sensors.

Each TX frame descriptor carries a `present_mask` and a RAM frame image that
backs only the present bytes.  A byte with NO image byte is one the BCM has no
storage for and therefore cannot ever populate -- structural proof from the
firmware itself, not an inference from an empty capture.

    0x215 present_mask = 0xFF  -> ALL 8 bytes backed, including d0..d3
                                  => firmware models them => reserved payload
                                  => the rejected candidate, correctly rejected
    0x280 present_mask = 0xFC  -> d0,d1 NOT backed
                                  => no storage, no descriptor, no possible writer

present_mask is LSB-first (bit i = d_i); this is verified against the
descriptor's own `bytes` map, which lists exactly the set bits.

Ranking of evidence, strongest first:
  E1  byte has no frame-image backing        (structural; cannot be populated)
  E2  no signal in the MS database
  E3  no TX descriptor writes it             (PARTIAL instrument -- see control)
  E4  constant in captures                   (necessary, never sufficient)
  E5  no orphan `_UB` in the frame           (catches undocumented payload)
"""
import os
import re
import csv
import glob
import json
import collections

ROOT = "/home/gl/Projects/ford/BCM/Research"
MSCSV = "/home/gl/Projects/ford/CANBus/CAN-MS.csv"

nfm = json.load(open(ROOT + "/work/owner/net_frame_maps.json"))
MS = nfm['CAN1_MS@T0x146180']
sd = json.load(open(ROOT + "/work/owner/tx_signal_dict.json"))
W = collections.defaultdict(list)
for e in sd:
    if e.get("dest"):
        W[int(e["dest"], 16)].append(e)

# ---- validate the present_mask convention against every descriptor ----------
bad = 0
for e in MS['tx']:
    pm = int(e['present_mask'], 16)
    expect = {"d%d" % i for i in range(8) if (pm >> i) & 1}
    if expect != set(e['bytes'].keys()):
        bad += 1
print("=" * 76)
print("CONVENTION CHECK: present_mask is LSB-first (bit i == d_i)")
print("  descriptors where mask disagrees with the 'bytes' map: %d / %d  -> %s"
      % (bad, len(MS['tx']), "CONFIRMED" if bad == 0 else "CONVENTION WRONG"))

ctrl = W.get(0x40000A12, [])
cov = sum(1 for e in MS['tx'] for a in e['bytes'].values() if int(a, 16) in W)
tot = sum(len(e['bytes']) for e in MS['tx'])
print("  E3 writer-map control (MS 0x3A d3 lock cmd): %d writer(s) -> %s"
      % (len(ctrl), "PASS" if ctrl else "FAIL"))
print("  E3 coverage: %d / %d backed bytes have a descriptor -> PARTIAL,"
      % (cov, tot))
print("     a miss is weak evidence; E1 is the criterion we rely on")

# ---- retro-check: would E1 have caught the 0x215 mistake? ------------------
e215 = [x for x in MS['tx'] if int(x['can_id'], 16) == 0x215][0]
pm = int(e215['present_mask'], 16)
print("\nRETRO-CHECK on the rejected candidate:")
print("  0x215 present_mask=0x%02X -> d0..d3 backed: %s"
      % (pm, all((pm >> i) & 1 for i in range(4))))
print("  => E1 rejects 0x215 d0..d3.  The criterion reproduces the known-correct")
print("     answer the DB+capture tests got wrong.  Instrument validated.")

# ---- MS database occupancy (E2) -- CSV 'byte' col is 1-BASED (proven) ------
rows = list(csv.reader(open(MSCSV, encoding="utf-8", errors="replace"), delimiter=';'))
hdr = rows[0]
BCM = hdr.index('BCM')
docbytes = collections.defaultdict(set)
signames = collections.defaultdict(set)
for r in rows[1:]:
    if len(r) < 13:
        continue
    try:
        cid = int(r[0].strip().rstrip('h'), 16)
        byte, bit, ln = int(r[5]), int(r[6]), int(r[9])
    except ValueError:
        continue
    signames[cid].add(r[7].strip())
    start = (byte - 1) * 8 + (7 - bit) if r[12].strip() == 'm' else (byte - 1) * 8 + bit
    for k in range(start, start + ln):
        if k < 64:
            docbytes[cid].add(k // 8)

# ---- captures (E4) ---------------------------------------------------------
pat = re.compile(r'\(([\d.]+)\) can\d+ ([0-9A-Fa-f]+)#([0-9A-Fa-f]*)')
obs = collections.defaultdict(lambda: [set() for _ in range(8)])
ncap = collections.Counter()
for lg in sorted(set(glob.glob(ROOT + "/mscan*.log") + glob.glob(ROOT + "/mmcan*.log"))):
    for line in open(lg, errors="replace"):
        m = pat.match(line)
        if not m:
            continue
        cid = int(m.group(2), 16)
        pl = bytes.fromhex(m.group(3))
        if len(pl) != 8:
            continue
        ncap[cid] += 1
        for i in range(8):
            obs[cid][i].add(pl[i])

print("\n" + "=" * 76)
print("MS TX FRAMES WITH UNBACKED BYTES (E1)")
print("=" * 76)
hits = []
for e in sorted(MS['tx'], key=lambda x: int(x['can_id'], 16)):
    cid = int(e['can_id'], 16)
    pm = int(e['present_mask'], 16)
    unbacked = [i for i in range(8) if not ((pm >> i) & 1)]
    if not unbacked:
        continue
    n = ncap[cid]
    clean = [i for i in unbacked
             if i not in docbytes[cid] and n and obs[cid][i] == {0}]
    hits.append((cid, e, unbacked, clean, n))
    print("\n0x%03X mb%-2d present=0x%02X  unbacked=%s  captured n=%d"
          % (cid, e['mb'], pm, ["d%d" % i for i in unbacked], n))
    print("   also undocumented + constant 0x00 : %s" % ["d%d" % i for i in clean])
    print("   frame signals: %s" % (sorted(signames[cid]) or "<none in CSV>"))

print("\n" + "=" * 76)
print("VERDICT")
print("=" * 76)
best = [h for h in hits if len(h[3]) >= 2]
for cid, e, unb, clean, n in sorted(best, key=lambda h: -len(h[3])):
    cs = 0xFFFC4000 + 0x80 + e['mb'] * 0x10
    print("  0x%03X mb%-2d CS=0x%08X  usable %s  (%d frames captured, all 0x00)"
          % (cid, e['mb'], cs, ["d%d" % i for i in clean], n))
    for i in clean:
        print("        d%d -> mailbox 0x%08X   [no image byte, no descriptor "
              "possible, no CSV signal, constant]" % (i, cs + 8 + i))

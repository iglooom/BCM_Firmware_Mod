import re
LOG = "/home/gl/Projects/ford/VBFlasher/hscan_holdpcm_rkestop.log"
LINE = re.compile(r"\((\d+\.\d+)\)\s+\S+\s+([0-9A-Fa-f]+)#([0-9A-Fa-f]*)")
rows = []
for ln in open(LOG):
    m = LINE.match(ln)
    if m:
        rows.append((float(m.group(1)), m.group(2).upper(), bytes.fromhex(m.group(3))))
t0 = rows[0][0]

# 1) exact last 12 frames of each PCM id, with timestamps, to see decay vs freeze + simultaneity
PCM = ["280","090","0C0","200","2D8","080","208","2E0"]
from collections import defaultdict
byid = defaultdict(list)
for t,c,d in rows:
    if c in PCM: byid[c].append((t-t0,d.hex()))
print("=== last 6 frames of each PCM id ===")
for c in PCM:
    print(" %s:" % c)
    for t,h in byid[c][-6:]:
        print("    t+%.3f %s" % (t,h))

# 2) the very last 1.5s of the bus, ALL ids in order, to see the death instant
print("\n=== ALL frames t+34.9 .. end (chronological) ===")
last_line_by=None
shown=0
for t,c,d in rows:
    rel=t-t0
    if rel>=35.30:
        print("  t+%.4f %s#%s" % (rel,c,d.hex()))
        shown+=1
    if shown>120: break

# 3) 0x090 RPM decoded (Ford: SG on 0x090). Print d2:d3 numeric over last 3s to see decay/freeze
print("\n=== 0x090 d2d3 (RPM-ish) last 3s ===")
prev=None
for t,c,d in rows:
    if c=="090" and (t-t0)>32.5 and len(d)>=4:
        v=(d[2]<<8)|d[3]
        if v!=prev:
            print("  t+%.3f d2d3=0x%04X (%d)  %s" % (t-t0,v,v,d.hex()))
            prev=v

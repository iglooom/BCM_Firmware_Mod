import re, collections
LOG = "/home/gl/Projects/ford/VBFlasher/hscan_holdpcm_rkestop.log"
LINE = re.compile(r"\((\d+\.\d+)\)\s+\S+\s+([0-9A-Fa-f]+)#([0-9A-Fa-f]*)")
rows = []
for ln in open(LOG):
    m = LINE.match(ln)
    if m:
        rows.append((float(m.group(1)), m.group(2).upper(), bytes.fromhex(m.group(3))))
t0 = rows[0][0]

# All 0x280 and 0x090 frames with values, around the two events
print("=== 0x280 PwPck full series (value + d0..d7) ===")
for t, cid, d in rows:
    if cid == "280":
        rel = t - t0
        if 4.5 < rel < 6 or 15.5 < rel < 17 or 34.5 < rel:
            print("  t+%.3f  d4&0xF=%d  %s" % (rel, d[4] & 0xF, d.hex()))

# last frame per PCM id -> establish the death instant per id
print("\n=== last frame time per PCM-ish id (when each went silent) ===")
last = {}
for t, cid, d in rows:
    last[cid] = t - t0
for cid in ["280","090","0C0","200","2D8","208","2E0","1C0","213","2D0","2D4","190","030","080"]:
    if cid in last:
        print("  %s  last t+%.3f" % (cid, last[cid]))

# 0x080 Ignition_Status source d2 (power mode) over time - a few samples
print("\n=== 0x080 d0..d2 samples (Ignition/power mode on wire) ===")
prev=None
for t, cid, d in rows:
    if cid == "080" and len(d)>=3:
        key=(d[0],d[1],d[2])
        if key!=prev:
            print("  t+%.3f  %s" % (t-t0, d.hex()))
            prev=key

# 0x090 last 3 seconds: is RPM decaying (engine dying) or cut abruptly?
print("\n=== 0x090 raw around the stop (t+34.5..36) ===")
n=0
for t, cid, d in rows:
    if cid=="090" and 34.5 < (t-t0) < 36.2:
        print("  t+%.3f  %s" % (t-t0, d.hex())); n+=1
        if n>40: break

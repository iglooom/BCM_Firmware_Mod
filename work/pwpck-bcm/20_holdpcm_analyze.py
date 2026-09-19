import re, collections
LOG = "/home/gl/Projects/ford/VBFlasher/hscan_holdpcm_rkestop.log"
LINE = re.compile(r"\((\d+\.\d+)\)\s+\S+\s+([0-9A-Fa-f]+)#([0-9A-Fa-f]*)")

rows = []
for ln in open(LOG):
    m = LINE.match(ln)
    if m:
        rows.append((float(m.group(1)), m.group(2).upper(), bytes.fromhex(m.group(3))))
t0 = rows[0][0]
tend = rows[-1][0]
print("span %.2f s, %d frames" % (tend - t0, len(rows)))

# PCM-sourced IDs on this bus (engine/powertrain). Track their presence over time.
# 0x280 PwPck d4&0xF ; 0x090 RPM ; 0x0C0 ; 0x200/0x213 PCM ; 0x2D0/2D4/2D8 ; 0x080 IgnSt src
PCM_IDS = ["280", "090", "0C0", "200", "213", "2D0", "2D4", "2D8", "1C0"]

def rpm(d):
    # Ford: motorola(d090,36,13)*2 per how-to-change-modes; d[4]/d[5] region. approximate d4:d5
    if len(d) >= 6:
        return ((d[4] << 8 | d[5]) >> 3) * 2 & 0x1FFF  # rough; we mainly want nonzero vs zero
    return None

# Per-second timeline: for each PCM id, count frames; decode PwPck + a raw 0x090 word.
buckets = collections.defaultdict(lambda: collections.Counter())
pwpck_series = []
rpm090 = []
for t, cid, d in rows:
    sec = int(t - t0)
    if cid in PCM_IDS:
        buckets[sec][cid] += 1
    if cid == "280" and len(d) >= 5:
        pwpck_series.append((t - t0, d[4] & 0x0F, d.hex()))
    if cid == "090":
        rpm090.append((t - t0, d.hex()))

print("\n=== per-second PCM-ID frame counts (0=silent) ===")
print("sec  " + " ".join("%5s" % x for x in PCM_IDS))
for sec in range(0, int(tend - t0) + 1):
    b = buckets[sec]
    print("%3d  " % sec + " ".join("%5d" % b[x] for x in PCM_IDS))

print("\n=== PwPck (0x280 d4&0xF) transitions ===")
prev = None
for t, v, hx in pwpck_series:
    if v != prev:
        print("  t+%.2f  PwPck=%d  (%s)" % (t, v, hx))
        prev = v
print("  last PwPck frame at t+%.2f" % (pwpck_series[-1][0] if pwpck_series else -1))

print("\n=== 0x090 (RPM) first/last + gaps > 0.5s ===")
if rpm090:
    print("  first t+%.2f  last t+%.2f  count %d" % (rpm090[0][0], rpm090[-1][0], len(rpm090)))
    lastt = rpm090[0][0]
    for t, hx in rpm090:
        if t - lastt > 0.5:
            print("  GAP %.2f s  (t+%.2f -> t+%.2f)" % (t - lastt, lastt, t))
        lastt = t

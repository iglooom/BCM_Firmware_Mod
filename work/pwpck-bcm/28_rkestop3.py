import re, sys
LOG = "/home/gl/Projects/ford/BCM/Research/hscan_holdpcm_rkestop3.log"
LINE = re.compile(r"\((\d+\.\d+)\)\s+\S+\s+([0-9A-Fa-f]+)#([0-9A-Fa-f]*)")
rows = []
for ln in open(LOG):
    m = LINE.match(ln)
    if m:
        rows.append((float(m.group(1)), m.group(2).upper(), bytes.fromhex(m.group(3))))
t0 = rows[0][0]
tN = rows[-1][0]
print("frames=%d  dur=%.2fs" % (len(rows), tN - t0))

PCM = ("280", "090", "080", "0C0", "200", "2D8")
# last-seen per PCM id
last = {}
for t, c, d in rows:
    if c in PCM: last[c] = t - t0
print("\n=== last-seen PCM frames (power-off instant) ===")
for c in PCM:
    if c in last: print("  %s last @ t+%.3f" % (c, last[c]))
death = min(last.values()) if last else None

# 0x150 byte2 low-3 command timeline: every change + all cmd==6 occurrences
print("\n=== 0x150 byte2 low-3 (ImmoControlCmd_T1) change log ===")
prev = None
c6 = []
for t, c, d in rows:
    if c == "150" and len(d) >= 3:
        cmd = d[2] & 0x07
        if cmd == 6: c6.append((t - t0, d.hex()))
        if cmd != prev:
            print("  t+%.3f  cmd=%d  byte2=0x%02X  full=%s" % (t - t0, cmd, d[2], d.hex()))
            prev = cmd
print("  --> cmd==6 (SHUTDOWN) frames: %d" % len(c6))
for tt, h in c6[:12]:
    print("       t+%.3f  %s" % (tt, h))

# PwPck timeline
print("\n=== 0x280 PwPck (d4 & 0xF) change log ===")
prev = None
for t, c, d in rows:
    if c == "280" and len(d) >= 5:
        pw = d[4] & 0x0F
        if pw != prev:
            print("  t+%.3f  PwPck=%d  full=%s" % (t - t0, pw, d.hex()))
            prev = pw

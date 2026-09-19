import re
LOG = "/home/gl/Projects/ford/VBFlasher/hscan_holdpcm_rkestop.log"
LINE = re.compile(r"\((\d+\.\d+)\)\s+\S+\s+([0-9A-Fa-f]+)#([0-9A-Fa-f]*)")
rows = []
for ln in open(LOG):
    m = LINE.match(ln)
    if m:
        rows.append((float(m.group(1)), m.group(2).upper(), bytes.fromhex(m.group(3))))
t0 = rows[0][0]

# Ford HS 0x090: RPM is commonly Motorola bits; but we just want running vs zero.
# Print 0x090 payload once per 0.5s to watch the trend across the whole capture.
print("=== 0x090 payload every ~0.5s (watch for RPM collapse) ===")
nextt = 0.0
for t, c, d in rows:
    if c == "090" and (t - t0) >= nextt:
        # try d2:d3 and d4:d5 as candidate rpm fields
        v23 = (d[2] << 8 | d[3]) if len(d) >= 4 else 0
        v45 = (d[4] << 8 | d[5]) if len(d) >= 6 else 0
        print("  t+%.2f  %s   d2d3=0x%04X d4d5=0x%04X" % (t - t0, d.hex(), v23, v45))
        nextt += 0.5

# 0x080 d1 (power mode nibble) + 0x0C0 d0 across time - run state
print("\n=== 0x080 & 0x0C0 change log ===")
p80 = p0c0 = None
for t, c, d in rows:
    if c == "080" and len(d) >= 2 and d[:2] != p80:
        print("  t+%.2f 080 %s" % (t - t0, d.hex())); p80 = d[:2]
    if c == "0C0" and len(d) >= 1 and bytes([d[0]]) != p0c0:
        print("  t+%.2f 0C0 %s" % (t - t0, d.hex())); p0c0 = bytes([d[0]])

# What BCM frames do at the death instant t+35.5..35.7: look at 0x150 (crank), 0x17E (ign status)
print("\n=== 0x17E (Ignition_Status TX) + 0x150 around the kill ===")
for t, c, d in rows:
    rel = t - t0
    if c in ("17E", "150") and 15.0 < rel < 17.0:
        print("  t+%.3f %s %s" % (rel, c, d.hex()))
print("  ...")
for t, c, d in rows:
    rel = t - t0
    if c in ("17E", "150") and 35.0 < rel < 36.0:
        print("  t+%.3f %s %s" % (rel, c, d.hex()))

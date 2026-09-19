import re, collections
P="/home/gl/Projects/ford/BCM/Research/hscan_holdpcm_rkestop3.log"
LINE=re.compile(r"\((\d+\.\d+)\)\s+\S+\s+([0-9A-Fa-f]+)#([0-9A-Fa-f]*)")
rows=[]
for ln in open(P):
    m=LINE.match(ln)
    if m: rows.append((float(m.group(1)),m.group(2).upper(),bytes.fromhex(m.group(3))))
t0=rows[0][0]
# stop instant
tstop=None;prev=None
for t,c,d in rows:
    if c=="280" and len(d)>=5:
        pw=d[4]&0xF
        if prev==8 and pw==9: tstop=t-t0;break
        prev=pw
print("PwPck 8->9 @ t+%.3f"%tstop)
IGN=set(["010"])  # rolling counter, ignore
# For each ID, find its LAST value-change before tstop and whether it changed within 0.5s before
byid=collections.defaultdict(list)
for t,c,d in rows:
    rel=t-t0
    if rel<=tstop+0.02 and c not in IGN: byid[c].append((rel,d.hex()))
print("\n=== value changes within 0.5s before the stop (excl 0x010 counter) ===")
for c in sorted(byid):
    seq=byid[c]
    # last transition time
    trans=[]
    last=None
    for rel,h in seq:
        if h!=last: trans.append((rel,h)); last=h
    recent=[x for x in trans if x[0]>=tstop-0.5]
    if recent and len(trans)>=1 and recent[0][0]>=tstop-0.5:
        # only report if a transition happened in the last 0.5s
        if any(r>=tstop-0.5 for r,_ in recent):
            lastfew=[x for x in trans if x[0]>=tstop-0.5]
            if lastfew:
                print("  %s:"%c)
                for rel,h in lastfew[-6:]:
                    print("     t+%.3f %s"%(rel,h))
# explicit: 0x090, 0x0C0, 0x200, 0x280 around stop
print("\n=== key PCM frames t+%.2f..%.2f ==="%(tstop-0.3,tstop+0.3))
for t,c,d in rows:
    rel=t-t0
    if tstop-0.3<=rel<=tstop+0.3 and c in ("090","0C0","200","280","080"):
        print("  t+%.3f %s %s"%(rel,c,d.hex()))

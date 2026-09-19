import re, glob, collections
LOGS = {
 "rkestop":  "/home/gl/Projects/ford/VBFlasher/hscan_holdpcm_rkestop.log",
 "rkestop2": "/home/gl/Projects/ford/BCM/Research/hscan_holdpcm_rkestop2.log",
 "rkestop3": "/home/gl/Projects/ford/BCM/Research/hscan_holdpcm_rkestop3.log",
}
LINE = re.compile(r"\((\d+\.\d+)\)\s+\S+\s+([0-9A-Fa-f]+)#([0-9A-Fa-f]*)")

def load(p):
    rows=[]
    for ln in open(p):
        m=LINE.match(ln)
        if m: rows.append((float(m.group(1)), m.group(2).upper(), bytes.fromhex(m.group(3))))
    return rows

# CONTROL: does 0x150 cmd==6 EVER appear in any log?
print("=== CONTROL: 0x150 byte2 low-3 == 6 (SHUTDOWN) count per log ===")
import os
for name,p in list(LOGS.items()):
    if not os.path.exists(p): print("  %-9s MISSING %s"%(name,p)); continue
    rows=load(p); t0=rows[0][0]
    c6=[(t-t0,d.hex()) for t,c,d in rows if c=="150" and len(d)>=3 and (d[2]&7)==6]
    # also the distribution of cmd values seen on 0x150
    dist=collections.Counter((d[2]&7) for t,c,d in rows if c=="150" and len(d)>=3)
    print("  %-9s cmd6=%d   cmd-dist=%s" % (name, len(c6), dict(sorted(dist.items()))))
    for tt,h in c6[:5]: print("      cmd6 @t+%.3f %s"%(tt,h))

# For rkestop3: find the PwPck 8->9 instant, then what changed in the 400ms before it.
print("\n=== rkestop3: what changed just before PwPck 8->9 ===")
rows=load(LOGS["rkestop3"]); t0=rows[0][0]
tstop=None
prev=None
for t,c,d in rows:
    if c=="280" and len(d)>=5:
        pw=d[4]&0xF
        if prev==8 and pw==9: tstop=t-t0; break
        prev=pw
print("  PwPck 8->9 at t+%.3f"%tstop)
# last value of each ID before tstop, and its value change nearest before
W=1.0
win=[(t-t0,c,d) for t,c,d in rows if tstop-W <= (t-t0) <= tstop+0.05]
# find IDs whose payload changed within the window
byid=collections.defaultdict(list)
for tt,c,d in win: byid[c].append((tt,d.hex()))
print("  IDs changing value in [t+%.2f, stop]:"%(tstop-W))
for c in sorted(byid):
    vals=[h for _,h in byid[c]]
    uniq=[]
    for _,h in byid[c]:
        if not uniq or uniq[-1]!=h: uniq.append(h)
    if len(uniq)>1:
        # show only if it's not the 0x150 alive-toggle (already known) -- but show all
        print("    %s : %d changes"%(c,len(uniq)))
        for tt,h in byid[c]:
            pass
        # print the last 4 transitions with times
        last=None; shown=0
        for tt,h in byid[c]:
            if h!=last:
                print("        t+%.3f %s"%(tt,h)); last=h; shown+=1

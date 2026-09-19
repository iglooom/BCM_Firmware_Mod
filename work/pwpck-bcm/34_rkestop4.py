import re
P="/home/gl/Projects/ford/BCM/Research/hscan_holdpcm_rkestop4.log"
LINE=re.compile(r"\((\d+\.\d+)\)\s+\S+\s+([0-9A-Fa-f]+)#([0-9A-Fa-f]*)")
rows=[]
for ln in open(P):
    m=LINE.match(ln)
    if m: rows.append((float(m.group(1)),m.group(2).upper(),bytes.fromhex(m.group(3))))
t0=rows[0][0];tN=rows[-1][0]
print("frames=%d dur=%.2fs"%(len(rows),tN-t0))

# PwPck timeline
print("\n=== 0x280 PwPck (d4&0xF) ===")
prev=None
for t,c,d in rows:
    if c=="280" and len(d)>=5 and (d[4]&0xF)!=prev:
        print("  t+%.3f PwPck=%d %s"%(t-t0,d[4]&0xF,d.hex()));prev=d[4]&0xF

# 0x150 cmd census
import collections
dist=collections.Counter((d[2]&7) for t,c,d in rows if c=="150" and len(d)>=3)
print("\n0x150 cmd dist:",dict(sorted(dist.items())),"  cmd6=%d"%dist.get(6,0))

# PCM liveness: last-seen
PCM=("280","090","080","0C0","200")
last={c:0 for c in PCM}
for t,c,d in rows:
    if c in last: last[c]=t-t0
print("\nPCM last-seen:",{k:round(v,3) for k,v in last.items()})

# stop instant (PwPck leaves 8)
tstop=None;prev=None
for t,c,d in rows:
    if c=="280" and len(d)>=5:
        pw=d[4]&0xF
        if prev==8 and pw!=8: tstop=t-t0;break
        prev=pw
print("\nPwPck leaves 8 @ t+%s"%(round(tstop,3) if tstop else "NEVER (stayed 8!)"))

# 0x0C8 PwMdeExten: bits stable in run that flip after stop
c8=[(t-t0,d) for t,c,d in rows if c=="0C8" and len(d)==8]
if tstop:
    run=[d for rel,d in c8 if 2<rel<tstop-0.5]
    post=[d for rel,d in c8 if rel>tstop+0.5]
    def gb(d,i):return (d[i//8]>>(i%8))&1
    print("\n=== 0x0C8 bits stable in run, flip after stop ===")
    for i in range(64):
        rv=set(gb(d,i) for d in run)
        pv=set(gb(d,i) for d in post)
        if len(rv)==1 and len(pv)==1 and rv!=pv:
            print("  byte%d bit%d: %d->%d"%(i//8,i%8,rv.pop(),pv.pop()))
    # show 0x0C8 around stop
    print("\n=== 0x0C8 frames around stop ===")
    for rel,d in c8:
        if tstop-0.3<rel<tstop+0.3: print("  t+%.3f %s"%(rel,d.hex()))
else:
    print("\n=== engine did NOT leave PwPck 8 -- 0x0C8 sample ===")
    for rel,d in c8[::200]: print("  t+%.3f %s"%(rel,d.hex()))

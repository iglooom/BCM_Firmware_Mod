import re
P="/home/gl/Projects/ford/BCM/Research/hscan_holdpcm_rkestop3.log"
LINE=re.compile(r"\((\d+\.\d+)\)\s+\S+\s+([0-9A-Fa-f]+)#([0-9A-Fa-f]*)")
rows=[]
for ln in open(P):
    m=LINE.match(ln)
    if m: rows.append((float(m.group(1)),m.group(2).upper(),bytes.fromhex(m.group(3))))
t0=rows[0][0]
c8=[(t-t0,d) for t,c,d in rows if c=="0C8" and len(d)==8]
# stop instant from PwPck 8->9
tstop=None;prev=None
for t,c,d in rows:
    if c=="280" and len(d)>=5:
        pw=d[4]&0xF
        if prev==8 and pw==9: tstop=t-t0;break
        prev=pw
run=[d for rel,d in c8 if 2.0<rel<tstop-0.5]     # stable running window
post=[d for rel,d in c8 if rel>tstop+0.5]          # after stop
print("running frames=%d  post frames=%d  stop@t+%.3f"%(len(run),len(post),tstop))

# per-bit: is it CONSTANT across all running frames? value in run, value in post
def getbit(d,i): return (d[i//8]>>(i%8))&1
stable_run=[]
for i in range(64):
    vals=set(getbit(d,i) for d in run)
    if len(vals)==1:
        rv=vals.pop()
        pvals=set(getbit(d,i) for d in post)
        pv=pvals.pop() if len(pvals)==1 else '~'
        if pv!='~' and pv!=rv:
            stable_run.append((i,rv,pv))
print("\n=== bits STABLE in running that FLIP after stop (byte.bit: run->post) ===")
for i,rv,pv in stable_run:
    print("  byte%d bit%d : %d -> %d"%(i//8,i%8,rv,pv))

from collections import defaultdict
byb=defaultdict(list)
for i,rv,pv in stable_run: byb[i//8].append((i%8,rv,pv))
print("\n=== candidate fields per byte (LSB numbering) ===")
for b in sorted(byb):
    bits=sorted(byb[b])
    runval=sum(rv<<pos for pos,rv,pv in bits)
    postval=sum(pv<<pos for pos,rv,pv in bits)
    lo=min(pos for pos,_,_ in bits); hi=max(pos for pos,_,_ in bits)
    mask=0
    for pos,_,_ in bits: mask|=1<<pos
    print("  byte%d bits%d..%d mask0x%02X : run(field)=%d post=%d"%(b,lo,hi,mask,runval>>lo,postval>>lo))
    print("       (force Running_Running_2=7: byte%d = (byte%d & ~0x%02X) | ((7<<%d)&0x%02X))"%(b,b,mask,lo,mask))

"""sumup.py IN.jsonl OUT_PREFIX : counts by status, compiler failures, crossings."""
import gasgrow,json,glob,collections,statistics as S,sys
L={j['id']:j for j in gasgrow.read(sys.argv[1])}; R=[json.loads(l) for f in sorted(glob.glob(sys.argv[2]+'.[0-9]*')) for l in open(f)]
key=lambda r:(L[r['id']].get('src',''),L[r['id']].get('label',''))
c=collections.Counter(key(r)+(r['status'],) for r in R); print('rows in',len(L),'rows out',len(R)); [print(*k,v) for k,v in sorted(c.items(),key=str)]
for r in R:
    if r['status'] in('NOCOMPILE','ERROR','TIMEOUT'): print(r['id'],r['status'],str(r.get('err'))[:200])
def med(x): x=sorted(x); return (len(x),int(S.median(x)),x[0],x[-1]) if x else None
for k in sorted({key(r) for r in R},key=str):
    g=[r for r in R if key(r)==k and r['status']=='GROWS']
    if not g: continue
    e=[r['passes']['era']['cross'].get('era_limit') for r in g]; e=[x for x in e if x]; print(k,'strangers to pass the era limit (rows, median, min, max)',med([x['n'] for x in e]),'seen in the run',sum(x['how']=='run' for x in e))
    for m in('tx_cap','old_30M','block_now'):
        e=[r['passes'].get('now',{}).get('cross',{}).get(m) for r in g]; e=[x for x in e if x]; print('   today',m,med([x['n'] for x in e]),'seen',sum(x['how']=='run' for x in e))
g=[r for r in R if 'era_from' in r]; print('limit of its time taken from the pragma only:',sum(not r['era_known'] for r in g),'of',len(g),'| chain not given, treated as Ethereum:',sum(not r['chain_known'] for r in g))

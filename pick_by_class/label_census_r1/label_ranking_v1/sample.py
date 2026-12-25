exec(open('/home/user/w/page3.py').read())
import glob
sp=importlib.util.spec_from_file_location('cen_reg',W+'cen2.py');REG=importlib.util.module_from_spec(sp);sp.loader.exec_module(REG)
NAME=dict(C1='TxOriginAuth',C2='DelegatecallUntrusted',C3='UnprotectedSelfdestruct',C6='LockedEther',C7='SigReplay',C8='ArbitrarySend')
def sfn(raw,cl):
    L=raw.split('\n');o=[]
    for q in REG.scan(raw)[1]:
        if cl not in q[0]: continue
        s=q[1];k=s+len(q[4]);t='\n'.join(L[raw.count('\n',0,s):raw.count('\n',0,k)+1])
        m=re.match(r'(function|modifier)\s*([A-Za-z_$][\w$]*)?|(\w+)',q[4]);o.append((canon(t),(m[2] or '') if m[1] else m[3],raw[s:k]))
    return o
cl=collections.defaultdict(lambda:collections.defaultdict(list))
for l in gzip.open(W+'cand_keys.jsonl.gz','rt'):
    j=json.loads(l)
    if j['pattern_id'] in NAME: cl[j['pattern_id']][j['cluster']].append(j)
pick=[];r=random.Random(20261240)
for c in NAME:
    o=sorted(cl[c]);r.shuffle(o)
    for x in o[:90]: j=r.choice(sorted(cl[c][x],key=lambda z:z['canon_sha256']));pick.append((c,x,j['canon_sha256'],r.choice(j['addr'])))
import pyarrow.parquet as pq,pyarrow.compute as pc,pyarrow as pa
need={p[3].split(':0x')[1] for p in pick if p[3].startswith('disl')};dis={}
def rd(p):
    o=[]
    for b in pq.ParquetFile(p).iter_batches(4000,columns=['contract_address','source_code','contract_name']):
        for x in b.to_pylist():
            a=(x['contract_address'] or '').lower().replace('0x','')
            if a in need: o.append((a,x['contract_name'],x['source_code'] or ''))
    return o
from multiprocessing import Pool
with Pool(3) as P0:
    for L in P0.imap(rd,sorted(glob.glob(W+'disl/*.parquet'))):
        for a,n,s in L: dis.setdefault(a,[]).append((n,s))
ethn={p.split('/')[-1][:40].lower():p.split('/')[-1][41:-4] for p in open(W+'census_eth.txt').read().split()}
out=[]
for c,x,cn,ad in pick:
    s,a=ad.split(':0x');L=dis.get(a,[]) if s=='disl' else [(ethn.get(a),open(W+'ceth/'+a+'.sol',encoding='utf-8',errors='surrogateescape').read())]
    g=next(((nm,C.flat(raw),m,t) for nm,raw in L for h,m,t in sfn(C.flat(raw),c) if h==cn),None)
    out.append((c,x,cn,ad)+(g or (None,)*4))
pickle.dump(out,open(W+'rk/pool.pkl','wb'));print({c:len(cl[c]) for c in NAME},collections.Counter((o[0],o[4] is None) for o in out))

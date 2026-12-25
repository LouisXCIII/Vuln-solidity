exec(open('/home/user/w/r2.py').read().split('# ---- known items')[0])
import importlib;wr2=importlib.import_module('wr2')
exec('def guard'+open(W+'r2.py').read().split('def guard')[1].split('for i,(a,raw')[0].replace("GUARD+raw","GD()+raw"))
def GD(): return ' require(msg.sender == address(%s)%s); '%(gaddr,gmsg)
def jac(a,b): return len(a&b)/max(1,len(a|b))
D,shK=pickle.load(open(OUT+'known1.pkl','rb'));log=collections.Counter()
rnd=random.Random(20261226)
S='/home/user/jiashuo-zhang/crysol/Dataset/SourceCode/'
C0=[json.loads(l) for l in gzip.open('/mnt/project-files/label_candidates_v1/ngau_nhien_yeu_ung_vien.jsonl.gz','rt')];rnd.shuffle(C0)
n=0
for r in C0:
    if n==26: break
    fn=r['function'];s=X.sh(X.toks(fn))
    if any(jac(s,z)>=.5 for z in shK): log['same cluster']+=1;continue
    raw=wr2.load(S+r['file']);gaddr='0x'+hashlib.sha256(r['file'].encode()).hexdigest()[:40]
    gaddr=rnd.choice(['0x5B38Da6a701c568545dCfcB03FcB875f56beddC4','0xAb8483F64d9C6d1EcF9b849Ae677dD3315835cb2','0x4B20993Bc481177ec7E8f571ceCaE8A9e22C02db'])
    gmsg=rnd.choice(['',', "not operator"',', "forbidden"'])
    g=guard(raw);nm=wr2.nm(fn) or ''
    cs=[t for c,m,t in src_fn(g) if m==nm]
    if len(cs)!=1: log['guarded fn not unique']+=1;continue
    p=pg(g,nm,cs[0],os.path.splitext(r['file'])[0][41:])
    if p['missing']: log['incomplete']+=1;continue
    if 'require(msg.sender == address(0x' not in p['code']+p['context']: log['guard not on page']+=1;continue
    shK.append(s);n+=1;D.append(dict(id='kg_%s'%r['file'][:10],**{'class':'BadRandomness'},code=p['code'],context=p['context'],truth='SAFE',source='by construction: only one fixed address can call any state-changing function'))
print('guard',n,log)
# raw readers + sample come from the A1 pool: file text by address
T,out=pickle.load(open(W+'g1.pkl','rb'))
cl=collections.defaultdict(list)
for l in gzip.open(W+'cand_keys.jsonl.gz','rt'):
    j=json.loads(l)
    if j['pattern_id']=='A1': cl[j['cluster']].append(j)
print('A1 clusters',len(cl))
Sh=pickle.load(open(W+'g2.pkl','rb'));ix={c:i for i,c in enumerate(Sh[2])}
order=sorted(cl);random.Random(20261225).shuffle(order);r3=random.Random(20261225)
pick=[]
for c in order:
    j=r3.choice(sorted(cl[c],key=lambda z:z['canon_sha256']));pick.append((c,j['canon_sha256'],r3.choice(j['addr'])))
need={p[2].split(':0x')[1] for p in pick if p[2].startswith('disl')}
dis={}
for p in sorted(glob.glob(W+'disl/*.parquet')):
    for b in pq.ParquetFile(p).iter_batches(4000,columns=['contract_address','source_code','contract_name']):
        for r in b.to_pylist():
            a=(r['contract_address'] or '').lower().replace('0x','')
            if a in need: dis.setdefault(a,[]).append((r['contract_name'],r['source_code'] or ''))
ethn={p.split('/')[-1][:40].lower():p.split('/')[-1][41:-4] for p in open(W+'census_eth.txt').read().split()}
def get(ad,cn):
    s,a=ad.split(':0x');L=dis.get(a,[]) if s=='disl' else [(ethn.get(a),open(W+'ceth/'+a+'.sol',encoding='utf-8',errors='surrogateescape').read())]
    for nm,raw in L:
        raw=C.flat(raw)
        for c,m,t in src_fn(raw):
            if c==cn: return nm,raw,m,t
READ=re.compile(r'^\{\s*(?:return\s+|\w+\s*=\s*)(?:uint256\s*\(\s*)?(?:block\.)?(?:blockhash\s*\(\s*(?:\w+|block\.number(?:\s*-\s*1)?)\s*\)|difficulty|prevrandao)\s*\)?\s*;\s*\}$')
rd=[];used=set();rs=[]
for c,cn,ad in pick:
    if len(rd)==15: break
    t=T[ix[cn]]
    if 'return' not in t and '=' not in t or len(t)>400: continue
    g=get(ad,cn)
    if not g: continue
    nm,raw,m,fn=g;b=C.blank(fn)
    if not READ.match(re.sub(r'\s+',' ',b[b.index('{'):])): continue
    if not m or len(re.findall(r'\b%s\b'%re.escape(m),C.blank(raw)))!=1: continue
    p=pg(raw,m,fn,nm)
    if p['missing']: continue
    rd.append(dict(id='kr_%s'%cn[:10],**{'class':'BadRandomness'},code=p['code'],context=p['context'],truth='SAFE',source='by syntax: body only reads one raw chain attribute, name used nowhere else'));used.add(c);rs.append(X.sh(X.toks(fn)))
D+=rd;print('readers',len(rd))
K=[json.loads(l) for l in open('/mnt/project-files/v2.4/grading_context/known_samples.jsonl')]
TS=[k for k in K if k['class']=='Timestamp'];sa=[k for k in TS if k['truth']=='SAFE'];vu=[k for k in TS if k['truth']=='VULN'];rnd.shuffle(sa);rnd.shuffle(vu)
need=63-sum(d['truth']=='SAFE' for d in D);D+=[{k:x[k] for k in('id','class','code','context','truth','source')} for x in sa[:need]+vu[:10]]
print(collections.Counter((d['class'],d['truth']) for d in D))
A50=[];sk=collections.Counter();keyrows=[]
for c,cn,ad in pick:
    if len(A50)==50: break
    if c in used: sk['cluster of a known item']+=1;continue
    s=Sh[0][ix[cn]]
    if any(jac(s,z)>=.5 for z in shK+rs): sk['near a known item']+=1;continue
    g=get(ad,cn)
    if not g: sk['source not found again']+=1;continue
    nm,raw,m,fn=g
    try: p=pg(raw,m,fn,nm)
    except Exception as e: sk['page error '+type(e).__name__]+=1;continue
    if p['missing']: sk['incomplete: '+re.sub(r' \S+$','',p['missing'][0])[:30]]+=1;continue
    i='c4_%02d'%(len(A50)+1);A50.append(dict(id=i,**{'class':'BadRandomness'},code=p['code'],context=p['context']));keyrows.append(dict(id=i,cluster=c,canon_sha256=cn,addr=ad,function=m,contract=nm))
print('sample',len(A50),'skipped',dict(sk))
w=lambda f,R:open(OUT+f,'w').write(''.join(json.dumps(x)+'\n' for x in R))
w('alerts.jsonl',A50);w('decoys.jsonl',D);w('sample_key.jsonl',keyrows);json.dump(dict(sk),open(OUT+'skipped.json','w'))
print('chars',sum(len(x['code'])+len(x['context']) for x in A50+D),max(len(x['context']) for x in A50+D))

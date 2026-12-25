exec(open('/home/user/w/pchk.py').read())
import glob,pyarrow.parquet as pq
src=open(W+'r2b.py').read()
a=src.index("T,out=pickle.load");b=src.index("READ=re.compile");exec(src[a:b])
def jac(a,b): return len(a&b)/max(1,len(a|b))
shK=pickle.load(open(OUT+'known1.pkl','rb'))[1]
C0=[json.loads(l) for l in gzip.open('/mnt/project-files/label_candidates_v1/ngau_nhien_yeu_ung_vien.jsonl.gz','rt')]
ids=[json.loads(l)['id'][3:] for f in(OUT+'decoys.jsonl',W+'r2b/decoys.jsonl') for l in open(f)]
shK+=[X.sh(X.toks(r['function'])) for r in C0 if r['file'][:10] in ids]+[X.sh(X.toks(f)) for f in json.load(open(W+'r2b/newfn.json'))]
canr={json.loads(l)['id'][3:] for l in open(OUT+'decoys.jsonl') if json.loads(l)['id'][:3]=='kr_'}
rs=[Sh[0][ix[c]] for c in ix if c[:10] in canr];usedc={c for c in cl if any(j['canon_sha256'][:10] in canr for j in cl[c])}
S1=[json.loads(l)['cluster'] for l in open(OUT+'sample_key.jsonl')];last=max(i for i,p in enumerate(pick) if p[0] in S1);print('attempt 1 ended at cluster',last+1)
A50=[];sk=collections.Counter();K=[]
for c,cn,ad in pick[last+1:]:
    if len(A50)==50: break
    if c in usedc: sk['cluster of a known item']+=1;continue
    s=Sh[0][ix[cn]]
    if any(jac(s,z)>=.5 for z in shK+rs): sk['near a known item']+=1;continue
    g=get(ad,cn)
    if not g: sk['source not found again']+=1;continue
    nm,raw,m,fn=g
    try: p=pg(raw,m,fn,nm)
    except Exception as e: sk['page error '+type(e).__name__]+=1;continue
    if p['missing']: sk['page incomplete']+=1;continue
    w=P(raw,nm,fn,m,p)
    if w: sk['rule P: '+w]+=1;continue
    i='d4_%02d'%(len(A50)+1);A50.append(dict(id=i,**{'class':'BadRandomness'},code=p['code'],context=p['context']));K.append(dict(id=i,cluster=c,canon_sha256=cn,addr=ad,function=m,contract=nm))
print(len(A50),dict(sk))
w=lambda f,R:open(W+'r2b/'+f,'w').write(''.join(json.dumps(x)+'\n' for x in R))
w('alerts.jsonl',A50);w('sample_key.jsonl',K);json.dump(dict(sk),open(W+'r2b/skipped.json','w'))

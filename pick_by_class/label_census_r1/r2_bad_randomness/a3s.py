exec(open('/home/user/w/page3.py').read())
Sh=pickle.load(open(W+'g2.pkl','rb'));ix={c:i for i,c in enumerate(Sh[2])}
def jac(a,b): return len(a&b)/max(1,len(a|b))
shK=pickle.load(open(OUT+'known1.pkl','rb'))[1]
C0=[json.loads(l) for l in gzip.open('/mnt/project-files/label_candidates_v1/ngau_nhien_yeu_ung_vien.jsonl.gz','rt')]
DD=[json.loads(l) for f in(OUT+'decoys.jsonl',W+'r2b/decoys.jsonl') for l in open(f)];ids={d['id'][3:] for d in DD}
shK+=[X.sh(X.toks(r['function'])) for r in C0 if r['file'][:10] in ids]+[X.sh(X.toks(f)) for f in json.load(open(W+'r2b/newfn.json'))]
rs=[Sh[0][ix[r[2]]] for r in pickle.load(open(W+'poolkr.pkl','rb'))]
pool=pickle.load(open(W+'pool3.pkl','rb'));done={json.loads(l)['cluster'] for l in open(W+'r2b/sample_key.jsonl')};last=max(r[0] for r in pool if r[1] in done);print('starts after position',last+1)
A50=[];K=[];sk=collections.Counter()
for i,c,cn,ad,nm,raw,m,fn in pool:
    if i<=last: continue
    if len(A50)==50: end=i;break
    s=Sh[0][ix[cn]]
    if any(jac(s,z)>=.5 for z in shK+rs): sk['near a known item']+=1;continue
    try: p=pg(raw,m,fn,nm)
    except Exception as e: sk['page error']+=1;continue
    if p['missing']: sk['page incomplete']+=1;continue
    w=P(raw,nm,fn,m,p)
    if w: sk['rule P: '+w]+=1;continue
    ct=deployed(raw,nm,fn);w=gate3(raw,ct,m,fn)
    if w.startswith('result stored'): w=''
    if w: sk[w]+=1;continue
    e=ext(raw,ct,m,fn,p)
    if not e: sk['ext']+=1;continue
    if len(e['context'])>60000: sk['page too long']+=1;continue
    q='e4_%02d'%(len(A50)+1);A50.append(dict(id=q,**{'class':'BadRandomness'},code=e['code'],context=e['context']));K.append(dict(id=q,cluster=c,canon_sha256=cn,addr=ad,function=m,contract=nm))
print(len(A50),'stopped at',i,dict(sk),max(len(a['context']) for a in A50))
w=lambda f,R:open(W+'r2c/'+f,'w').write(''.join(json.dumps(x)+'\n' for x in R))
w('alerts.jsonl',A50);w('sample_key.jsonl',K);json.dump(dict(sk),open(W+'r2c/skipped.json','w'))

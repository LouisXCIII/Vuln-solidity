exec(open('/home/user/w/r2.py').read().split('# ---- known items')[0].replace("import pyarrow.parquet as pq,glob,hashlib","import hashlib"))
import importlib;wr2=importlib.import_module('wr2')
S='/home/user/jiashuo-zhang/crysol/Dataset/SourceCode/'
from flat import flat
def ents(raw,ct,fn,nm): # external or public, state-changing functions of the deployed contract that reach nm, by name
    U=CP.units(flat(raw));line=[]
    def go(n):
        if n in U and n not in line: line.append(n);[go(b) for b in U[n]['bases']]
    go(ct);f=[]
    for n in line+[k for k in U if U[k]['kind']=='library']:
        for a,b in U[n]['mem']:
            h=CP.HEAD.match(a)
            if h and '{' in a and h[1]!='constructor': f.append((h[2] or h[1],a,n))
    seen={nm};q=[nm];e=set()
    while q:
        x=q.pop()
        for n,a,u in f:
            H,_,B=a.partition('{')
            if n==x or (n not in seen and re.search(r'\b%s\b'%re.escape(x),H.split(')',1)[-1]+' '+B)):
                if n not in seen: seen.add(n);q.append(n)
                if a.startswith('function') and not re.search(r'\b(internal|private|view|pure|constant)\b',H) and u in line: e.add(n)
    return sorted(e)
if __name__=='__main__':
    shut={json.loads(l)['id'] for l in open(OUT+'decoys.jsonl')}
    C0=[json.loads(l) for l in gzip.open('/mnt/project-files/label_candidates_v1/ngau_nhien_yeu_ung_vien.jsonl.gz','rt')]
    old=[];new=[]
    fl={f[:40].lower():f for f in os.listdir(S)}
    for i in sorted(shut):
        if not i.startswith('kv_'): continue
        f=next(f for a,f in fl.items() if a.startswith(i[3:]));c=wr2.run(S+f);old.append((i,f,c[0][2]))
    random.Random(20261227).shuffle(C0)
    kgs={i[3:] for i in shut if i.startswith('kg_')}
    kvs={i[3:].lower() for i in shut if i.startswith('kv_')}
    sh=[X.sh(X.toks(f)) for _,_,f in old]+[X.sh(X.toks(r['function'])) for r in C0 if r['file'][:10] in kgs]
    for r in C0:
        if r['file'][:10] in kgs or r['file'][:10].lower() in kvs: continue
        s=X.sh(X.toks(r['function']))
        if any(len(s&z)/max(1,len(s|z))>=.5 for z in sh): continue
        sh.append(s);new.append(('kx_'+r['file'][:10],r['file'],r['function']))
    for nm,L in(('old',old),('new',new)):
        with open('/home/user/w/prove/%s.jsonl'%nm,'w') as o:
            for i,f,fn in L:
                raw=wr2.load(S+f);n=wr2.nm(fn) or '';ct=os.path.splitext(f)[0][41:];U=CP.units(flat(raw))
                if ct not in U: ct=owner_of(raw,fn)
                # exact text as it stands in the flattened source
                sq=CP.squeeze(fn);tx=next((b for u in U for a,b in U[u]['mem'] if CP.squeeze(b)==sq),None)
                o.write(json.dumps(dict(id=i,file=f,src=raw,fn=tx or fn,orig=fn,name=n,contract=ct,entries=ents(raw,ct,fn,n) if ct else []))+'\n')
        print(nm,len(L))

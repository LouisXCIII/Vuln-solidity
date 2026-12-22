"""Split real pre-2025 incidents by family, before any victim source is read or any rule is run."""
import json,re,hashlib,subprocess,os,collections
S='real-attacks-v1-20261222'
d=json.load(open('pre2025.json')); by={i['record_id']:i for i in d['inc']}
tr=json.load(open('/mnt/project-files/rules_v14_incidents/incident_split.json'))
n=lambda s:re.sub(r'[^a-z0-9]','',re.split(r' - ',s)[0].lower())
trdev={n(x) for k in('dev','shape_only') for x in tr[k]}; trheld={n(x) for x in tr['held_back']}
ctuac=set('00 01 02 05 0e 10 13 15 1a 21 22 28 39 3c 3d 41 42 44 4b 4e 4f 52 59 62 6c 70 72 73 75 78 80 89 8a 8d 93 96 a1 aa b0 b1 b5 ba bf c2 c3 c4 c8 cc d0 dd e0 e2 e5 e8 ec f7 f9 fa fb fe'.split())
sb=set(re.findall(r'0x[0-9a-f]{40}',open('zen/x/vuln-dataset-v3.3/data/contract_snippets.jsonl').read().lower()))
rows=[]
for v in d['vc']:
    if v['source_status']!='found_in_mirror': continue
    i=by[v['incident_id']]
    for f in v['files']:
        ch=v['mirror_repo'].rsplit('-',1)[1]
        out='victim/%s_%s'%(ch,v['address']); os.makedirs(out,exist_ok=True); p=out+'/'+os.path.basename(f['mirror_path'])
        rows.append(dict(id=v['incident_id'],date=i['incident_date'],name=i['project_name'],desc=i['description'],loss=i['loss_text'],ext_class=i['vuln_class'],chain=ch,address=v['address'],file=p,mirror=f['mirror_path'],commit=v['mirror_commit'],sha=f['sha256'],pragma=f['pragma'],lines=f['lines'],proxy=v['is_proxy_source'],poc=i['poc_path'],urls=i['analysis_urls'],in_smartbugs=v['address'] in sb))
import concurrent.futures as cf
def get(r):
    if os.path.exists(r['file']) and hashlib.sha256(open(r['file'],'rb').read()).hexdigest()==r['sha']: return 1
    b=subprocess.run(['git','-C','mir/'+r['chain'],'show',r['commit']+':'+r['mirror']],capture_output=True).stdout
    if hashlib.sha256(b).hexdigest()!=r['sha']: return 0
    open(r['file'],'wb').write(b); return 1
with cf.ThreadPoolExecutor(8) as ex: ok=list(ex.map(get,rows))
print('files',len(rows),'ok',sum(ok)); rows=[r for r,o in zip(rows,ok) if o]
# families: same incident, same project name, same address, or near-duplicate code (5-token shingles, containment >=.6)
W=lambda t:re.findall(r'\w+|[^\w\s]',re.sub(r'/\*[\s\S]*?\*/|//[^\n]*','',t))
def fns(t):
    s=set()
    for m in re.finditer(r'\b(?:function\b|constructor\b|modifier\b)',t):
        k=t.find('{',m.start()); q=t.find(';',m.start())
        if k<0 or 0<=q<k: continue
        dep=0
        for j in range(k,len(t)):
            dep+=(t[j]=='{')-(t[j]=='}')
            if dep==0: break
        w=W(t[m.start():j+1])
        if len(w)>40: s.add(hashlib.md5(' '.join(w).encode()).hexdigest())
    return s
for r in rows: r['_f']=fns(open(r['file'],errors='replace').read())
df=collections.Counter(h for r in rows for h in r['_f']); 
par={}
def fd(x):
    par.setdefault(x,x)
    while par[x]!=x: x=par[x]
    return x
def un(a,b): par[fd(a)]=fd(b)
for r in rows: un('I'+r['id'],'N'+n(r['name'])); un('I'+r['id'],'A'+r['address'])
for a in range(len(rows)):
    for b in range(a):
        A,B=rows[a],rows[b]
        i={h for h in A['_f']&B['_f'] if df[h]<=6}
        if A['_f'] and B['_f'] and len(i)>=3 and len(i)/min(len(A['_f']),len(B['_f']))>=.5: un('I'+A['id'],'I'+B['id'])
fam=collections.defaultdict(list)
for r in rows: fam[fd('I'+r['id'])].append(r)
res=[]
for k,rs in fam.items():
    names={n(r['name']) for r in rs}
    folder={r['address'][2:4] for r in rs if r['chain']=='ethereum'}
    why=None
    if any(r['in_smartbugs'] for r in rs): sp,why='excluded','SmartBugs Curated'
    elif names&trdev: sp,why='dev','read by Timestamp/Reentrancy thread'
    elif names&trheld: sp,why='held','held back by Timestamp/Reentrancy thread'
    elif folder&ctuac: sp,why='dev','folder read by CallToUnknown/AccessControl thread'
    else: sp=('dev','held')[int(hashlib.sha256((S+min(r['id'] for r in rs)).encode()).hexdigest(),16)%2]; why='hash'
    f='F'+hashlib.md5(min(r['id'] for r in rs).encode()).hexdigest()[:6]
    for r in rs: r.pop('_f'); r.update(family=f,split=sp,split_why=why); res.append(r)
res.sort(key=lambda r:(r['split'],r['date'],r['id'])); json.dump(res,open('ra/split.json','w'),indent=0)
C=collections.Counter
for s in('dev','held','excluded'):
    x=[r for r in res if r['split']==s]; print(s,'files',len(x),'incidents',len({r['id'] for r in x}),'families',len({r['family'] for r in x}),C({r['id']:r['split_why'] for r in x}.values()),C({r['id']:r['ext_class'] for r in x}.values()).most_common())

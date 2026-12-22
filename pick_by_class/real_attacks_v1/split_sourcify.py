"""Extend the split with victims whose verified source is on Sourcify. Run before anyone reads that source or runs a rule on it.
A new incident linked to an existing family keeps that family's side; the other rules are those of split.py."""
import json,re,hashlib,collections,os
S='real-attacks-v1-20261222'
d=json.load(open('pre2025.json')); by={i['record_id']:i for i in d['inc']}
X=json.load(open('ra/srcfy_index.json')); old=json.load(open('ra/split.json'))
tr=json.load(open('/mnt/project-files/rules_v14_incidents/incident_split.json'))
n=lambda s:re.sub(r'[^a-z0-9]','',re.split(r' - ',s)[0].lower())
trdev={n(x) for k in('dev','shape_only') for x in tr[k]}; trheld={n(x) for x in tr['held_back']}
sb=set(re.findall(r'0x[0-9a-f]{40}',open('zen/x/vuln-dataset-v3.3/data/contract_snippets.jsonl').read().lower()))
def strip(t): return re.sub(r'/\*[\s\S]*?\*/|//[^\n]*','',t)
def fns(t):
    t=strip(t); s=set()
    for m in re.finditer(r'\b(?:function|constructor|modifier)\b',t):
        k=t.find('{',m.start()); q=t.find(';',m.start())
        if k<0 or 0<=q<k: continue
        dep=0
        for x in re.finditer(r'[{}]',t[k:]):
            dep+=1 if x.group()=='{' else -1
            if dep==0: break
        w=re.findall(r'\w+|[^\w\s]',t[m.start():k+x.end()])
        if len(w)>40: s.add(hashlib.md5(' '.join(w).encode()).hexdigest())
    return s
LIB=re.compile(r'openzeppelin|solmate|solady|node_modules|forge-std',re.I)
def load(c,a):
    p='srcfy/%d_%s.json'%(c,a)
    j=json.load(open(p)) if os.path.exists(p) else {}
    return j
impl=collections.defaultdict(list)
for k,p in X['impl']: impl[tuple(p)].append(tuple(k))
rows=[]; libf=set()                                 # functions seen under a library path anywhere: never evidence of kinship
for i,ks in X['new'].items():
    for k in map(tuple,ks):
        for role,a in [('victim',k)]+[('implementation',z) for z in impl[k]]:
            j=load(*a)
            if not j.get('sources'): continue
            src={p:s['content'] for p,s in j['sources'].items()}
            f=set().union(*[fns(s) for p,s in src.items() if not LIB.search(p)])
            for p,t in src.items():
                if LIB.search(p): libf|=fns(t)
            c=j['compilation']
            rows.append(dict(id=i,date=by[i]['incident_date'],name=by[i]['project_name'],chain_id=a[0],address=a[1],role=role,match=j.get('match'),
              files=len(src),compiler=c['compilerVersion'],language=c['language'],contract=c['fullyQualifiedName'],
              sha=hashlib.sha256(json.dumps(src,sort_keys=True).encode()).hexdigest(),poc=by[i]['poc_path'],in_smartbugs=a[1] in sb,_f=f))
par={}
def fd(x):
    par.setdefault(x,x)
    while par[x]!=x: x=par[x]
    return x
def un(a,b): par[fd(a)]=fd(b)
F=collections.defaultdict(list)                       # function sets per unit; old files too
for q,r in enumerate(rows): F[('new',q)]=r['_f']; un('I'+r['id'],'N'+n(r['name'])); un('I'+r['id'],'A'+r['address'])
for q,r in enumerate(old):
    F[('old',q)]=fns(open(r['file'],errors='replace').read()); un('I'+r['id'],'N'+n(r['name'])); un('I'+r['id'],'A'+r['address']); un('I'+r['id'],'F'+r['family'])
iid=lambda u:(rows if u[0]=='new' else old)[u[1]]['id']
where=collections.defaultdict(set)
for u,s in F.items():
    for h in s: where[h].add(iid(u))
MAX=20                                                # a function in more incidents than this is boilerplate
G={u:{h for h in s if len(where[h])<=MAX and h not in libf} for u,s in F.items()}
inv=collections.defaultdict(list)
for u,s in G.items():
    for h in s: inv[h].append(u)
sh=collections.Counter()
for h,us in inv.items():
    for a in range(len(us)):
        for b in range(a): sh[us[b],us[a]]+=1
for (a,b),c in sh.items():
    if 'new' in(a[0],b[0]) and c>=3 and c/min(len(G[a]),len(G[b]))>=.5: un('I'+iid(a),'I'+iid(b))
if os.environ.get('WHY'):
    big=collections.Counter(fd('I'+r['id']) for r in rows).most_common(2)
    for k,_ in big:
        e=[(c,len(G[a]),len(G[b]),iid(a),iid(b)) for (a,b),c in sh.items() if c>=3 and c/min(len(G[a]),len(G[b]))>=.5 and fd('I'+iid(a))==k and iid(a)!=iid(b)]
        print(k,len(e)); [print('  ',x) for x in sorted(e)[:14]]
side=collections.defaultdict(set)
for r in old: side[fd('I'+r['id'])].add((r['split'],r['family']))
fam=collections.defaultdict(list)
for r in rows: fam[fd('I'+r['id'])].append(r)
res=[]
for k,rs in fam.items():
    names={n(r['name']) for r in rs}; o={s for s,_ in side[k]}; first=min(r['id'] for r in rs); f='F'+hashlib.md5(first.encode()).hexdigest()[:6]
    if any(r['in_smartbugs'] for r in rs): sp,why='excluded','SmartBugs Curated'
    elif 'dev' in o and 'held' in o or 'dev' in o and names&trheld: sp,why='excluded','linked to both sides'
    elif names&trdev and names&trheld: sp,why='excluded','linked to both sides'
    elif o: sp,why=o.pop(),'same family as an incident already split'; f=min(x for _,x in side[k])
    elif names&trdev: sp,why='dev','read by Timestamp/Reentrancy thread'
    elif names&trheld: sp,why='held','held back by Timestamp/Reentrancy thread'
    else: sp=('dev','held')[int(hashlib.sha256((S+first).encode()).hexdigest(),16)%2]; why='hash'
    for r in rs: r.pop('_f'); r.update(family=f,split=sp,split_why=why); res.append(r)
res.sort(key=lambda r:(r['split'],r['date'],r['id'],r['address'])); assert all(r['date']<'2025' for r in res)
open('ra/split_sourcify.jsonl','w').write(''.join(json.dumps(r)+'\n' for r in res))
C=collections.Counter
for s in('dev','held','excluded'):
    x=[r for r in res if r['split']==s]; print(s,'contracts',len(x),'incidents',len({r['id'] for r in x}),'families',len({r['family'] for r in x}),dict(C({r['id']:r['split_why'] for r in x}.values())),C({r['id']:by[r['id']]['vuln_class'] for r in x}.values()).most_common(9))
print('largest families',C({r['id']:r['family'] for r in res}.values()).most_common(6))

import sys,json,gzip,re,random,collections,os,csv,importlib.util,pickle
sys.path.insert(0,'/home/user/w');sys.path.insert(0,'/mnt/project-files/v2.4/grading_context')
from xload import X
import cen2 as C, cen3 as A, context_page as CP
import pyarrow.parquet as pq,glob,hashlib
W='/home/user/w/';OUT=W+'r2/';os.makedirs(OUT,exist_ok=True)
canon=lambda t:hashlib.sha256(' '.join(X.toks(t)).encode('utf-8','surrogateescape')).hexdigest()
def src_fn(raw):  # candidate functions of a file: (canon, name, text)
    L=raw.split('\n');o=[]
    for q in A.scan(raw)[1]:
        if 'A1' not in q[0]: continue
        s=q[1];k=s+len(q[4]);t='\n'.join(L[raw.count('\n',0,s):raw.count('\n',0,k)+1])
        m=re.match(r'function\s*([A-Za-z_$][\w$]*)?|(\w+)',q[4]);o.append((canon(t),(m[1] or '') if q[4].startswith('function') else (re.match(r'modifier\s+(\w+)',q[4]) or m)[1 if q[4].startswith('modifier') else 0],raw[s:k]))
    return o
def owner_of(raw,fn): # most derived contract that holds or inherits the unit defining fn
    U=CP.units(CP.flat(raw));sq=CP.squeeze(fn);d=[n for n in U if any(sq in CP.squeeze(b) for a,b in U[n]['mem'])]
    if not d: return None
    cur=d[-1]
    while 1:
        nx=[n for n in U if cur in U[n]['bases'] and U[n]['kind']!='interface']
        if not nx: return cur
        cur=nx[-1]
def pg(raw,name,fn,contract=None):
    U=CP.units(CP.flat(raw));c=contract if contract in U else owner_of(raw,fn)
    if c is None: return dict(code=None,context='',missing=['contract'])
    p=CP.page(raw,c,name,fn)
    if p['code'] is None:
        c2=owner_of(raw,fn)
        if c2 and c2!=c: p=CP.page(raw,c2,name,fn)
    return p
rnd=random.Random(20261225)
# ---- known items
S='/home/user/jiashuo-zhang/crysol/Dataset/SourceCode/'
T={r['address'].lower()[2:] for r in csv.DictReader(open('/mnt/project-files/label_candidates_v1/crysol_nhan_nguoi_kiem.csv')) if r['class']=='Weak_Randomness_From_Hashing_Chain_Attributes' and r['paper_label']=='T'}
cand=collections.defaultdict(list)
for l in gzip.open('/mnt/project-files/label_candidates_v1/ngau_nhien_yeu_ung_vien.jsonl.gz','rt'):
    r=json.loads(l);cand[r['file'][:40].lower()].append(r)
allc=json.load(open(W+'wr_all.json')) if os.path.exists(W+'wr_all.json') else None
import importlib
wr2=importlib.import_module('wr2')
known=[];log=collections.Counter();shK=[]
fl={f[:40].lower():f for f in os.listdir(S)}
def jac(a,b): return len(a&b)/max(1,len(a|b))
for a in sorted(T):
    if a not in fl: log['T without source']+=1;continue
    c=wr2.run(S+fl[a])
    if len({x[1] for x in c})!=1: log['T with %d candidate functions'%len({x[1] for x in c})]+=1;continue
    raw=wr2.load(S+fl[a]);fn=c[0][2];s=X.sh(X.toks(fn))
    if any(jac(s,z)>=.5 for z in shK): log['same cluster']+=1;continue
    shK.append(s);known.append((a,raw,fn,wr2.nm(fn) or '',os.path.splitext(fl[a])[0][41:]))
print(len(T),log,len(known))
rnd.shuffle(known);D=[];mut=[]
GUARD=' require(msg.sender == 0x5B38Da6a701c568545dCfcB03FcB875f56beddC4); '
def guard(raw):
    b=C.blank(raw);ins=[]
    for s,j,k,kind in C.functions(b):
        h=b[s:j]
        if kind=='function' and re.search(r'\b(external|public)\b',h) and not re.search(r'\b(view|pure|constant)\b',h): ins.append(j+1)
        elif kind in('receive','fallback') or (kind=='function' and not re.search(r'\b(external|public|internal|private)\b',h)): ins.append(j+1)
    for i in sorted(ins,reverse=True): raw=raw[:i]+GUARD+raw[i:]
    return raw
for i,(a,raw,fn,nm,ct) in enumerate(known):
    if sum(d['truth']=='VULN' for d in D)<34:
        p=pg(raw,nm,fn,ct)
        if p['missing']: log['vuln page incomplete']+=1;continue
        D.append(dict(id='kv_%s'%a[:10],**{'class':'BadRandomness'},code=p['code'],context=p['context'],truth='VULN',source='CrySol authors, contract label T, only candidate function'))
    else: mut.append((a,raw,fn,nm,ct))
print('vuln',len(D),'left for guard',len(mut),log)
json.dump([list(k) for k in mut],open(OUT+'mut.json','w'))
pickle.dump((D,shK),open(OUT+'known1.pkl','wb'))

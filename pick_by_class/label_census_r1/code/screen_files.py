"""Pass 1: re-read only files that hold a candidate; file-level screens + canon hash of each candidate function. Writes no source text to the repo;
g1.pkl keeps distinct token strings on the working machine only."""
import sys,os,re,json,gzip,hashlib,pickle,collections
sys.path.insert(0,'/home/user/w')
from load_local_script import X,BS,BP
import census as C, census_addendum as A   # cen3 replaces C.scan by the addendum patterns
import importlib.util
from multiprocessing import Pool
sp=importlib.util.spec_from_file_location('cen_reg','/home/user/w/census.py');REG=importlib.util.module_from_spec(sp);sp.loader.exec_module(REG)
P='/home/user/pack/'
S=collections.defaultdict(set)
for l in open(P+'sealed_hashes.txt'):
    if l[0]!='#' and '\t' in l:
        k,v=l.rstrip('\n').split('\t')[:2];S[k].add(v.lower())
sa={a.replace('0x','') for a in S['address']}
D3={l.strip().split('.')[0] for l in open(P+'d3_file_sha256.txt')}
cg=[json.loads(l) for l in open('/home/user/w/cgt.jsonl')]
ids={l.strip() for l in open(P+'cgt_holdout_anchor_ids.txt')}
ca={r['addr'][2:].lower() for r in cg if r.get('addr')};cf={r['fp_sol'] for r in cg}|ids
vi=set(open('/home/user/w/victims.txt').read().split())
AD=re.compile(r'0x([0-9a-fA-F]{40})(?![0-9a-fA-F])')
def contracts(text):
    m=BS.mask_all(text);out=[];pos=0
    while 1:
        h=BS._CONTRACT_RE.search(m,pos)
        if not h: return out
        q=re.compile(r'[{;]').search(m,h.end())
        if not q or q.group()==';': pos=h.end();continue
        d=0;e=len(m)-1
        for b in re.compile(r'[{}]').finditer(m,q.start()):
            d+=1 if b.group()=='{' else -1
            if d==0: e=b.start();break
        out.append((h.start(),e));pos=e+1
def one(a):
    src,addr,raw=a
    if raw is None: raw=open('/home/user/w/ceth/'+addr+'.sol','rb').read().decode('utf-8','surrogateescape')
    orig=raw;raw=C.flat(raw)
    try: e,r=REG.scan(raw);_,r2=A.scan(raw)
    except Exception as x: return src,addr,None,repr(x)[:60],[],[]
    pats=set(REG.filelevel(raw,e,r))|{p for q in r2 for p in q[0]}
    if not pats: return None
    w=set()
    if addr in ca: w.add('cgt_holdout_address')
    if X.wsnorm(raw) in cf: w.add('cgt_holdout_file')
    if addr in vi: w.add('victim_2025_26')
    sh=hashlib.sha256(orig.encode('utf-8','surrogateescape')).hexdigest();sh2=hashlib.sha256(raw.encode('utf-8','surrogateescape')).hexdigest()
    if {sh,sh2}&(S['file_sha256']|S['file_sha256_original']): w.add('sealed_file_sha256')
    if {sh,sh2}&D3: w.add('zellic_d3_sha256')
    nh=BS.norm_hash(raw)
    if nh in S['file_norm_sha1']: w.add('sealed_file_norm')
    if nh in S['context_file_norm_sha1']: w.add('sealed_context_norm')
    if X.wsnorm(raw) in S['file_norm_md5'] or hashlib.md5(re.sub(r'\s+','',BS.strip_comments(raw)).encode('utf-8','surrogateescape')).hexdigest() in S['file_norm_md5']: w.add('sealed_file_norm')
    if addr in sa or any(m.lower() in sa for m in AD.findall(raw)): w.add('sealed_address')
    by=collections.defaultdict(set)
    ln={}
    for q in r+r2: by[q[1]]|=set(q[0]);ln[q[1]]=q[4]
    F=[]
    if by:
        nc=BS.strip_comments(raw);L=raw.split('\n');sc=[]
        for s,t in contracts(raw):
            if hashlib.sha1(re.sub(r'\s+','',nc[s:t+1]).encode('utf-8','surrogateescape')).hexdigest() in S['contract_norm_sha1']: sc.append((s,t))
        for s,ps in by.items():
            k=s+len(ln[s]);t=X.toks('\n'.join(L[raw.count('\n',0,s):raw.count('\n',0,k)+1]))
            F.append((sorted(ps),' '.join(t),any(a<=s<=b for a,b in sc)))
    return src,addr,e,sorted(pats),F,sorted(w)
def hits(s):
    h=set()
    for pre in('','a_'):
        for l in gzip.open('/home/user/w/%s%s.out.gz'%(pre,s),'rt'):
            j=json.loads(l)
            if j[2]: h.add(j[0])
    return h
def jobs():
    for s in('eth','disl'):
        h=hits(s)
        for a,raw in C.rows(s):
            if a in h: yield s,a,raw
if __name__=='__main__':
    sample=[l for l in sorted(os.listdir('/home/user/w/ceth'))[::9000]]
    for f in sample:
        t=open('/home/user/w/ceth/'+f,encoding='utf-8',errors='surrogateescape').read()
        assert contracts(t)==[(c['start'],c['end']) for c in BS.parse_structure(t)[0]],f
    T={};out=[];n=0
    with Pool(4) as p:
        for r in p.imap_unordered(one,jobs(),chunksize=40):
            n+=1
            if n%20000==0: print(n,len(T),flush=True)
            if not r: continue
            s,a,e,pp,F,w=r
            if e is None: out.append((s,a,None,[],[],[]));continue
            out.append((s,a,e,pp,[(ps,T.setdefault(t,len(T)),c) for ps,t,c in F],w))
    pickle.dump((list(T),out),open('/home/user/w/g1.pkl','wb'));print('done',n,len(T),flush=True)

"""Reentrancy, TOD and Timestamp negatives from real, unedited functions. The edit below is only a test; the row keeps the original code.
Reentrancy: the rule alerts once the lock modifier is taken off, and is silent with it; no other open function touches the same slot.
TOD: the rule alerts once the caller's own minimum is replaced by 0, and is silent with it.
Timestamp: (hash) a time hash that is stored only, (deadline) time only compared with a stored value in a function that pays or mints.
OUT SECONDS I N JOBS"""
import sys,os,re,json,time
os.environ.setdefault('SOLC_DIR',os.path.expanduser('~/.solcx'))
W=os.environ.get('W','/home/user/w/')
sys.path[:0]=[W+'aznvkz/pick_by_class/rules_v14',W+'c63p3w/pick_by_class/rules_v15_tod',W+'3qqp3n/pick_by_class/rules_v14_ctu_ac',W+'v9o3ee/pick_by_class/rules_v13']
sys.setrecursionlimit(8000)
import time_reen_typed as R, tod_typed as T, ur_typed as U
from flat import flat
SRC='/home/user/b/src/'
def comp(src,vs,t=25):
    for v in vs:
        a,why=U._solc(v,{'a.sol':src},(),t)
        if a: return v,a['a.sol']
    return None,None
PR=re.compile(r'\bpragma\s+solidity\s+[^;]+;')
LOCK=re.compile(r'(?<!modifier )\bnonReentrant\b(?:\s*\(\s*\))?'); ADM=re.compile(r'\bonly[A-Z]\w*|\bauth\b|requiresAuth|_checkOwner|_checkRole|nonReentrant')
TS=r'(?:\bnow\b|\bblock\s*\.\s*timestamp\b)'; CMP=re.compile(TS+r'\s*(?:<=|>=|<|>)\s*[A-Za-z_]\w*(?:\.\w+|\[[^\]]*\])*|[A-Za-z_]\w*(?:\.\w+|\[[^\]]*\])*\s*(?:<=|>=|<|>)\s*'+TS)
strip=lambda t:re.sub(r'//[^\n]*|/\*[\s\S]*?\*/','',t)
def reen(n,v,ast,vs):
    m=re.search(r'modifier\s+nonReentrant\b[^{]*\{([\s\S]{0,700})',n)
    if not m or not re.search(r'require|revert|_nonReentrantBefore',m[1]): return
    n2=LOCK.sub(lambda x:' '*len(x[0]),n); v2,a2=comp(n2,[v])
    if not a2: return
    H1=[h for h in R.findings([a2],[n2],v,('Reentrancy',),errors=[]) if h['pid'] in('REEN_V14_HOOK','REEN_V14_VALUE','REEN_V14_TARGET')]
    if not H1: return
    H0={(h['contract'],h['function']) for h in R.findings([ast],[n],v,('Reentrancy',),errors=[])}
    F=R.File([ast],[n],v)
    for h in H1:
        if (h['contract'],h['function']) in H0: continue
        con=next(c for c in F.top if c['name']==h['contract']); fs=[f for f in R.entries(F,con) if f['src'].split(':')[0]==h['fsrc'].split(':')[0]]
        if not fs or 'nonReentrant' not in F.text(fs[0]).split('{')[0]: continue
        slot=re.match(r'\w*',str(h.get('slot') or ''))[0]
        if slot and any(re.search(r'\b'+slot+r'\b',F.text(f)) and not ADM.search(F.text(f).split('{')[0]) for f in R.entries(F,con) if f is not fs[0]): continue
        yield dict(cls='Reentrancy',pid='NEG_LOCK_'+h['pid'],contract=h['contract'],function=h['function'],body=F.text(fs[0]),why='alert without the lock, silent with it; slot '+str(h.get('slot')))
def tod(n,v,ast,vs):
    if not re.search(r'[mM]in',n): return
    names={k[0] for k in list(T._MIN_ARG)+list(T._LIQ_ARG)}
    if not any(re.search(r'\b'+x+r'\s*[({]',n) for x in names): return
    u=T.Unit([ast],[n]); b=n.encode('utf-8','replace'); ed=[]
    for con in u.leaves:
        for f in T.Leaf(u,con).entries:
            ps={p['id'] for p in T.params(f)}
            for c in T.walk(f):
                if c.get('nodeType')!='FunctionCall': continue
                e=c['expression']; nm=e.get('memberName') or e.get('name'); q=(nm,len(c['arguments'])); ix=T._MIN_ARG.get(q) or T._LIQ_ARG.get(q) or ()
                aa=[T.untuple(c['arguments'][i]) for i in ix]
                if aa and all(a['nodeType']=='Identifier' and a.get('referencedDeclaration') in ps and re.search(r'min|out|limit|slip|expect|return',a['name'],re.I) for a in aa): ed+=[(f,a,con['name']) for a in aa]
    if not ed: return
    H0={(h['contract'],h['entry']) for h in T.findings([ast],[n],v,[])}
    done=set(); n2=b
    for f,a,_ in sorted({x[1]['src']:x for x in ed}.values(),key=lambda x:-int(x[1]['src'].split(':')[0])):
        s,k=map(int,a['src'].split(':')[:2]); n2=n2[:s]+b'0'.ljust(k)+n2[s+k:]
    n2=n2.decode('utf-8','replace'); v2,a2=comp(n2,[v])
    if not a2: return
    H1={(h['contract'],h['entry']) for h in T.findings([a2],[n2],v,[]) if h['who']=='ANY' and h['pid'] in('TOD_V15_SWAP_ZERO','TOD_V15_LIQ_ZERO')}
    for f,a,c in ed:
        k=(c,f.get('name'))
        if k in H1 and k not in H0 and k not in done:
            done.add(k); yield dict(cls='TOD',pid='NEG_CALLER_MIN',contract=c,function=f['name'],body=u.text(f),why='alert if the caller minimum %s is replaced by 0, silent with it'%a['name'])
def ts(n,v,ast,vs):
    if not re.search(TS,n): return
    F=R.File([ast],[n],v); hs=bool(re.search(r'keccak256|sha3',n)); k=0
    for con in F.top[-2:]:
        used=[]
        class Rec(R.Run):
            def call_fn(s,f,args):
                if f.get('body'): used.append(f)
                return super().call_fn(f,args)
            def _mods(s,f,mods):
                for m in mods[:1]:
                    d=s.F.id.get((m.get('modifierName') or {}).get('referencedDeclaration'))
                    if d and d.get('nodeType')=='ModifierDefinition': used.append(s.resolve(d))
                super()._mods(f,mods)
        for f in R.entries(F,con):
            if k>=2 or not f.get('name') : break
            used.clear()
            try: r=Rec(F,con,f)
            except Exception: continue
            t=strip('\n'.join({F.text(x) for x in used})); own=strip(F.text(f))
            if not re.search(TS,t) or re.search(r'random|seed|lotter|winner|dice|game|entropy',t,re.I): continue
            pay=any(e['k']=='PAY' for e in r.ev); hts=[e for e in r.ev if 'HTS' in e.get('at',())]
            if hs and hts and '%' not in t and not pay and any(e['k']=='WRITE' for e in hts) and not any(e['k']=='COND' for e in hts) and not re.search(r'uint\w*\s*\(\s*(?:keccak|sha3)|dna|game',t,re.I): kind='HASH_ID'
            elif pay and not re.search(r'keccak256|sha3|\bblockhash\b|%',t) and len(re.findall(TS,t))==len(CMP.findall(t)) and re.search(TS,own) and not ADM.search(own.split('{')[0]): kind='DEADLINE'
            else: continue
            if kind=='DEADLINE':
                pn={p.get('name') for p in R._params(f)}|set(re.findall(r'\bu?int\d*\s+(\w+)\s*[=;]',own)); ops={re.match(r'\w+',y)[0] for x in CMP.findall(t) for y in re.split(r'\s*(?:<=|>=|<|>)\s*',x)}
                if ops&{x for x in pn if x}: continue
            k+=1; yield dict(cls='Timestamp',pid='NEG_TIME_'+kind,contract=con['name'],function=f['name'],body=F.text(f),why='AST: '+('time hash is stored only' if kind=='HASH_ID' else 'time only compared with a stored value, function pays or mints'))
def one(c,p,want):
    s=open(SRC+c+'/'+p,encoding='utf-8',errors='replace').read(); vs=U.candidate_versions({'a.sol':s})
    if not vs: return 'nofit',[]
    n=s; v,a=comp(s,vs); fl=False
    if not a: n=flat(s); v,a=comp(n,vs); fl=True
    if not a: return 'nocompile',[]
    out=[]
    for k,g in(('R',reen),('D',tod),('T',ts)):
        if k in want: out+=[dict(x,chain=c,path=p,solc='%d.%d.%d'%v,flat=fl) for x in g(n,v,a,vs)]
    return 'ok',out
if __name__=='__main__':
    out,sec,i,N=sys.argv[1],float(sys.argv[2]),int(sys.argv[3]),int(sys.argv[4]); end=time.time()+sec; k={}
    with open(out,'a') as o:
        for q,(c,p,w) in enumerate(json.load(open(sys.argv[5]))[i::N]):
            if time.time()>end: break
            try: st,r=one(c,p,w)
            except Exception as e: st,r='EXC '+repr(e)[:60],[]
            k[st]=k.get(st,0)+1
            for x in r: o.write(json.dumps(x)+'\n')
            o.flush()
    print(i,q,k)

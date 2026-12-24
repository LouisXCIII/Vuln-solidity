"""gasgrow.py : how much gas does a function need after N strangers have joined, and where does it cross a gas limit?

  python3 gasgrow.py IN.jsonl OUT.jsonl SECONDS_PER_PASS I N      (process I of N; writes OUT.jsonl.I, may be restarted)

IN, one row per function: {"id", "chain": "eth"|"bsc", "function", "pragma"?, "contract"?, "address"?, "deploy_block"?, and the full
source as "source" (or "path" under SRC_DIR), "growers"? = functions known to grow the list}. The names of the local export work too: cluster_id, fn, and a null chain or address; .gz is read. Nothing is dropped: every row gets one status.

  GROWS       gas rises with every stranger, straight or steeper, up to the end of the run; see `passes`
  GROWS_ARG   it rises only when the caller passes a number that follows the list length: the caller's own choice, weak evidence
  PAGED       the full loop passes the limit, but the call still works inside the limit (it stops on low gas and resumes later)
  SLOWS       gas rises first and then flattens (a cap, or only the first joins cost more)
  FLAT        gas does not change when strangers join: NOT a safe label, the right way in may not have been found
  STOPS       joining stops working after `n` strangers
  NOCALL      strangers joined, but the function itself never ran without reverting
  NOGROW      no public function was found that two strangers can call
  NOCOMPILE / NODEPLOY / NOFUNCTION / NOSOURCE / TIMEOUT / ERROR   not measured, reason in `err`

Two passes: `era` with the gas prices of the deployment date, `now` with today's. Crossings are the first N whose gas exceeds the limit:
`fails_inside` says, for each limit that was passed in the run, whether the call really fails when it gets exactly that much gas.
{"n", "how": "run" (seen, between two checkpoints) | "line" (extrapolated from the last two checkpoints)}. A crossing is evidence of
strength. The defect is that strangers can grow the loop without bound."""
import sys,os,re,json,gzip,time,signal,subprocess,itertools
sys.path.insert(0,os.path.dirname(os.path.abspath(__file__)))
import evm_mine as M
from evm_mine import typ,val,who,OWN,MOCK,MOCKCODE,KW,V,encode,flat

KEEP=('GROWS','GROWS_ARG','PAGED','STOPS')
TX_CAP=16_777_216                       # EIP-7825 / BEP-652: no single transaction may ask for more today
# (first block, block gas limit, EVM rules); sources and rounding in README.md
ETH=[(0,4_700_000,'HOMESTEAD'),(2_463_000,4_700_000,'TANGERINE'),(3_950_000,6_700_000,'TANGERINE'),(4_370_000,6_700_000,'BYZANTIUM'),(4_700_000,8_000_000,'BYZANTIUM'),
 (7_280_000,8_000_000,'PETERSBURG'),(8_500_000,10_000_000,'PETERSBURG'),(9_069_000,10_000_000,'ISTANBUL'),(10_400_000,12_500_000,'ISTANBUL'),(12_244_000,15_000_000,'BERLIN'),
 (12_965_000,30_000_000,'LONDON'),(15_537_394,30_000_000,'MERGE'),(17_034_870,30_000_000,'SHANGHAI'),(21_829_745,36_000_000,'SHANGHAI'),(22_978_027,45_000_000,'SHANGHAI'),(23_935_694,TX_CAP,'SHANGHAI')]
BSC=[(0,60_000_000,'ISTANBUL'),(13_000_000,75_000_000,'ISTANBUL'),(31_302_048,140_000_000,'SHANGHAI')]
BLOCK_NOW={'eth':60_000_000,'bsc':70_000_000}
EVMV={'TANGERINE':'tangerineWhistle','HOMESTEAD':'homestead','MERGE':'paris'}
ORDER=['HOMESTEAD','TANGERINE','BYZANTIUM','PETERSBURG','ISTANBUL','BERLIN','LONDON','MERGE','SHANGHAI']
class Box:
    """One contract in evmd. call() sends a real transaction and returns the gas it needs before refunds, or None when it fails."""
    def __init__(s,code,ctor,adr,spec):
        s.p=subprocess.Popen([os.environ.get('EVMD',os.path.join(os.path.dirname(os.path.abspath(__file__)),'evmd/target/release/evmd'))],stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True,bufsize=1<<20)
        s.t,s.n=1_700_000_000,18_000_000; s.funded=set(); s.saved=[]; s.a=None
        s.do('new '+spec); s.do('set %s - %d'%(OWN,10**30)); s.do('set %s %s %d'%(MOCK,MOCKCODE.hex(),10**24)); s.block()
        for a in set(re.findall(r'73([0-9a-f]{40})',code)):
            if a.strip('f') and a.strip('0') and int(a,16)>2**100: s.do('set 0x%s %s 0'%(a,MOCKCODE.hex()))
        for ui in (1000,10**18,1,1_700_000_100,0):
            for ad in adr:
                try: args=encode([typ(p) for p in ctor],[val(p,OWN,ui,ad) for p in ctor]) if ctor else b''
                except Exception: args=b''
                r=s.do('dep %s %s 100000000'%(OWN,code+args.hex()))
                if r!='x': s.a=r; return
                if not ctor: return
    def do(s,c): s.p.stdin.write(c+'\n'); s.p.stdin.flush(); return s.p.stdout.readline().strip()
    def block(s): s.do('blk %d %d'%(s.n,s.t))
    def push(s): s.do('push'); s.saved.append(set(s.funded))
    def pop(s): s.do('pop'); s.funded=s.saved.pop()
    def line(s,frm,data,v,keep,gas=2_900_000_000):
        pre=''
        if frm not in s.funded and frm not in (OWN,MOCK): s.funded.add(frm); pre='set %s - %d\n'%(frm,10**26)
        return pre,'tx %s %s %s %d %d %d'%(frm,s.a,data.hex() or '-',v,gas,keep)
    def call(s,frm,data,v=0,keep=True,gas=2_900_000_000):
        pre,c=s.line(frm,data,v,keep,gas)
        if pre: s.do(pre.strip())
        r=s.do(c); return None if r=='x' else int(r)
    def many(s,calls):
        """calls = [(from, data, value)]; returns the answers in order. Sent in small lots so that neither pipe fills up."""
        out=[]
        for i in range(0,len(calls),50):
            L=[s.line(f,d,v,True) for f,d,v in calls[i:i+50]]; s.p.stdin.write(''.join(p+c+'\n' for p,c in L)); s.p.stdin.flush()
            for p,c in L:
                if p: s.p.stdout.readline()
                r=s.p.stdout.readline().strip(); out.append(None if r=='x' else int(r))
        return out
    def close(s): s.p.kill(); s.p.wait()

def era(chain,block): return [x for x in {'eth':ETH,'bsc':BSC}[chain] if x[0]<=block][-1]
def guess_block(chain,pragma):
    """No deployment block: the first compiler the pragma allows was released then or later, so this is only a lower bound on the date."""
    m=re.search(r'0\.(\d+)(?:\.(\d+))?',pragma or ''); a,b=(int(m[1]),int(m[2] or 0)) if m else (8,0)
    if chain=='bsc': return 13_000_000 if a>=8 else 5_000_000
    return 4_000_000 if (a,b)<(4,18) else 5_000_000 if a==4 else 7_300_000 if a==5 else 9_500_000 if a==6 else 11_000_000 if a==7 else 12_000_000 if b<5 else 14_000_000

def compile_all(src,pragma,spec):
    """Every compiler the pragma allows (newest, oldest, middle), then the last release of each neighbour series. Returns (contracts, version, errors)."""
    ok=M.pick(src if re.search(r'pragma\s+solidity',src) else 'pragma solidity %s;\n%s'%(pragma or '>=0.4.0',src))
    every=[v for v in V if any(M.spec(a,v) for a in (pragma or '').split('||'))] if pragma else []
    tail=[max(v for v in V if v[:2]==(0,m)) for m in sorted({v[1] for v in V})]
    seen=[];errs=[]
    for v in ok+every[len(every)//2:len(every)//2+1]+every[-2:-1]+[t for t in tail if not ok or abs(t[1]-ok[0][1])<=0]:
        if v in seen: continue
        seen.append(v)
        for text in dict.fromkeys((src,flat(src))):
            c,e=build(text,v,spec)
            if c: return c,'%d.%d.%d'%v,errs
        errs.append(['%d.%d.%d'%v,e])
        if len(seen)>=6: break
    return None,None,errs or [['-','no installed compiler fits the pragma']]
def build(s,v,spec,t=25):
    s=re.sub(r'^[ \t]*import\s[^;]*;',lambda m:re.sub(r'[^\n]',' ',m[0]),s,flags=re.M).replace('SPDX-License-Identifier','SPDX_')
    st={'optimizer':{'enabled':True,'runs':200},'outputSelection':{'*':{'*':['abi','evm.bytecode.object','evm.methodIdentifiers']}}}
    since={'BYZANTIUM':(0,4,21),'PETERSBURG':(0,5,5),'ISTANBUL':(0,5,14),'BERLIN':(0,8,5),'LONDON':(0,8,7),'MERGE':(0,8,18),'SHANGHAI':(0,8,20)}   # solc's default rules are newer than the era from here on
    if spec in since and v>=since[spec]: st['evmVersion']=EVMV.get(spec,spec.lower())
    try: r=subprocess.run([M.SOLC+'%d.%d.%d'%v,'--standard-json'],input=json.dumps({'language':'Solidity','sources':{'a.sol':{'content':s}},'settings':st}).encode(),capture_output=True,timeout=t); o=json.loads(r.stdout)
    except subprocess.TimeoutExpired: return None,'compiler timeout'
    except Exception as e: return None,'compiler crash'
    c=(o.get('contracts') or {}).get('a.sol')
    if c and any(x.get('evm',{}).get('bytecode',{}).get('object') for x in c.values()): return c,None
    return None,([x.get('message','') for x in o.get('errors') or [] if x.get('severity')=='error'] or ['no bytecode'])[0][:160]

class Late(BaseException): 'raised by the alarm; not an Exception, so no inner handler can swallow it'
BOXES=[]
def curve(*a):
    try: return curve0(*a)
    finally:
        while BOXES: BOXES.pop().close()
def curve0(con,src,looper,growers,spec,marks,sec):
    """Returns (status, points [[strangers, gas]], extra)."""
    T0=time.time(); top=max(marks)*1.02
    abi=con['abi'];ids=con['evm']['methodIdentifiers'];code=con['evm']['bytecode']['object']
    if not code or '__' in code: return 'NODEPLOY',[],{'err':'library not linked or abstract'}
    F={}
    for f in abi:
        if f.get('type')=='function' and (f.get('stateMutability') or ('view' if f.get('constant') else '')) not in('view','pure') and not f.get('constant'): F.setdefault(f['name'],[]).append((f,bytes.fromhex(ids[f['name']+'('+','.join(map(typ,f['inputs']))+')'])))
        elif f.get('type') in('fallback','receive') and (f.get('payable') or f.get('stateMutability')=='payable'): F['']=[(dict(f,name='',inputs=[],payable=True),b'')]
    L=F.get('' if looper in('','(fallback)','fallback','receive') and looper not in F else looper)
    if not L: return 'NOFUNCTION',[],{'err':'not a public state-changing function of the compiled contract'}
    push=re.compile(r'\.push\b|\.length\s*(?:\+\+|\+=|=)|\+\+|\+=\s*1\b')
    from fn import funcs
    rank={f['name']:0 if push.search(f['s']) else 1 for f in funcs(src) if '{' in f['code']}
    names=[g for g in growers if g in F] or sorted(F,key=lambda n:(n==looper,rank.get(n,1)))
    G=[(n,x) for n in names for x in F[n]][:30]
    ctor=next((f['inputs'] for f in abi if f.get('type')=='constructor'),[])
    unit={'ether':18,'finney':15,'szabo':12}
    nums=sorted({int(float(a)*10**unit[u]) for a,u in re.findall(r'\b(\d*\.?\d+)\s*(ether|finney|szabo)\b',src) if a!='.'}|{int(a)*10**int(b) for a,b in re.findall(r'\b(\d{1,4})\s*\*\s*\(?10\s*\*\*\s*(\d{1,2})\b',src)}|{int(a) for a in re.findall(r'\b(\d{4,20})\b',src)})
    nums=[x for x in nums if 0<x<10**21][:8]
    pay=lambda f:f.get('payable') or f.get('stateMutability')=='payable'
    def combos(f):
        ns=[1,0,10**18,10**15]+nums if any('int' in typ(p) for p in f['inputs']) else [0]
        vs=[0,10**18,10**17,10**16]+nums if pay(f) else [0]
        for ui in ns:
            for v in vs:
                for a in range(2 if any('address' in typ(p) for p in f['inputs']) else 1):
                    yield ui,v,a
                    if ui and v==0 and len(vs)>1: yield ui,ui,a
    dat=lambda x,me,ui,ad:x[1]+encode([typ(p) for p in x[0]['inputs']],[val(p,me,ui,ad) for p in x[0]['inputs']])
    def way(w,n):
        x,c,u,v,a,_,_=w; c={'first':who(100),'last':who(99+n)}.get(c,c); u={'last':n-1,'next':n}.get(u,u)
        return c,dat(x,c,u,[c,who(100)][a]),v
    best=('NOGROW',[],{})
    rankst=['NOGROW','NOCALL','STOPS','FLAT','SLOWS','PAGED','GROWS_ARG','GROWS']
    for adr in ((OWN,MOCK),(MOCK,OWN)):
        b=Box(code,ctor,adr,spec); BOXES.append(b)
        if b.a is None:
            if best[0]=='NOGROW': best=('NODEPLOY',[],{'err':'constructor reverted with every tried argument'})
            continue
        if best[0]=='NODEPLOY': best=('NOGROW',[],{})
        done=set()
        for k in (0,1):
            if k:
                for n,xs in F.items():
                    if KW.match(n):
                        for x in xs:
                            try: b.call(OWN,dat(x,OWN,1,OWN))
                            except Exception: pass
                b.t+=3600; b.n+=300; b.block()
            b.push(); t0,n0=b.t,b.n
            def at(t,m): b.t,b.n=t,m; b.block()
            for gn,g in G:
                if (gn,g[1]) in done: continue
                if time.time()-T0>sec: break
                B0=who(2); ok=[]
                for ui,v,a in combos(g[0]):
                    b.push()
                    try: r=b.call(who(11),dat(g,who(11),ui,[who(11),B0][a]),v); r2=b.call(who(12),dat(g,who(12),ui,[who(12),B0][a]),v) if r else None
                    except Exception: b.pop(); break
                    b.pop()
                    if r and r2 and r>25000: ok.append((ui,v,a))
                    if len(ok)>=3: break
                for ui,v,a in ok:
                    b.push(); args=lambda i:(who(100+i),dat(g,who(100+i),ui,[who(100+i),B0][a]),v)
                    j=b.many([args(i) for i in range(5)])
                    if None in j: b.pop(); continue
                    # ways to call the function: who (owner, first joiner, latest joiner, an outsider), with which number, now or later
                    W=[]
                    for dt in (0,86400*3,400*86400):
                        at(t0+dt,n0+dt//12)
                        for x in L:
                            for c in (OWN,'first','last',who(3)):
                                mine={}
                                for q,(u2,v2,a2) in enumerate(itertools.chain(((u,v,0) for u in ('last','next') for v in (0,10**18)) if any('int' in typ(p) for p in x[0]['inputs']) else (),combos(x[0]))):
                                    if q>44: break
                                    w=(x,c,u2,v2,a2,b.t,b.n)
                                    try: r=b.call(*way(w,5),False)
                                    except Exception: break
                                    if r and r<6_000_000 and (not pay(x[0]) and v2)==0: mine[r]=w
                                W+=[(r,mine[r]) for r in sorted(mine)[-2:]]
                    at(t0,n0); W=[w for r,w in sorted(W,key=lambda y:-y[0])][:24]
                    if not W:
                        if best[0] in rankst and rankst.index('NOCALL')>rankst.index(best[0]): best=('NOCALL',[],{'grower':gn})
                        b.pop(); continue
                    def meas():
                        g=[]
                        for w in W: at(w[5],w[6]); g.append(b.call(*way(w,n),False))
                        at(t0,n0); return g
                    blocked={}; n=5; all_=[[5,meas()]]; stop=None; T1=time.time()
                    ck=[25,45,70,100]
                    while True:
                        nx=ck.pop(0) if ck else int(n*1.35)+1
                        while n<nx and not stop:
                            r=b.many([args(i) for i in range(n,min(nx,n+500))])
                            good=r.index(None) if None in r else len(r); n+=good
                            if good<len(r): stop='joining stopped'
                            elif time.time()-T1>sec: stop='time'
                        all_.append([n,meas()])
                        if n in (45,100) and len(W)>4:      # keep the four ways that rose most
                            up=lambda i:-((all_[-1][1][i] or 0)-(all_[0][1][i] or 0)); arg=lambda i:W[i][2] in('last','next')
                            o=sorted((i for i in range(len(W)) if not arg(i)),key=up)[:3]+sorted((i for i in range(len(W)) if arg(i)),key=up)[:2]
                            W=[W[i] for i in o]; all_=[[m,[g[i] for i in o]] for m,g in all_]
                        top_=max((x for x in all_[-1][1] if x),default=None)
                        if top_ is None: stop=stop or 'function failed'
                        for L_ in marks:                    # the decisive question: does the call still work inside the limit?
                            for i,w in enumerate(W):
                                g_=all_[-1][1][i]
                                if g_ and g_>L_ and (id(w),L_) not in blocked: at(w[5],w[6]); blocked[id(w),L_]=b.call(*way(w,n),False,L_) is None; at(t0,n0)
                        if stop or top_>=top or n>200_000: break
                        if n==100 and all(abs((x or 0)-(y or 0))<600 for x,y in zip(all_[-1][1],all_[0][1])): break
                    col=lambda i:[[m,g[i]] for m,g in all_]; kinds={i:classify([p for p in col(i) if p[1]],stop,n) for i in range(len(W))}
                    # a number that follows the list length only counts when no fixed way of calling shows the growth
                    i=max(kinds,key=lambda i:(kinds[i]=='GROWS' and W[i][2] not in('last','next'),kinds[i]=='GROWS',slope(col(i)),col(i)[-1][1] or 0)); w=W[i]; pts=col(i)
                    st=classify([p for p in pts if p[1]],stop,n)
                    bl={L_:v_ for (w_,L_),v_ in blocked.items() if w_==id(w)}
                    if st=='GROWS' and bl and not any(bl.values()): st='PAGED'
                    if st=='GROWS' and w[2] in('last','next'): st='GROWS_ARG'
                    x={'fails_inside':{str(k):v_ for k,v_ in sorted(bl.items())},'grower':gn,'caller':'owner' if w[1]==OWN else 'outsider' if w[1]==who(3) else w[1]+' joiner','setup':k,'join_gas':max(j),'join_value':v,'strangers':n,'stop':stop}
                    if best[0] not in rankst or rankst.index(st)>rankst.index(best[0]) or st==best[0]=='GROWS' and slope(pts)>slope(best[1]): best=(st,pts,x)
                    b.pop(); done.add((gn,g[1])); break
                if best[0]=='GROWS': break
            b.pop()
            if best[0]=='GROWS' or time.time()-T0>2*sec: break
        if best[0]=='GROWS' or not any(typ(p).startswith('address') for p in ctor): break
    return best
def slope(p):
    p=[x for x in p if x[1]]
    return (p[-1][1]-p[0][1])/max(1,p[-1][0]-p[0][0]) if len(p)>1 else 0
def classify(p,stop,n):
    if len(p)<3: return 'NOCALL'
    a=(p[1][1]-p[0][1])/(p[1][0]-p[0][0]); z=(p[-1][1]-p[-2][1])/max(1,p[-1][0]-p[-2][0])
    if stop=='joining stopped': return 'STOPS'
    if max(x[1] for x in p)-min(x[1] for x in p)<600: return 'FLAT'
    return 'GROWS' if z>100 and z>.4*a else 'SLOWS'
def cross(p,L):
    p=[x for x in p if x[1]]
    for (n0,g0),(n1,g1) in zip([[0,0]]+p,p):
        if g1>L: return {'n':int(n0+(n1-n0)*(L-g0)/(g1-g0))+1 if n0 else n1,'how':'run'}
    z=(p[-1][1]-p[-2][1])/max(1,p[-1][0]-p[-2][0]) if len(p)>1 else 0
    return {'n':int(p[-1][0]+(L-p[-1][1])/z)+1,'how':'line'} if z>0 else None
def read(path):
    with (gzip.open if path.endswith('.gz') else open)(path,'rt',encoding='utf-8') as f: return [tidy(json.loads(l),i) for i,l in enumerate(f) if l.strip()]
def tidy(j,i):
    """Also takes the field names of the local export (cluster_id, fn, null chain and address). Without a chain the contract is treated as Ethereum."""
    j=dict(j); j['id']=str(j.get('id') or j.get('cluster_id') or j.get('sha') or 'row %d'%i); j['function']=re.sub(r'^\s*function\s+','',str(j.get('function') if j.get('function') is not None else j.get('fn') or '')).split('(')[0].strip()
    if (j.get('function')=='' and str(j.get('fn') or '').startswith('(')): j['function']='(fallback)'
    c=str(j.get('chain') or '').lower(); j['chain_known']=bool(c); j['chain']='bsc' if c in('bsc','56','bnb') else 'eth'
    return j
def one(j,sec):
    ch=j.get('chain') or 'eth'; out={k:j.get(k) for k in('id','sha','members','chain','address','contract','function','pragma')}
    src=j.get('source') or (open(M.ROOT+j['path'],encoding='utf-8',errors='replace').read() if j.get('path') else '')
    if isinstance(src,dict): src='\n'.join(x['content'] if isinstance(x,dict) else x for x in (src.get('sources') or src).values())
    if not re.search(r'\b(?:contract|library)\s+\w+[^;{]*\{',src): return dict(out,status='NOSOURCE',err='only a bare function or nothing: a run needs the whole contract')
    pragma=j.get('pragma') or (re.findall(r'pragma\s+solidity\s*([^;]+);',src) or [''])[0]
    known=j.get('deploy_block'); blk=int(known) if known else guess_block(ch,pragma); _,lim,spec=era(ch,blk)
    out.update(pragma=pragma,era_block=blk,era_known=bool(known),era_from='deployment block' if known else 'pragma, earliest possible date',chain_known=j.get('chain_known',bool(j.get('chain'))),era_limit=lim,era_rules=spec); passes={}
    for name,sp,marks in (('era',spec,{'era_limit':lim}),('now','SHANGHAI',{'tx_cap':TX_CAP,'old_30M':30_000_000,'block_now':BLOCK_NOW[ch]})):
        c,ver,errs=compile_all(src,pragma,sp)
        if not c: return dict(out,status='NOCOMPILE',err=errs)
        has=[k for k,x in c.items() if x['evm']['bytecode']['object']]
        nm=j.get('contract')
        if nm not in has: # the most derived contract that owns the function
            own=[k for k in has if any(f.get('name','')==('' if j['function'] in('','(fallback)') else j['function']) for f in c[k]['abi'])] or has
            nm=max(own,key=lambda k:len(c[k]['abi']))
        st,p,x=curve(c[nm],src,j['function'],j.get('growers') or [],sp,marks.values(),sec)
        out.setdefault('ran_contract',nm); out.setdefault('solc',ver)
        passes[name]=dict(x,status=st,rules=sp,points=p,cross={k:cross(p,L) for k,L in marks.items()} if st in KEEP else {},limits=marks)
        if name=='era' and st not in KEEP: out['now_skipped']=True; break
    s=[x['status'] for x in passes.values()]
    return dict(out,status=s[0],passes=passes,err=passes['era'].get('err'))
def main():
    inp,outp,sec,i,N=sys.argv[1],sys.argv[2],float(sys.argv[3]),int(sys.argv[4]),int(sys.argv[5])
    f='%s.%d'%(outp,i); have={json.loads(l)['id'] for l in open(f)} if os.path.exists(f) else set()
    def h(*a): raise Late
    signal.signal(signal.SIGALRM,h)
    with open(f,'a') as o:
        for j in read(inp)[i::N]:
            if j['id'] in have: continue
            signal.alarm(int(sec*10+60)); t=time.time()
            try: r=one(j,sec)
            except Late: r={'id':j['id'],'status':'TIMEOUT'}
            except Exception as e: r={'id':j['id'],'status':'ERROR','err':repr(e)[:200]}
            signal.alarm(0); r['seconds']=round(time.time()-t,1); o.write(json.dumps(r)+'\n'); o.flush()
if __name__=='__main__': main()

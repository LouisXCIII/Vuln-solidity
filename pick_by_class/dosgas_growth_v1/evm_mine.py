"""mine.py CAND.jsonl OUT.jsonl SECONDS I N : grow a contract's stored list with strangers in a local EVM and watch what happens to other callers.
GAS   a function costs more gas for every stranger that joined, straight line, no cap (class DoSGas)
BLOCK a stranger that joined refuses ether; a call by somebody else that worked before now reverts, and works again once he accepts (class DoS)
SELF  strangers grew the lists, the function that loops costs the same (candidate SAFE for DoSGas)
CAP   joining stops being possible (candidate SAFE for DoSGas)
PULL  function pays ether and the refusing stranger changes nothing (candidate SAFE for DoS)"""
import sys,os,re,json,time,subprocess,hashlib,signal
sys.path.insert(0,os.path.dirname(os.path.abspath(__file__)))
from pyrevm import EVM,BlockEnv,AccountInfo,Env
from eth_abi import encode
SOLC=os.path.join(os.environ.get('SOLC_DIR','./solc'),''); V=sorted(tuple(map(int,x.split('.'))) for x in os.listdir(SOLC))
SPEC='SHANGHAI'
ROOT=os.path.join(os.environ.get('SRC_DIR','./src'),''); BT=float(os.environ.get('BRICK') or 0)
def spec(p,v):
    ok=True
    for op,x in re.findall(r'(\^|~|>=|<=|>|<|=)?\s*v?(\d+\.\d+(?:\.\d+)?)',p):
        t=tuple(map(int,x.split('.'))); t=t+(0,) if len(t)==2 else t
        ok&={'^':v>=t and v[:2]==t[:2],'~':v>=t and v[:2]==t[:2],'>=':v>=t,'<=':v<=t,'>':v>t,'<':v<t}.get(op,v==t)
    return ok
def pick(s):
    ps=re.findall(r'pragma\s+solidity\s*([^;]+);',s); f=[v for v in V if all(any(spec(a,v) for a in p.split('||')) for p in ps)]
    if not f: return []
    return [f[-1]]+([f[0]] if f[0]!=f[-1] else [])
from flat import flat
def compile_(s,t=40):
    c,v=compile0(s,t)
    if c or v=='timeout': return c,v
    return compile0(flat(s),t,pick(s))
def compile0(s,t,vs=None):
    s=re.sub(r'^[ \t]*import\s[^;]*;',lambda m:re.sub(r'[^\n]',' ',m[0]),s,flags=re.M)
    e='none'
    for v in (vs or pick(s)):
        inp={'language':'Solidity','sources':{'a.sol':{'content':s.replace('SPDX-License-Identifier','SPDX_')}},'settings':{'optimizer':{'enabled':True,'runs':200},'outputSelection':{'*':{'*':['abi','evm.bytecode.object','evm.methodIdentifiers']}}}}
        if v>=(0,8,20): inp['settings']['evmVersion']='shanghai'
        try: r=subprocess.run([SOLC+'%d.%d.%d'%v,'--standard-json'],input=json.dumps(inp).encode(),capture_output=True,timeout=t)
        except subprocess.TimeoutExpired: return None,'timeout'
        try: o=json.loads(r.stdout)
        except Exception: e='crash'; continue
        c=(o.get('contracts') or {}).get('a.sol')
        if c and any(x.get('evm',{}).get('bytecode',{}).get('object') for x in c.values()): return c,'%d.%d.%d'%v
        e=([x for x in o.get('errors') or [] if x.get('severity')=='error'] or [{}])[0].get('message','')[:80]
    return None,e
OWN='0x'+'aa'*19+'01'; MOCK='0x'+'cc'*19+'02'
who=lambda i:'0x%040x'%(0xB0B0000000000000000000000000000000000000+i)
# answers 1 to any static question, accepts ether
MOCKCODE=bytes.fromhex('60016000526001602052600160405260206060f3'.replace('60206060f3','60606000f3'))
REFUSE=bytes.fromhex('60006000fd'); ACCEPT=bytes.fromhex('00')
def typ(p): return '('+','.join(map(typ,p['components']))+')'+p['type'][5:] if p['type'].startswith('tuple') else p['type']
def val(p,me,ui,ad):
    t=p['type']
    if t.endswith(']'):
        n=re.search(r'\[(\d*)\]$',t)[1]; q=dict(p,type=t[:t.rindex('[')]); return [val(q,me,ui,ad) for _ in range(int(n) if n else 1)]
    if t=='address': return ad
    if t=='bool': return True
    if t.startswith('uint') or t.startswith('int'): return ui%(1<<min(int(re.sub(r'\D','',t) or 256),255)-(t[0]=='i'))
    if t=='string': return 'n%d'%(int(me[-6:],16)&0xffff)
    if t=='bytes': return b''
    if t.startswith('bytes'): return int(me[-8:],16).to_bytes(int(t[5:]),'big')
    if t.startswith('tuple'): return tuple(val(c,me,ui,ad) for c in p['components'])
    raise ValueError(t)
class Box:
    def __init__(s,code,ctor,t0=1_700_000_000,adr=(OWN,MOCK)):
        s.e=EVM(gas_limit=2**63,spec_id=SPEC); s.t=t0; s.n=18_000_000; s.block()
        for a in (OWN,): s.e.set_balance(a,10**30)
        s.e.insert_account_info(MOCK,AccountInfo(nonce=1,code=MOCKCODE)); s.e.set_balance(MOCK,10**24)
        for a in set(re.findall(r'73([0-9a-f]{40})',code)):
            if a.strip('f') and a.strip('0') and int(a,16)>2**100: s.e.insert_account_info('0x'+a,AccountInfo(nonce=1,code=MOCKCODE))
        s.a=None
        for ui in (1000,10**18,1,1_700_000_100,0):
            for ad in adr:
                try: args=encode([typ(p) for p in ctor],[val(p,OWN,ui,ad) for p in ctor]) if ctor else b''
                except Exception: args=b''
                try: s.a=s.e.deploy(OWN,bytes.fromhex(code)+args,0,30_000_000 if len(code)<60000 else 60_000_000); return
                except Exception: pass
                if not ctor: return
    def block(s): s.e.set_block_env(BlockEnv(number=s.n,timestamp=s.t,gas_limit=2**62,basefee=0,prevrandao=b'\7'*32))
    def fund(s,a):
        if s.e.get_balance(a)<10**24: s.e.set_balance(a,10**26)
    def call(s,frm,data,v=0,gas=3_000_000_000):
        s.fund(frm)
        try: s.e.message_call(frm,s.a,calldata=data,value=v,gas=gas); return s.e.result.gas_used+0
        except Exception: return None
def wrap(s,r): return s
KW=re.compile(r'^(?:start|open|enable|activate|launch|unpause|resume|begin|init|setActive|setSale|toggle|flip|setOpen|setStart|setState|setPaused|setIs)',re.I)
def study(con,src,loopers,growers,lim=(16 if not BT else 200)):
    ad=any(typ(p).startswith('address') for f in con['abi'] if f.get('type')=='constructor' for p in f['inputs'])
    r,st=study0(con,src,loopers,growers,lim,(OWN,MOCK))
    if ad and not r: r,s2=study0(con,src,loopers,growers,lim,(MOCK,OWN)); st=s2 if r or s2=='grown' else st
    return r,st
def study0(con,src,loopers,growers,lim,adr):
    T0=time.time(); abi=con['abi']; ids=con['evm']['methodIdentifiers']; code=con['evm']['bytecode']['object']
    if not code or '__' in code: return [],'nolink'
    F={}
    for f in abi:
        if f.get('type')=='function' and (f.get('stateMutability') or ('view' if f.get('constant') else '')) not in('view','pure') and not f.get('constant'):
            try: F.setdefault(f['name'],[]).append((f,bytes.fromhex(ids[f['name']+'('+','.join(map(typ,f['inputs']))+')'])))
            except KeyError: pass
        elif f.get('type') in('fallback','receive') and (f.get('payable') or f.get('stateMutability')=='payable'): F['']=[(dict(f,name='',inputs=[],payable=True),b'')]
    L=[(n,x) for n in loopers for x in F.get(n,[])]; G=[(n,x) for n in growers for x in F.get(n,[])]
    if not L or not G: return [],'noabi'
    ctor=next((f['inputs'] for f in abi if f.get('type')=='constructor'),[])
    nums={int(float(a)*10**{'ether':18,'finney':15,'szabo':12}[u]) for a,u in re.findall(r'\b(\d*\.?\d+)\s*(ether|finney|szabo)\b',src) if a!='.'}|{int(a)*10**int(b) for a,b in re.findall(r'\b(\d{1,4})\s*\*\s*\(?10\s*\*\*\s*(\d{1,2})\b',src)}|{int(a) for a in re.findall(r'\b(\d{4,20})\b',src)}
    nums=[x for x in sorted(nums) if 0<x<10**21][:8]
    pay=lambda f:f.get('payable') or f.get('stateMutability')=='payable'
    def combos(f,me,other):
        ns=[1,0,10**18,10**15]+nums if any('int' in typ(p) for p in f['inputs']) else [0]
        vs=[0,10**18,10**17,10**16]+nums if pay(f) else [0]
        ads=[me,other] if any('address' in typ(p) for p in f['inputs']) else [me]
        for ui in ns:
            for v in vs:
                for a in range(len(ads)): yield ui,v,a
                if ui and ui!=v and len(vs)>1 and v==0:
                    for a in range(len(ads)): yield ui,ui,a
    def dat(x,me,ui,ad):
        f,s=x; return s+encode([typ(p) for p in f['inputs']],[val(p,me,ui,ad) for p in f['inputs']])
    b=Box(code,ctor,adr=adr)
    if b.a is None: return [],'nodeploy'
    b.e.set_balance(b.a,0); found=[]
    def setup(k):
        if k==0: return
        for n,xs in F.items():
            if KW.match(n):
                for x in xs:
                    try: b.call(OWN,dat(x,OWN,1,OWN))
                    except Exception: pass
        b.t+=3600; b.n+=300; b.block()
    A0,B0=who(1),who(2); done=set(); st='nogrow'
    for k in (0,1):
        if time.time()-T0>lim: break
        setup(k); base=b.e.snapshot()
        for gn,g in G:
            if (gn,g[1]) in done or time.time()-T0>lim: continue
            ok=[]
            for ui,v,a in combos(g[0],A0,B0):
                s=b.e.snapshot()
                try: d1=dat(g,who(11),ui,[who(11),B0][a]); d2=dat(g,who(12),ui,[who(12),B0][a])
                except Exception: break
                r=b.call(who(11),d1,v); r2=b.call(who(12),d2,v) if r else None
                b.e.revert(s)
                if r and r2 and r>40000: ok.append((ui,v,a))
                if len(ok)>=3: break
            for ui,v,a in ok:
                s0=b.e.snapshot(); join=lambda i:b.call(who(100+i),dat(g,who(100+i),ui,[who(100+i),B0][a]),v)
                j=[join(i) for i in range(5)]
                if None in j: b.e.revert(s0); continue
                st='grown'; n=5; b.e.set_balance(b.a,b.e.get_balance(b.a)+10**22 if False else b.e.get_balance(b.a))
                # find working calls of each looper
                W=[]
                for dt in (0,400*86400):
                    b.t+=dt; b.n+=dt//12; b.block()
                    for ln,x in L:
                        if any(w[0]==ln for w in W): continue
                        for c in (OWN,who(100),who(5000),B0):
                            hit=0
                            for q,(ui2,v2,a2) in enumerate(combos(x[0],c,who(100))):
                                if q>40: break
                                try: d=dat(x,c,ui2,[c,who(100)][a2])
                                except Exception: break
                                s=b.e.snapshot(); r=b.call(c,d,v2); bal=b.e.get_balance(who(101)); b.e.revert(s)
                                if r and r>30000 or r and ln!=gn and r>25000: W.append((ln,x,c,d,v2,b.t,b.n)); hit=1; break
                            if hit: break
                    if len(W)==len(L): break
                t1=(b.t,b.n)
                def meas():
                    o=[]
                    for ln,x,c,d,v2,t,m in W:
                        b.t,b.n=t,m; b.block(); s=b.e.snapshot(); o.append(b.call(c,d,v2)); b.e.revert(s)
                    b.t,b.n=1_700_000_000+3600*k,18_000_000+300*k; b.block(); return o
                m0=meas()
                # refusing stranger
                for w,g0 in zip(W,m0):
                    if g0 is None: continue
                    ln,x,c,d,v2,t,m=w; bad=[]; paid=0
                    for i in range(1,5):
                        p=who(100+i)
                        if p==c: continue
                        b.t,b.n=t,m; b.block(); s=b.e.snapshot(); q0=b.e.get_balance(p); b.call(c,d,v2); up=b.e.get_balance(p)>q0; b.e.revert(s); paid|=up
                        if not up: continue
                        inf=b.e.basic(p)
                        b.e.insert_account_info(p,AccountInfo(nonce=1,code=REFUSE)); b.e.set_balance(p,10**26); r1=b.call(c,d,v2); 
                        if r1 is not None: b.e.revert(s); 
                        s=b.e.snapshot(); b.e.insert_account_info(p,AccountInfo(nonce=1,code=ACCEPT)); b.e.set_balance(p,10**26); r3=b.call(c,d,v2); b.e.revert(s)
                        b.e.insert_account_info(p,AccountInfo(nonce=1)); b.e.set_balance(p,10**26)
                        if r1 is None and r3 is not None: bad.append(i); break
                    if bad: found.append(dict(kind='BLOCK',looper=ln,grower=gn,caller='owner' if c==OWN else 'stranger',setup=k))
                    elif paid: found.append(dict(kind='PULL',looper=ln,grower=gn,caller='owner' if c==OWN else 'stranger',setup=k))
                b.t,b.n=1_700_000_000+3600*k,18_000_000+300*k; b.block()
                capped=None
                for i in range(5,45):
                    if join(i) is None: capped=i; break
                    if i==24: m1=meas()
                m2=meas() if capped is None else None
                if capped is not None: found.append(dict(kind='CAP',looper=L[0][0],grower=gn,cap=capped,setup=k))
                else:
                    for i,(ln,x,c,d,v2,t,m) in enumerate(W):
                        if None in (m0[i],m1[i],m2[i]): continue
                        s1,s2=(m1[i]-m0[i])/20,(m2[i]-m1[i])/20
                        row=dict(looper=ln,grower=gn,caller='owner' if c==OWN else 'stranger',gas=[m0[i],m1[i],m2[i]],slope=round(s2),value=v,join_gas=j[-1],setup=k,later=t>1_710_000_000)
                        if s1>400 and s2>400 and .6<s2/s1<1.7: found.append(dict(row,kind='GAS',n_block=round((30e6-m2[i])/s2)+45)); 
                        elif abs(m2[i]-m0[i])<200: found.append(dict(row,kind='SELF'))
                if os.environ.get('BRICK') and capped is None and any(x['kind']=='GAS' and x['grower']==gn and 'brick' not in x for x in found):
                    W2=[(w,x) for w in W for x in found if x['kind']=='GAS' and x['grower']==gn and x['looper']==w[0] and 'brick' not in x]
                    n=45; tb=time.time(); nxt=90
                    for w,x in W2: x['brick']='not reached'; x['reach']=45
                    while time.time()-tb<BT and n<80000 and any(x['brick']=='not reached' for _,x in W2):
                        if join(n) is None:
                            for _,x in W2:
                                if x['brick']=='not reached': x['brick']='growth stopped'; x['reach']=n
                            break
                        n+=1
                        if n>=nxt:
                            nxt=int(n*1.5)
                            for w,x in W2:
                                if x['brick']!='not reached': continue
                                x['reach']=n; ln,xx,c,d,v2,t,m=w; b.t,b.n=t,m; b.block(); s=b.e.snapshot(); r=b.call(c,d,v2,30_000_000); r9=None
                                if r is None: b.e.revert(s); s=b.e.snapshot(); r9=b.call(c,d,v2)
                                b.e.revert(s)
                                if r is None and r9: x['brick']='BRICKED'; x['gas_at']=r9
                                elif r is None: x['brick']='fails otherwise'
                                b.t,b.n=1_700_000_000+3600*k,18_000_000+300*k; b.block()
                b.e.revert(s0); done.add((gn,g[1])); break
        b.e.revert(base)
    return found,st
def one(j):
    s=open(ROOT+j['path'],encoding='utf-8',errors='replace').read(); c,v=compile_(s)
    if not c: return dict(j,st='nocompile',err=v)
    name=j['path'].rsplit('_',1)[-1][:-4]; name=j['path'].split('/')[-1][41:-4]
    cs=[c[name]] if name in c and c[name]['evm']['bytecode']['object'] else sorted((x for x in c.values() if x['evm']['bytecode']['object']),key=lambda x:-len(x['abi']))[:1]
    r,st=study(cs[0],s,j['loopers'],j['growers'])
    return dict(j,st=st,solc=v,contract=name if name in c else [k for k in c if c[k] is cs[0]][0],found=r)
if __name__=='__main__':
    inp,out,sec,i,N=sys.argv[1],sys.argv[2],float(sys.argv[3]),int(sys.argv[4]),int(sys.argv[5]); end=time.time()+sec
    J=[json.loads(l) for l in open(inp)][i::N]; f=f'{out}.{i}'; have={json.loads(l)['path'] for l in open(f)} if os.path.exists(f) else set()
    def h(*a): raise TimeoutError
    signal.signal(signal.SIGALRM,h)
    with open(f,'a') as o:
        for j in J:
            if j['path'] in have: continue
            if time.time()>end: break
            signal.alarm(60 if not BT else 280)
            try: r=one(j)
            except BaseException as e:
                if isinstance(e,KeyboardInterrupt): raise
                r=dict(j,st='EXC '+repr(e)[:100])
            signal.alarm(0); o.write(json.dumps(r)+'\n'); o.flush()

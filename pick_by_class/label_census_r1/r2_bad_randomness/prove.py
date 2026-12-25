"""Does the judged function decide an outcome for a stranger? Proof by running, no AI verdict.
Compile the contract twice: as published, and with every chain attribute inside the judged function replaced by a constant ("pinned").
Random owner / stranger set-up calls, then one call by a stranger (plain account) repeated from the same state in blocks that differ only in prevrandao,
timestamp (+12 s) or number (+1). PROVEN if the published version gives a different token id, token amount, token receiver or ETH payout, while the
pinned version, after the same calls, gives the same outcome in all these blocks. STATE if only storage/other logs differ in that way.
python -I prove.py jobs.jsonl out.jsonl seconds_per_contract"""
import sys,json,re,random,subprocess,time,os
from multiprocessing import Pool
sys.path.insert(0,'/home/user/w');sys.path.insert(0,'/mnt/project-files/v2.4/grading_context')
import pyrevm
from eth_abi import encode,decode
from eth_utils import keccak
from flat import flat
SD='/home/user/w/solc/';VS=sorted(tuple(map(int,v.split('.'))) for v in os.listdir(SD) if re.fullmatch(r'\d+\.\d+\.\d+',v))
OWN='0x'+'a1'*20;ST='0x'+'b2'*20;ST2='0x'+'c3'*20;NOW=1700000000
def ok(v,p):
    for alt in p.split('||'):
        g=True
        for op,x in re.findall(r'(\^|~|>=|<=|>|<|=)?\s*v?(\d+\.\d+(?:\.\d+)?)',alt):
            y=tuple(map(int,(x+'.0' if x.count('.')==1 else x).split('.')))
            g&={'^':v>=y and v[:2]==y[:2],'~':v>=y and v[:2]==y[:2],'>=':v>=y,'<=':v<=y,'>':v>y,'<':v<y}.get(op,v==y)
        if g: return True
    return False
def pin(f):
    f=re.sub(r'(?:block\s*\.\s*)?\bblockhash\s*\((?:[^()]|\([^()]*\))*\)','bytes32(uint256(7))',f)
    f=re.sub(r'block\s*\.\s*(difficulty|prevrandao|timestamp)|\bnow\b','uint256(1700000000)',f)
    return re.sub(r'block\s*\.\s*coinbase','address(uint160(7))',re.sub(r'block\s*\.\s*number','uint256(18000000)',f))
def comp(src,name,pr):
    vs=[v for v in VS if all(ok(v,p) for p in pr)]
    for v in vs[::-1][:1]+vs[:1]:
        j={'language':'Solidity','sources':{'a.sol':{'content':src}},'settings':{'optimizer':{'enabled':True,'runs':1},'outputSelection':{'*':{'*':['abi','evm.bytecode.object']}}}}
        try: o=json.loads(subprocess.run([SD+'.'.join(map(str,v))],input=json.dumps(j),capture_output=True,text=True,timeout=60).stdout) if 0 else json.loads(subprocess.run([SD+'.'.join(map(str,v)),'--standard-json'],input=json.dumps(j),capture_output=True,text=True,timeout=60).stdout)
        except Exception: continue
        c=(o.get('contracts') or {}).get('a.sol',{}).get(name)
        if c and c.get('evm') and c['evm']['bytecode']['object'] and '__' not in c['evm']['bytecode']['object']: return c['abi'],bytes.fromhex(c['evm']['bytecode']['object'])
def ty(i): return '('+','.join(ty(c) for c in i['components'])+')'+i['type'][5:] if i['type'].startswith('tuple') else i['type']
def val(t,r,P):
    m=re.match(r'(.*)\[(\d*)\]$',t)
    if m: return [val(m[1],r,P) for _ in range(int(m[2]) if m[2] else r.choice([1,1,2,3]))]
    if t[0]=='(':
        d=0;c='';o=[]
        for x in t[1:-1]:
            if x==',' and d==0: o.append(c);c='';continue
            d+=(x=='(')-(x==')');c+=x
        return tuple(val(x,r,P) for x in o+[c] if x)
    if t=='address': return r.choice([OWN,ST,ST,ST2,P['self']])
    if t=='bool': return r.random()<.75
    if t=='string': return r.choice(['a','ipfs://x/'])
    if t=='bytes': return b'' if r.random()<.6 else b'\x01'*32
    if t.startswith('bytes'): return b'\x01'*int(t[5:])
    b=int(re.sub(r'\D','',t) or 256);x=r.choice([0,1,1,1,2,3,5,10,20,100]+[r.choice(P['num']) for _ in range(6)]);return min(x,2**(b-1)-1)
BL=[dict(),dict(prevrandao=b'\x55'*32),dict(prevrandao=b'\x99'*32),dict(timestamp=NOW+12),dict(number=18000001),dict(timestamp=NOW+36,number=18000003,prevrandao=b'\x77'*32)]
def benv(k): 
    d=dict(number=18000000,timestamp=NOW,prevrandao=b'\x11'*32,difficulty=7);d.update(k);return pyrevm.BlockEnv(**d)
T7=keccak(b'Transfer(address,address,uint256)');TS=keccak(b'TransferSingle(address,address,address,uint256,uint256)');TB=keccak(b'TransferBatch(address,address,address,uint256[],uint256[])')
def out(e,bal):
    v=[];s=[]
    for l in e.result.logs:
        tp=[bytes.fromhex(t[2:]) if isinstance(t,str) else bytes(t) for t in l.topics];d=l.data[1] if isinstance(l.data,tuple) else l.data;x=(str(l.address),tuple(tp),bytes(d));s.append(x)
        if tp and tp[0] in(T7,TS,TB): v.append(x)
    v.append(tuple(e.get_balance(a)-b for a,b in bal.items()))
    return v,s
def one(j):
    t0=time.time();src=j['src'];fn=j['fn'];R=dict(id=j['id'],res='',tries=0)
    pr=re.findall(r'pragma\s+solidity\s+([^;]+);',src);fl=flat(src);a=fn if fn in fl else None
    if a is None: R['res']='function text not found';return R
    A=comp(fl,j['contract'],pr);B=comp(fl.replace(fn,pin(fn)),j['contract'],pr)
    if not A or not B: R['res']='does not compile' if not A else 'pinned does not compile';return R
    abi=A[0];F=[x for x in abi if x['type']=='function' and x['stateMutability'] not in('view','pure')] if abi and all('stateMutability' in x for x in abi if x['type']=='function') else [x for x in abi if x['type']=='function' and not x.get('constant')]
    G=[x for x in abi if x['type']=='function' and x not in F and not x['inputs'] and [o['type'] for o in x.get('outputs',[])]==['uint256']]
    con=[x for x in abi if x['type']=='constructor'];r=random.Random(5);names=set(j['entries'])
    lits=[int(float(n)*{'ether':10**18,'finney':10**15,'days':86400,'':1,'gwei':10**9}[u or '']) for n,u in re.findall(r'\b(\d+(?:\.\d+)?)\s*(ether|finney|gwei|days)?\b',fl) if len(n)<20]
    P=dict(self=ST,num=[NOW,NOW-1000,NOW+10**6,10**18,10**17]+lits[:400])
    sel=lambda x:keccak((x['name']+'('+','.join(ty(i) for i in x['inputs'])+')').encode())[:4]
    E=[x for x in F if x['name'] in names]
    if not E: R['res']='no stranger entry in abi';return R
    lim=j['sec'];best=None
    while time.time()-t0<lim:
        P['self']=ST;args=[val(ty(i),r,P) for i in con[0]['inputs']] if con else []
        evs=[]
        try:
            for code in(A[1],B[1]):
                e=pyrevm.EVM();[e.set_balance(x,10**24) for x in(OWN,ST,ST2)];e.set_block_env(benv({}))
                c=e.deploy(OWN,code+(encode([ty(i) for i in con[0]['inputs']],args) if con else b''));evs.append((e,c))
        except Exception as x: R['last']='deploy '+str(x)[:60];R['tries']+=1;continue
        P['self']=evs[0][1]
        for g in G[:40]:
            try: P['num'].append(int.from_bytes(evs[0][0].message_call(OWN,evs[0][1],calldata=sel(g),gas=1000000,is_static=True)[:32],'big'))
            except Exception: pass
        for step in range(150):
            if time.time()-t0>lim: break
            x=r.choice(E) if r.random()<.35 else r.choice(F);strg=x in E or r.random()<.25;who=ST if strg else OWN
            try: data=sel(x)+encode([ty(i) for i in x['inputs']],[val(ty(i),r,P) for i in x['inputs']])
            except Exception: continue
            pay=x.get('stateMutability')=='payable' or x.get('payable')
            v=r.choice([0]+[n for n in(r.choice(P['num']) for _ in range(3)) if n<10**20]+[10**17,10**18]) if pay else 0
            R['tries']+=1
            if x in E:
                O=[]
                for e,c in evs:
                    o=[]
                    for k in BL:
                        s=e.snapshot();e.set_block_env(benv(k));bal={a:e.get_balance(a) for a in(ST,ST2,OWN,c)}
                        try: e.message_call(ST,c,calldata=data,value=v,gas=8000000);z=out(e,bal)
                        except Exception as ex: z=None
                        o.append(z);e.revert(s);e.set_block_env(benv({}))
                    O.append(o)
                if O[0][0] and O[1][0]:
                    R['entry_ok']=R.get('entry_ok',0)+1
                    good=[i for i in range(len(BL)) if O[0][i] and O[1][i]]
                    for q,name in((0,'PROVEN'),(1,'STATE')):
                        A0={repr(O[0][i][q]) for i in good};B0={repr(O[1][i][q]) for i in good}
                        if len(A0)>1 and len(B0)==1:
                            if name=='PROVEN': return dict(R,res=name,entry=x['name'],value=str(v),blocks=[BL[i] and list(BL[i]) for i in good])
                            best=x['name']
            for e,c in evs:
                try: e.message_call(who,c,calldata=data,value=v,gas=8000000)
                except Exception: pass
    R['res']='STATE' if best else ('entry never succeeds' if not R.get('entry_ok') else 'no difference');R['entry']=best;return R
def safe(j):
    try: return one(j)
    except BaseException as x: return dict(id=j['id'],res='error '+repr(x)[:120])
if __name__=='__main__':
    J=[dict(json.loads(l),sec=float(sys.argv[3])) for l in open(sys.argv[1])]
    with Pool(4) as p,open(sys.argv[2],'w') as o:
        for r in p.imap_unordered(safe,J,chunksize=1): o.write(json.dumps(r)+'\n');o.flush()

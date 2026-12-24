"""spy.py CAND OUT SEC I N : a stranger calls the function; every outside contract is a spy that records what it was sent.
CTU: he hands over a target and call data; the spy must receive exactly that data. TOD: the minimum in the recorded swap call is read."""
import sys,json,re,time,signal,os
sys.path.insert(0,'/home/user/w'); import mine as M
from mine import *
LOGGER='0x'+'dd'*19+'03'
SPY=bytes.fromhex('36 5f 5f 37 5f 5f 36 5f 5f 73'.replace(' ','')+'dd'*19+'03'+'5af150'+'3660a010'+'60','')if 0 else None
a='365f5f37'+'5f5f365f5f73'+'dd'*19+'03'+'620f4240f150'+'3660a010'
ones='60016140005260016140205260016140405260606140 00f3'.replace(' ','')
off=len(a)//2+3+len(ones)//2
arr='5b'+'6020614000526003614020526706f05b59d3b20000614040526706f05b59d3b20000614060526706f05b59d3b200006140805260a0614000f3'
M.MOCKCODE=bytes.fromhex(a+'60%02x57'%off+ones+arr)
SW={'38ed1739':1,'7ff36ab5':0,'18cbafe5':1,'5c11d795':1,'b6f9de95':0,'791ac947':1,'414bf389':6,'04e45aaf':5}
TGT='0x'+'ee'*19+'04'
PAYLOAD=bytes.fromhex('5ec0de01')+b'\x77'*40
def mkval(p,me,ad,k,by,uis):
    t=p['type']
    if t.endswith(']'):
        n=re.search(r'\[(\d*)\]$',t)[1]; q=dict(p,type=t[:t.rindex('[')]); return [mkval(q,me,ad,k,by,uis) for _ in range(int(n) if n else 1)]
    if t.startswith('tuple'): return tuple(mkval(c,me,ad,k,by,uis) for c in p['components'])
    if t=='bytes': return by
    if t=='address': return ad(p)
    if t.startswith('uint'):
        k[0]+=1; b=int(t[4:] or 256); return (uis+k[0] if uis>9 else uis)%(1<<b)
    return val(p,me,1,ad(p))
def boxes(con):
    ctor=next((f['inputs'] for f in con['abi'] if f.get('type')=='constructor'),[]); code=con['evm']['bytecode']['object']
    ad=any('address' in typ(p) for p in ctor)
    for adr in ([(MOCK,OWN),(OWN,MOCK)] if ad else [(OWN,)]):
        b=Box(code,ctor,adr=adr)
        if b.a is None: continue
        b.e.insert_account_info(LOGGER,AccountInfo(nonce=1,code=bytes.fromhex('365f5f3733365fa100'))); b.e.set_balance(b.a,10**22); b.e.insert_account_info(TGT,AccountInfo(nonce=1,code=M.MOCKCODE))
        yield b
def ents(con,names):
    ids=con['evm']['methodIdentifiers']
    for f in con['abi']:
        if f.get('type')=='function' and f['name'] in names and (f.get('stateMutability') or '') not in('view','pure') and not f.get('constant'):
            s=ids.get(f['name']+'('+','.join(map(typ,f['inputs']))+')')
            if s: yield f,bytes.fromhex(s)
def logs(b,r):
    if r is None: return []
    o=[]
    for l in b.e.result.logs:
        if l.address.lower()==LOGGER:
            d=l.data; d=d[1] if isinstance(d,tuple) else d; o.append((l.topics[0][-40:] if isinstance(l.topics[0],str) else bytes(l.topics[0]).hex()[-40:],bytes(d)))
    return o
def pv(f): return f.get('payable') or f.get('stateMutability')=='payable'
def ctu(con,names):
    out={}
    for b in boxes(con):
        for setup in (0,1):
            if setup:
                for f in con['abi']:
                    if f.get('type')=='function' and KW.match(f['name']):
                        try: b.call(OWN,bytes.fromhex(con['evm']['methodIdentifiers'][f['name']+'('+','.join(map(typ,f['inputs']))+')'])+encode([typ(p) for p in f['inputs']],[val(p,OWN,1,OWN) for p in f['inputs']]))
                        except Exception: pass
            for f,s in ents(con,names):
                for c,role in ((who(7),'stranger'),(OWN,'owner')):
                    key=(f['name'],role)
                    if key in out: continue
                    for ui in (0,1,2_000_000_000,10**15):
                        for v in ((0,10**15) if pv(f) else (0,)):
                            for tgt in ('all','named'):
                                ad=(lambda p:TGT) if tgt=='all' else (lambda p:TGT if re.search(r'to$|target|dest|call|contract|addr|router|exchange|swap|spender|impl',p.get('name','').lower()) else c)
                                try: d=s+encode([typ(p) for p in f['inputs']],[mkval(p,c,ad,[0],PAYLOAD,ui) for p in f['inputs']])
                                except Exception: continue
                                k=b.e.snapshot(); r=b.call(c,d,v); L=logs(b,r); b.e.revert(k)
                                for w,x in L:
                                    if x==PAYLOAD:
                                        kind='DELEGATE' if w==b.a[2:].lower() else 'CALL' if w==TGT[2:] else 'FIXED' if w==MOCK[2:] else 'CLONE'
                                        asks=any(c[2:] in y.hex() and y[:4].hex() not in('23b872dd','70a08231','dd62ed3e','095ea7b3','a9059cbb') and y!=PAYLOAD for w2,y in L)
                                        out[key]=kind+('_ASKS' if asks else '')
                                if key in out: break
                            if key in out: break
                        if key in out: break
    R=[]
    for n in names:
        s,o=out.get((n,'stranger')),out.get((n,'owner'))
        if s: R.append(dict(function=n,label=1,how=s))
        elif o: R.append(dict(function=n,label=0,how='OWNER_'+o))
    return R
def tod(con,names):
    out={}
    for b in boxes(con):
        for f,s in ents(con,names):
            for ui in (10**15,):
                for v in ((10**17,0) if pv(f) else (0,)):
                    for A in (MOCK,0):
                        if f['name'] in out and out[f['name']][0]=='CALLER_MIN': break
                        c=who(7); k0=[0]
                        ad=(lambda p:c if re.search(r'to$|recip|receiver|user|benef|ref|account|owner|from',p.get('name','').lower()) else MOCK) if A else (lambda p:c)
                        try: d=s+encode([typ(p) for p in f['inputs']],[mkval(p,c,ad,k0,b'',ui) for p in f['inputs']])
                        except Exception: continue
                        k=b.e.snapshot(); r=b.call(c,d,v); L=logs(b,r); b.e.revert(k)
                        paid=v>0 or any(x[:4].hex()=='23b872dd' and x[16:36].hex()==c[2:] for w,x in L)
                        for w,x in L:
                            q=SW.get(x[:4].hex())
                            if q is None: continue
                            m=int.from_bytes(x[4+32*q:36+32*q],'big'); kind='CALLER_MIN' if ui<m<=ui+k0[0] and paid else 'ZERO' if m<=1 else 'OTHER'
                            out[f['name']]=(kind,m,paid); break
    return [dict(function=n,label=0 if k=='CALLER_MIN' else 1 if k=='ZERO' else None,how=k,paid=p) for n,(k,m,p) in out.items()]
def one(j,mode):
    s=open(ROOT+j['path'],encoding='utf-8',errors='replace').read(); c,v=compile_(s)
    if not c: return dict(j,st='nocompile',err=v)
    name=j['path'].split('/')[-1][41:-4]
    con=c[name] if name in c and c[name]['evm']['bytecode']['object'] else sorted((x for x in c.values() if x['evm']['bytecode']['object']),key=lambda x:-len(x['abi']))[0]
    if '__' in con['evm']['bytecode']['object']: return dict(j,st='nolink')
    r=(ctu if mode=='ctu' else tod)(con,j['fns']); return dict(j,st='ok' if r else 'silent',solc=v,found=r)
if __name__=='__main__':
    mode,inp,out,sec,i,N=sys.argv[1],sys.argv[2],sys.argv[3],float(sys.argv[4]),int(sys.argv[5]),int(sys.argv[6]); end=time.time()+sec
    def h(*a): raise TimeoutError
    signal.signal(signal.SIGALRM,h); f=f'{out}.{i}'; have={json.loads(l)['path'] for l in open(f)} if os.path.exists(f) else set()
    with open(f,'a') as o:
        for j in [json.loads(l) for l in open(inp)][i::N]:
            if j['path'] in have: continue
            if time.time()>end: break
            signal.alarm(45)
            try: r=one(j,mode)
            except Exception as e: r=dict(j,st='EXC '+repr(e)[:80])
            signal.alarm(0); o.write(json.dumps(r)+'\n'); o.flush()

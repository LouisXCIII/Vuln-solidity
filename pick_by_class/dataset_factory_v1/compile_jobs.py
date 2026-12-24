"""compile.py LIST SRC_DIR OUT.jsonl: one job per contract: creation code, ABI, uint arithmetic sites by program counter."""
import sys,re,json,os,subprocess
from multiprocessing import Pool
HERE=os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0,os.path.join(HERE,'..','rare_class_v1','build'))
from flat import flat
# SOLC_BINS: one compiler binary per version, named 0.4.24 and so on
SOLC=os.environ['SOLC_BINS'].rstrip('/')+'/'; V=sorted(tuple(map(int,x.split('.'))) for x in os.listdir(SOLC)); V=[v for v in V if v>=(0,4,12)]
def spec(p,v):
    ok=True
    for op,x in re.findall(r'(\^|~|>=|<=|>|<|=)?\s*v?(\d+\.\d+(?:\.\d+)?)',p):
        t=tuple(map(int,x.split('.'))); t=t+(0,) if len(t)==2 else t
        ok&={'^':v>=t and v[:2]==t[:2],'~':v>=t and v[:2]==t[:2],'>=':v>=t,'<=':v<=t,'>':v>t,'<':v<t}.get(op,v==t)
    return ok
def pick(s):
    ps=re.findall(r'^\s*pragma\s+solidity\s*([^;]+);',s,re.M); f=[v for v in V if all(any(spec(a,v) for a in p.split('||')) for p in ps)]
    return ([f[-1]]+([f[0]] if f[0]!=f[-1] else [])) if f else []
def comp(s,v,t=25):
    inp={'language':'Solidity','sources':{'a.sol':{'content':s.replace('SPDX-License-Identifier','SPDX_')}},'settings':{'optimizer':{'enabled':False},
      'outputSelection':{'*':{'':['ast','legacyAST'],'*':['abi','evm.bytecode.object','evm.deployedBytecode.object','evm.deployedBytecode.sourceMap','evm.methodIdentifiers']}}}}
    if v>=(0,8,20): inp['settings']['evmVersion']='shanghai'
    try: r=subprocess.run([SOLC+'%d.%d.%d'%v,'--standard-json'],input=json.dumps(inp).encode(),capture_output=True,timeout=t); o=json.loads(r.stdout)
    except subprocess.TimeoutExpired: return None,'timeout'
    except Exception: return None,'crash'
    c=(o.get('contracts') or {}).get('a.sol')
    if c and any(((x.get('evm') or {}).get('bytecode') or {}).get('object') for x in c.values()): return o,''
    return None,([x for x in o.get('errors') or [] if x.get('severity')=='error'] or [{}])[0].get('message','none')[:80]
OPS={'+':1,'*':2,'-':3}
def walk(n,f,fn=None,un=False):
    if isinstance(n,list):
        for x in n: walk(x,f,fn,un)
    elif isinstance(n,dict):
        t=n.get('nodeType')
        if t=='FunctionDefinition': fn=n
        if t=='UncheckedBlock': un=True
        if t: f(n,fn,un)
        for k,v in n.items():
            if isinstance(v,(dict,list)) and k!='typeDescriptions': walk(v,f,fn,un)
def pcs(code,smap):
    b=bytes.fromhex(re.sub(r'__.{38}','00'*20,code)); i=0;k=0;cur=['','','',''];M=smap.split(';')
    while i<len(b):
        if k<len(M):
            for q,x in enumerate(M[k].split(':')[:4]):
                if x: cur[q]=x
        else: break
        yield i,b[i],cur[0]+':'+cur[1]
        i+=1+(b[i]-0x5f if 0x60<=b[i]<=0x7f else 0); k+=1
def one(a):
    p,src=a; adr=p.split('/')[-1][:40].lower(); name=p.split('/')[-1][41:-4]; f=f'{src}/{adr}.sol'; r=dict(path=p,adr=adr,name=name)
    if not os.path.exists(f): return dict(r,st='nofile')
    s=open(f,encoding='utf-8',errors='replace').read(); vs=pick(s)
    if not vs: return dict(r,st='nosolc')
    text=None; e=''
    for v,tx in [(v,x) for x in (re.sub(r'^[ \t]*import\s[^;]*;',lambda m:re.sub(r'[^\n]',' ',m[0]),s,flags=re.M),None) for v in vs]:
        if tx is None:
            try: tx=flat(s)
            except Exception: break
        o,e=comp(tx,v)
        if o: text=tx; break
        if e=='timeout': break
    if text is None: return dict(r,st='nocompile',err=e)
    c=o['contracts']['a.sol']; c=c.get(name)
    if not c or not ((c.get('evm') or {}).get('bytecode') or {}).get('object'): return dict(r,st='nocontract')
    ev=c['evm']
    if '__' in ev['bytecode']['object']: return dict(r,st='nolink')
    A=o['sources']['a.sol'].get('ast'); S={}; FN=[]; U8=text.encode()
    def g(n,fn,un):
        t=n['nodeType']
        if t=='FunctionDefinition': FN.append((n['src'],n.get('name') or n.get('kind') or ''))
        if v>=(0,8,0) and not un or fn is None: return
        op=n.get('operator')
        ty=(n.get('typeDescriptions') or {}).get('typeString') or ''
        if t=='Assignment' and op in('+=','-=','*='): op=op[0]
        elif t=='UnaryOperation' and op in('++','--'): op=op[0]
        elif t!='BinaryOperation' or op not in OPS: return
        m=re.fullmatch(r'uint(\d+)',ty)
        if m: S[':'.join(n['src'].split(':')[:2])]=(OPS[op],int(m[1]),n['src'],fn['src'],fn.get('name') or fn.get('kind') or '')
    walk(A,g)
    sites=[]
    for pc,op,src2 in pcs(ev['deployedBytecode']['object'],ev['deployedBytecode'].get('sourceMap') or ''):
        x=S.get(src2)
        if x and x[0]==op: sites.append([pc,op,x[1],x[2],x[3],x[4]])
    return dict(r,st='ok',solc='%d.%d.%d'%v,abi=c['abi'],ids=ev['methodIdentifiers'],code=ev['bytecode']['object'],sites=sites,fns=FN,text=text)
if __name__=='__main__':
    # compile_jobs.py LIST SRC OUT [SEEN.txt]: SEEN keeps the hash of every source already run, so that an exact copy is not run again
    L=[l.strip() for l in open(sys.argv[1]) if l.strip()]; import collections,hashlib; C=collections.Counter(); seen=set(); fs=sys.argv[4] if len(sys.argv)>4 else None
    if fs and os.path.exists(fs): seen=set(open(fs).read().split())
    old=len(seen); K=[]
    for p in L:
        f=f'{sys.argv[2]}/{p.split("/")[-1][:40].lower()}.sol'
        if os.path.exists(f):
            t=re.sub(r'//[^\n]*|/\*[\s\S]*?\*/','',open(f,encoding='utf-8',errors='replace').read()); h=hashlib.md5((p.split('/')[-1][41:]+re.sub(r'\s+','',t)).encode()).hexdigest()
            if h in seen: C['exact copy']+=1; continue
            seen.add(h)
        K.append(p)
    L=K
    with Pool(4) as p, open(sys.argv[3],'w') as o:
        for r in p.imap_unordered(one,[(l,sys.argv[2]) for l in L],4): C[r['st']]+=1; o.write(json.dumps(r)+'\n')
    print(dict(C))
    if fs: open(fs,'w').write('\n'.join(sorted(seen)))

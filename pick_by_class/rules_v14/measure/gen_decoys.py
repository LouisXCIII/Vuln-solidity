# decoys whose answer is known without an AI verdict. Pages are rendered exactly like alerts (all helpers shown).
import sys,json,random,re,subprocess,gzip;sys.path.insert(0,'bin')
import ctx as C;R=C.R
rnd=random.Random(20261223)
D=[]
def add(cls,code,truth,source): D.append(dict(id='d%03d'%len(D),**{'class':cls},code=code,context='',truth=truth,source=source))
def page(x):
    F,v=C.load(x['id']);con,fn=C.find(F,x);return C.render(F,con,fn,v,60000,ts=x['pid'][0]=='T')[0],F,con,fn,v
ex=json.load(open('fresh.exec.json')); hits=json.load(open('fresh_v14.hits.json')); live={(x['id'],x['fsrc']) for x in hits}
pick={(x['id'],x['fsrc']):i for i,x in enumerate(json.load(open('fresh.pick.json')))}
st=[x for x in ex if x['exec'][0]=='STALE' and x['exec'][1].get('forced',9)<=2 and (x['id'],x['fsrc']) in live]; rnd.shuffle(st)
used=set(); vp=[x for x in st if not(x['id'] in used or used.add(x['id']))]
for x in vp[:30]: add('Reentrancy',page(x)[0],'VULN','EVM: second entry passes the same checks, at most 2 forced branches; '+x['id'])
rest=vp[30:]
LOCK='modifier nonReentrant() {\n    require(_status != 2, "ReentrancyGuard: reentrant call");\n    _status = 2;\n    _;\n    _status = 1;\n}\n'
SIG=re.compile(r'(// the function to judge[^\n]*\n\s*function\s+\w+\s*\([^)]*\)\s*(?:public|external))')
n=0
for x in rest:
    if n>=30: break
    t=page(x)[0]; m=SIG.search(t)
    if not m: continue
    t=t[:m.end()]+' nonReentrant'+t[m.end():]
    t=t.replace('// functions and modifiers it uses\n','// functions and modifiers it uses\n'+LOCK,1).replace('// state\n','// state\nuint256 private _status = 1;\n',1); n+=1
    add('Reentrancy',t,'SAFE','real alert with a lock added; '+x['id'])
used={d['source'].split('; ')[-1] for d in D}
# same functions with the receiver hook removed: _safeMint -> _mint. Re-walked by the compiler AST: no external call may remain.
jobs=[];keep={}
for x in st:
    if x['pid']!='REEN_V14_HOOK': continue
    F,v=C.load(x['id']);con,fn=C.find(F,x);src=open('norm/'+x['id']+'.sol',encoding='utf-8',errors='replace').read()
    if '// ERC721A' in src or not re.search(r'\b_safeMint\s*\(',F.text(fn)): continue
    b=src.encode();a,k=map(int,fn['src'].split(':')[:2]); new=re.sub(r'\b_safeMint\s*\(','_mint(',b[a:a+k].decode()).encode()
    i='nh_'+x['id'];open('norm/'+i+'.sol','wb').write(b[:a]+new+b[a+k:]);keep[i]=x
    jobs.append(dict(id=i,path='norm/'+i+'.sol',src=x['path'],versions=[v]))
open('nh.jobs','w').write('\n'.join(map(json.dumps,jobs))+'\n')
subprocess.run('for i in 0 1 2; do node --no-warnings bin/compile_worker.js nh.jobs ast $i 3 2>/dev/null & done; wait',shell=True)
n=0
for i,x in keep.items():
    if 'ast' not in json.load(gzip.open('ast/'+i+'.json.gz')): continue
    F,v=C.load(i);con=next(c for c in F.top if c['name']==x['contract']);fn=next((f for f in R.entries(F,con) if f.get('name')==x['function'] and len(R._params(f))==x['nparams']),None)
    if not fn: continue
    t,left,r=C.render(F,con,fn,v,60000)
    if any(e['k'] in('XCALL','ASM_CALL') for e in r.ev) or left: continue
    n+=1
    if n<=16: add('Reentrancy',t,'SAFE','real alert with _safeMint replaced by _mint; no external call left in the AST; '+x['id'])
print('no-hook',n)
# rule errors found in the last round, answer from the trace recorded in the README
for i,why in ((59,'random branch cannot be reached'),(75,'random branch cannot be reached'),(201,'check only gets easier'),(243,'second mint asks for the same id')):
    x=json.load(open('fresh.pick.json'))[i]; add(x['cls'],page(x)[0],'SAFE','traced rule error: '+why+'; '+x['id'])
loop=lambda c:bool(re.search(r'\b(?:for|while)\s*\([\s\S]*?(?:[mM]int\w*|call)\s*[\({]',c.split('// functions and modifiers')[0]))
pool=json.load(open('decoy_pool.json'))+json.load(open('lock_pool.json'))
one=lambda xs:list({(re.sub(r'\W','',x['code'])[200:500]):x for x in xs}.values())
o=[x for x in one([x for x in pool if x['tag']=='order']) if not loop(x['code'])];rnd.shuffle(o)
for x in o[:10]: add('Reentrancy',x['code'],'SAFE','no storage write after the external call, call not in a loop; '+x['id0'])
old={json.loads(l)['source'].split('; ')[-1] for f in('decoys.jsonl','decoys2.jsonl') for l in open(f)}
dl=one([x for x in pool if x['tag']=='deadline' and x['id0'] not in old]);rnd.shuffle(dl);seen=set()
for x in dl:
    if x['id0'] in seen or len(seen)>=46: continue
    seen.add(x['id0']);add('Timestamp',x['code'],'SAFE','time only compared with a stored start / end; '+x['id0'])
# a timestamp hash that is only stored or logged: no % in anything it reaches, nothing paid
n=0;js=[json.loads(l) for l in open('fresh.jobs')];rnd.shuffle(js);c={json.loads(l)['path'] for l in open('fresh.jsonl') if json.loads(l)['t']}
import os
for j in js:
    if n>=30: break
    if j['src'] not in c or not os.path.exists('ast/'+j['id']+'.json.gz'): continue
    try: F,v=C.load(j['id'])
    except Exception: continue
    hit=False
    for con in F.top:
        for fn in R.entries(F,con):
            if hit: break
            try: r=C.Rec(F,con,fn)
            except Exception: continue
            al=[e.get('at',frozenset()) for e in r.ev]
            if not any('HTS' in e['at'] for e in r.ev if e['k']=='WRITE'): continue
            t,left,_=C.render(F,con,fn,v,60000,ts=True)
            if '%' in t or left or len(t)>7000 or any('HTS' in e['at'] for e in r.ev if e['k']=='COND') or any(e['k']=='PAY' for e in r.ev) or re.search(r'uint\w*\s*\(\s*(?:keccak|sha3)|==\s*(?:now|block\.timestamp)|(?:now|block\.timestamp)\s*==|minutes|seconds|random|mod\(|seed|offset|inertia|dna|token_?hash|_hash\[|entropy|game',t,re.I): continue
            hit=True;n+=1;add('Timestamp',t,'SAFE','timestamp hash only stored as an id: no reduction, no payment, no branch on it (AST); '+j['id'])
print('ids',n)
inp={k for k in pick}; tv=[x for x in hits if x['pid'][0]=='T' and (x['id'],x['fsrc']) not in inp and not x['auth']]; rnd.shuffle(tv);seen=set(json.load(open('tv_drop.json')))
eth=re.compile(r'(?:msg\.sender|winner|payable\([^)]*\))\.(?:transfer|send|call)\b')
k={'eth':0,'mint':0}
for x in tv:
    q='eth' if eth.search(x['sink']) else 'mint' if 'gate'==x['why'] or x['why']=='target' else None
    if not q or x['id'] in seen or k[q]>=18: continue
    t=page(x)[0]
    if len(t)>12000: continue
    seen.add(x['id']);k[q]+=1;add('Timestamp',t,'VULN','timestamp hash reduced with % decides the payment (AST), read by Claude; '+x['id'])
from collections import Counter
print(Counter((d['class'],d['truth'],d['source'].split(';')[0][:60]) for d in D),Counter((d['class'],d['truth']) for d in D),len(D),sum(len(d['code']) for d in D)//4)
open('decoys_v2.jsonl','w').write('\n'.join(map(json.dumps,D))+'\n')

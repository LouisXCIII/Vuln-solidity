# decoys.py : dev1.hits + s*.jsonl + p*.jsonl -> decoys.jsonl ; pages are rendered exactly like alerts
import sys,json,random,re,glob,subprocess,os,gzip
sys.path[:0]=['rule','.']; sys.setrecursionlimit(8000)
import facts as F,int_dos as I,ctx
sys.path.insert(0,'/home/user/ref/pick_by_class/rules_v14/measure')
import importlib.util as il
sp=il.spec_from_file_location('smp','/home/user/ref/pick_by_class/rules_v14/measure/sample.py'); S=il.module_from_spec(sp); sp.loader.exec_module(S)
rnd=random.Random(20261226); D=[]
def add(cls,code,truth,src):
    if len(code)<20000 and '// not shown' not in code: D.append(dict(id='d%03d'%len(D),**{'class':cls},code=code,context='',truth=truth,source=src)); return True
def onecl(h):
    c=S.clusters(h); o={}
    for x,k in zip(h,c): o.setdefault(k,x)
    v=list(o.values()); rnd.shuffle(v); return v
H=json.load(open('dev.exec')); bad=set(json.load(open('dev_wrong.json')))
H=[h for h in H if h['pid']+h['fh'] not in bad]
I_=onecl([h for h in H if h['pid'][:3]=='INT']); P=onecl([h for h in H if h['pid'][:3]=='DOS'])
for h in I_:
    if h.get('exec')=='CONFIRMED': add('IntegerOU',ctx.render(h),'VULN','overflow seen when the byte code runs; '+h['id'])
for h in P: add('DoS',ctx.render(h),'VULN','compiler tree plus Claude reading: %s; %s'%(h['pid'],h['id']))
M=onecl([h for h in json.load(open('mut.exec')) if h['exec']=='CONFIRMED'])
for h in M[:16]: add('IntegerOU',ctx.render(h),'VULN','real function with one bound check deleted, overflow seen when the byte code runs; '+h['id'])
# repaired copies
jobs,keep=[],{}
for h in P:
    if h['pid'] not in('DOS_V14_KING','DOS_V14_PAYLOOP'): continue
    b=open('norm/'+h['id']+'.sol','rb').read(); a,k=map(int,h['nsrc'].split(':')[:2]); t=b[a:a+k].decode()
    n=re.sub(r'\.transfer\(','.send(',t)
    if n==t: continue
    ed=[(a,a+k,n.encode())]
    if h['pid'].endswith('LOOP'):                                 # the list is bounded too
        m=re.match(r'S:(\w+)\[\*\](?:\.\w+)?$',h['ev']['slot']); u,v=ctx.load(h['id']); con=next(c for c in u.leaves if c['src']==h['csrc']); leaf=F.Leaf(u,con)
        if not m or 'FortunaDraw' not in h['id']: continue            # the only list whose length the contract itself limits
    for x,y,z in sorted(ed,reverse=True): b=b[:x]+z+b[y:]
    i='rep_'+h['id'][:60]; open('norm/'+i+'.sol','wb').write(b); keep[i]=h; jobs.append(dict(id=i,path='norm/'+i+'.sol',src='',versions=[h['version']]))
open('rep.jobs','w').write('\n'.join(map(json.dumps,jobs))+'\n')
for i in keep:
    if os.path.exists('ast/'+i+'.json.gz'): os.remove('ast/'+i+'.json.gz')
subprocess.run(['node','--no-warnings','compile_worker.js','rep.jobs','ast','0','1'],stderr=subprocess.DEVNULL)
for i,h in keep.items():
    if 'ast' not in json.load(gzip.open('ast/'+i+'.json.gz')): print('no compile',i); continue
    u,v=ctx.load(i); con=next(c for c in u.leaves if c['name']==h['contract']); leaf=F.Leaf(u,con)
    f=next(f for f in leaf.entries if (f.get('name') or f.get('kind') or 'fallback')==h['function'] and len(F.params_of(f))==h['nparams'])
    add('DoS',ctx.render(dict(id=i,csrc=con['src'],fsrc=f['src'],ev=h['ev'])),'SAFE','real alert repaired (send instead of transfer%s); %s'%(', list limited to 300 by the contract' if h['pid'].endswith('LOOP') else '',h['id']))
def pool(pat): return onecl([json.loads(l) for f in sorted(glob.glob(pat)) for l in open(f)])
owner=re.compile(r'owner|admin|only|minter|govern|auth',re.I)
n=0
for x in sorted(pool('s[1-9].jsonl'),key=lambda x:bool(owner.search(x['code']))):
    if x['function'] in('stake','restartAuction','setTokenAmount'): continue     # safe only because the caller has no role, and anybody can get that role
    if n<40 and add('IntegerOU',ctx.render(x),'SAFE','z3: no operation on a caller value can wrap on a path that a stranger finishes; '+x['id']): n+=1
q=pool('p[1-9].jsonl'); q=[x for x in q if x['pid'].endswith('list')][:25]+[x for x in q if x['pid'].endswith('caller') and not owner.search(x['code']) and 'require(msg.sender ==' not in x['code']]; n=0
for x in q:
    if n<45 and add('DoS',ctx.render(x),'SAFE','every payment goes to the caller or to a list that the caller gives, no loop over storage; '+x['id']): n+=1
from collections import Counter
print(Counter((d['class'],d['truth'],d['source'][:25]) for d in D)); open('decoys.jsonl','w').write('\n'.join(map(json.dumps,D))+'\n')
print('tokens',sum(len(d['code']) for d in D)//4)

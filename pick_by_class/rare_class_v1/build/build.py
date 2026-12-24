"""build.py : one row per function, near copies removed (4-gram Jaccard >= 0.8), overlap with the v2.4 package marked"""
import json,glob,sys,re,gzip,collections
sys.path.insert(0,'/home/user/w'); from fn import funcs,strip; from auth import authority; from neg import safe
ROOT='/home/user/data/src/'
load=lambda *g:[json.loads(l) for p in g for f in sorted(glob.glob(p)) for l in open(f)]
src={}
def text(p):
    if p not in src: src[p]=open(ROOT+p,encoding='utf-8',errors='replace').read()
    return src[p]
def fn(p,name,loopfns=()):
    fs=[f for f in funcs(text(p)) if '{' in f['code']]
    if name=='':
        s=strip(text(p)); m=[x for x in re.finditer(r'\bfunction\s*\(\s*\)[^;{}]*\{|\b(?:receive|fallback)\s*\([^)]*\)[^;{}]*\{',s)]
        if not m: return None,[],0
        from fn import body
        c=text(p)[m[-1].start():body(s,m[-1].start())]; f=dict(code=c,s=strip(c),line=text(p).count('\n',0,m[-1].start())+1)
    else:
        c=[f for f in fs if f['name']==name]
        if not c: return None,[],0
        f=c[-1]
    cal=[];seen={name};todo=[f]
    for _ in range(3):
        nxt=[]
        for g in todo:
            for n in re.findall(r'(?<![.\w])(\w+)\s*\(',g['s'][1:]):
                if n in seen: continue
                h=[x for x in fs if x['name']==n]
                if h: seen.add(n); nxt.append(h[-1]); cal.append(h[-1])
        todo=nxt
    return f,cal,f['line']
LOOP=re.compile(r'\b(?:for|while)\s*\(')
rows=[]
def add(cls,label,tier,p,name,ev,cal_ok=lambda f:True,contract=None):
    f,cal,line=fn(p,name)
    if not f or len(f['code'])<40: return
    k=[c['code'] for c in cal if cal_ok(c)]
    rows.append(dict(cls=cls,label=label,tier=tier,file=p,address=p.split('/')[2][:40].lower(),contract=contract,function=name or '(fallback)',line=line,code=f['code'],callee_code='\n\n'.join(k)[:6000],evidence=ev))
RB={}
for r in load('br.*','br2.*','br3.*','br4.*'):
    for x in r.get('found',[]):
        if x['kind']!='GAS': continue
        k=(r['path'],x['looper']); o={'BRICKED':3,'not reached':2,'growth stopped':1}
        if k not in RB or o.get(x.get('brick'),0)>o.get(RB[k][1].get('brick'),0): RB[k]=(r,x)
for (p,n),(r,x) in RB.items():
    if x.get('brick')=='BRICKED': t='G1'
    elif x.get('brick')=='not reached' and x['n_block']<70000: t='G2'
    else: continue
    add('DoSGas',1,t,p,n,{k:x.get(k) for k in('grower','caller','slope','n_block','join_gas','brick','reach','gas_at')},lambda c:LOOP.search(c['s']),r['contract'])
M=load('oE.jsonl.*','oF.jsonl.*','oS.jsonl.*')
own=re.compile(r'\[\s*(?:msg\.sender|_msgSender\(\)|sender|_sender|account|user|_user)\s*\]')
for r in M:
    F=r.get('found',[]); gas={x['looper'] for x in F if x['kind']=='GAS'}; blk={x['looper'] for x in F if x['kind']=='BLOCK'}
    done=set()
    for x in F:
        n=x['looper']
        if x['kind']=='BLOCK' and ('B',n) not in done: done.add(('B',n)); add('DoS',1,'B1',r['path'],n,{k:x[k] for k in('grower','caller')},lambda c:re.search(r'transfer|send|call',c['s']),r['contract'])
        if x['kind']=='PULL' and n not in blk and ('P',n) not in done: done.add(('P',n)); add('DoS',0,'B0',r['path'],n,{k:x[k] for k in('grower','caller')},lambda c:re.search(r'transfer|send|call',c['s']),r['contract'])
        if x['kind']=='SELF' and n not in gas and ('S',n) not in done:
            f,cal,_=fn(r['path'],n)
            if not f: continue
            y=safe(text(r['path']),f,[c for c in cal if LOOP.search(c['s'])])
            if y and LOOP.search(f['s']+''.join(c['s'] for c in cal)): done.add(('S',n)); add('DoSGas',0,'G0',r['path'],n,dict(grower=x['grower'],gas=x.get('gas'),why=y),lambda c:LOOP.search(c['s']),r['contract'])
for r in load('cR.*','cF.*','cS.*'):
    for x in r.get('found',[]):
        h=x['how']; ex=lambda c:re.search(r'call',c['s'])
        a=authority(text(r['path']))
        if x['label']==1 and h in('CALL','DELEGATE'): add('CallToUnknown',1,'C1' if a or h=='DELEGATE' else 'C2',r['path'],x['function'],dict(how=h,authority=a),ex)
        elif x['label']==0 and h in('OWNER_CALL','OWNER_DELEGATE'): add('CallToUnknown',0,'C0',r['path'],x['function'],dict(how=h),ex)
for r in load('tE.*','tS.*'):
    for x in r.get('found',[]):
        if x['how']=='CALLER_MIN': add('TOD',0,'T0',r['path'],x['function'],dict(how='caller pays and his own minimum reached the swap'),lambda c:'swap' in c['s'].lower())
        if x['how']=='ZERO': add('TOD',1,'T1',r['path'],x['function'],dict(how='minimum 0 or 1 in the recorded swap'),lambda c:'swap' in c['s'].lower())
for h in json.load(open('horus_pos.json')):
    rows.append(dict(cls='IntegerOU',label=1,tier='H1',file='horus/'+h['address'],address=h['address'],contract=h['contract'],function=h['function'],line=h['line'],code=h['code'],callee_code='',evidence=dict(mech=h['mech'],source=h['source'])))
def grams(c):
    t=re.findall(r'\w+|[^\s\w]',strip(c)); return set(zip(t,t[1:],t[2:],t[3:]))
def near(a,b): return a and b and min(len(a),len(b))/max(len(a),len(b))>=.8 and len(a&b)/len(a|b)>=.8
old=[json.loads(l) for l in gzip.open('/mnt/project-files/v2.4/addon/addon_rows.jsonl.gz')]
OG=collections.defaultdict(list)
for o in old: OG[o['cls']].append((grams(o['code']),o['id'],o['label'],o['use']))
tr={'G1':0,'B1':0,'C1':0}; rows.sort(key=lambda r:(r['cls'],-r['label'],r['tier']))
keep=[];K=collections.defaultdict(list); drop=collections.Counter()
for r in rows:
    g=grams(r['code'])
    m=next((q for q in K[r['cls']] if near(g,q[0])),None)
    if m:
        if m[1]['label']!=r['label']: m[1]['conflict']=True
        drop[r['cls'],r['label'],r['tier']]+=1; m[1]['copies']+=1; continue
    o=next((q for q in OG[r['cls']] if near(g,q[0])),None)
    r['copies']=1; r['in_v24']=[o[1],o[2],o[3]] if o else None; K[r['cls']].append((g,r)); keep.append(r)
if __name__=='__main__':
    json.dump(keep,open('rows.json','w'))
    c=collections.Counter((r['cls'],r['label'],r['tier'],'in v2.4' if r['in_v24'] else 'new') for r in keep if not r.get('conflict'))
    for k,v in sorted(c.items()): print(k,v)
    print('conflicts',sum(bool(r.get('conflict')) for r in keep)); print('copies dropped',dict(drop))

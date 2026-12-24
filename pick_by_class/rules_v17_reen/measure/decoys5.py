# round 5 (rules_v17_reen): the Reentrancy decoys of rounds 3 and 4, and near twins of development alerts of the new shape:
# every `safeTransferFrom(address(this), ..)` of the file becomes `transferFrom`, so the receiver never gets control; compiled again and walked again.
import sys,json,re,subprocess,gzip,collections;sys.path.insert(0,'bin')
import ctx as C;R=C.R
sys.path.insert(0,'/home/user/Vuln-solidity/pick_by_class/rules_v17_reen');import reen_attacks as Q
H=[x for f in('v17h.json','v17a.json') for x in json.load(open(f)) if x['pid'].endswith('NFT_OUT')]
jobs=[];keep={};seen=set()
P=re.compile(r'\.safeTransferFrom(\s*\(\s*(?:address\s*\(\s*this\s*\)|_this)\s*,[^;,]*,[^;,]*\)\s*;)')
for x in H:
    if x['fh'] in seen: continue
    seen.add(x['fh']);F,v=C.load(x['id']);s=open('norm/'+x['id']+'.sol',encoding='utf-8',errors='replace').read()
    t,n=P.subn(r'.transferFrom\1',s)
    if not n: continue
    i='tw_'+x['id'];open('norm/'+i+'.sol','w').write(t);keep[i]=x;jobs.append(dict(id=i,path='norm/'+i+'.sol',src=x['id'],versions=[v]))
open('tw.jobs','w').write('\n'.join(map(json.dumps,jobs))+'\n')
subprocess.run('for i in 0 1 2; do node --no-warnings bin/compile_worker.js tw.jobs ast $i 3 2>/dev/null & done; wait',shell=True)
D=[json.loads(l) for l in open('decoys_v3.jsonl')];D=[d for d in D if d['class']=='Reentrancy'];n=collections.Counter()
for i,x in keep.items():
    if 'ast' not in json.load(gzip.open('ast/'+i+'.json.gz')): n['no compile']+=1;continue
    F,v=C.load(i);con=next(c for c in F.top if c['name']==x['contract']);fn=next((f for f in R.entries(F,con) if f.get('name')==x['function'] and len(R._params(f))==x['nparams']),None)
    t,left,r=C.render(F,con,fn,v,60000,slot=x['slot'])
    if left or 'safeTransferFrom' in t.split('// other public functions that change')[0] or any(e['k']=='XCALL' and (e['how']!='TYPED' or e['target']&{'PARAM'}) for e in r.ev): n['still a hook']+=1;continue
    if [h for h in Q.findings([json.load(gzip.open('ast/'+i+'.json.gz'))['ast']],[open('norm/'+i+'.sol').read()],tuple(map(int,v.split('.')))) if h['function']==x['function']]: n['still alerts']+=1;continue
    n['ok']+=1;D.append(dict(id='t%03d'%n['ok'],**{'class':'Reentrancy'},code=t,context='',truth='SAFE',source='development alert of the new shape with safeTransferFrom replaced by transferFrom; no receiver hook left in the AST; '+x['id']))
# ERC1155 items: one lock on every state-changing function of the contract
done=set();jobs=[];keep={};LOCK='uint256 private _status = 1;\n    modifier nonReentrant() {\n    require(_status != 2, "ReentrancyGuard: reentrant call");\n    _status = 2;\n    _;\n    _status = 1;\n}\n'
for x in H:
    if x['fh'] in seen and x['fh'] in done or 'same items' not in x['gain'] or 'lk_'+x['id'] in keep: continue
    done.add(x['fh'])
    F,v=C.load(x['id']);con=next(c for c in F.top if c['name']==x['contract']);b=open('norm/'+x['id']+'.sol','rb').read();ins=[]
    if b'nonReentrant' in b or b'_status' in b or x['function'] not in [f.get('name') for f in con['nodes']]: continue
    for f in con['nodes']:
        if f.get('nodeType')=='FunctionDefinition' and f.get('body') and f.get('kind')=='function' and f.get('visibility') in('public','external') and f.get('stateMutability') not in('view','pure'): ins.append(int(f['src'].split(':')[0])+re.search(rb'\b(?:public|external)\b',b[int(f['src'].split(':')[0]):]).end())
    k=min(int(f['src'].split(':')[0]) for f in con['nodes'] if f['nodeType']=='FunctionDefinition')
    for p,t in sorted([(p,b' nonReentrant') for p in ins]+[(k,LOCK.encode()+b'    ')],reverse=True): b=b[:p]+t+b[p:]
    i='lk_'+x['id'];open('norm/'+i+'.sol','wb').write(b);keep[i]=x;jobs.append(dict(id=i,path='norm/'+i+'.sol',src=x['id'],versions=[v]))
open('lk.jobs','w').write('\n'.join(map(json.dumps,jobs))+'\n')
subprocess.run('for i in 0 1 2; do node --no-warnings bin/compile_worker.js lk.jobs ast $i 3 2>/dev/null & done; wait',shell=True);m=0
for i,x in keep.items():
    if 'ast' not in json.load(gzip.open('ast/'+i+'.json.gz')): n['lock no compile']+=1;continue
    F,v=C.load(i);con=next(c for c in F.top if c['name']==x['contract']);fn=next(f for f in R.entries(F,con) if f.get('name')==x['function'] and len(R._params(f))==x['nparams'])
    if any(f.get('body') and f.get('stateMutability') not in('view','pure') and 'nonReentrant' not in F.text(f) and 'onlyOwner' not in F.text(f) and f.get('name') in T for T in [re.findall(r'\w+',x['slot'])] for f in R.entries(F,con)): continue
    t,left,r=C.render(F,con,fn,v,60000,slot=x['slot']);rest=t.split('// other public functions that change')
    if left or len(rest)>1 and any('nonReentrant' not in q and 'onlyOwner' not in q for q in re.findall(r'function\s[^{]*\{',rest[1])): n['lock not everywhere']+=1;continue
    m+=1;D.append(dict(id='u%03d'%m,**{'class':'Reentrancy'},code=t,context='',truth='SAFE',source='development alert of the new shape with one lock on every state-changing function; '+x['id']))
import random
old=[d for d in D if d['source'].startswith('real alert with a lock added')];random.Random(20261229).shuffle(old)
drop={d['id'] for d in old[:max(0,sum(d['truth']=='SAFE' for d in D)-63)]};D=[d for d in D if d['id'] not in drop]
print(n,collections.Counter((d['truth'],d['id'][0]) for d in D),max(len(d['code']) for d in D),sum(len(d['code']) for d in D)//4)
for d in D: d['context']=d['context'] or __import__('ctxline').line(d['code'])
open('decoys_v5.jsonl','w').write('\n'.join(map(json.dumps,D))+'\n')

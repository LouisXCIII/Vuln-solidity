"""round 2: rows not graded in round 1 (all G2, TOD SAFE rows, 25 G0) and six IntegerOU rows again, now with the pragma and the callers"""
import json,re,random
from sample import R,c
from fn import funcs,strip
V=json.load(open('verdicts.json')); done={int(k.split('r')[-1]) for k in V if not k.startswith('v24')}
rnd=random.Random(7); al=[];de=[]
rest=[(i,r) for i,r in enumerate(R) if i not in done and not r.get('conflict')]
for i,r in rest:
    if r['tier']=='G2': al.append(dict(id='r%d'%i,**{'class':'DoSGas'},code=r['code'],context=c(r)))
    if r['tier']=='T0': de.append(dict(id='r%d'%i,**{'class':'TOD'},code=r['code'],context=c(r),truth='SAFE',source='execution'))
g=[x for x in rest if x[1]['tier']=='G0']; rnd.shuffle(g)
de+=[dict(id='r%d'%i,**{'class':'DoSGas'},code=r['code'],context=c(r),truth='SAFE',source='execution') for i,r in g[:25]]
for i in (508,509,510,517,525,526):
    r=R[i]; s=open('/home/user/src2/%s.sol'%r['address'],errors='replace').read(); p=re.findall(r'pragma solidity[^;]*;',s)[:1]
    cl=[f['s'] for f in funcs(s) if r['function']=='sell' and '{' in f['code'] and re.search(r'(?<!\w)sell\s*\(',f['s'].split('{',1)[1])]
    al.append(dict(id='r%d'%i,**{'class':'IntegerOU'},code=r['code'],context='\n```solidity\n%s\n// functions that call it\n%s\n```'%(p[0],'\n'.join(cl)[:2500])))
rnd2=random.Random(8)
de.append(dict(id='pad',**{'class':'IntegerOU'},code='function add(uint256 a,uint256 b) internal pure returns(uint256){ uint256 c=a+b; require(c>=a); return c; }',context='',truth='SAFE',source='z3'))
for n,x in(('al2',al),('de2',de)): open(n+'.jsonl','w').writelines(json.dumps(y)+'\n' for y in x)
print(len(al),len(de))

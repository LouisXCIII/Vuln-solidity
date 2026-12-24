import json,random,gzip,collections
from build import text
from ctx import ctx
R=json.load(open('rows.json')); rnd=random.Random(20261223)
CTU_READ={'executeDelegateCall','swapDaiForToken','swapTokenForDai','buyNFT','executeSwap','approveToken'}
ok=[(i,r) for i,r in enumerate(R) if not r.get('conflict')]
def take(cls,tier,n,f=lambda r:True):
    p=[x for x in ok if x[1]['cls']==cls and x[1]['tier']==tier and f(x[1])]; rnd.shuffle(p); return p[:n]
A=take('DoSGas','G1',999)+take('DoSGas','G2',25)+take('DoS','B1',999,lambda r:not r['in_v24'])+take('TOD','T1',99,lambda r:r['function']=='swapAndDepositETH')+take('IntegerOU','H1',99)
A+=[x for x in ok if x[1]['tier']=='C1' and not x[1]['in_v24'] and x[1]['function'] in CTU_READ]
D=take('DoSGas','G0',45)+take('CallToUnknown','C0',20)+take('TOD','T0',45)
def c(r):
    if r['file'].startswith('horus/'): return ''
    t=ctx(text(r['file']),r); k=r['callee_code']
    from kitdir_strip import sc
    return '\n```solidity\n%s\n// functions it calls\n%s\n```'%(t,sc(k)[:3000])
open('kitdir_strip.py','w').write("import re\nsc=lambda c:re.sub(r'//[^\\n]*|/\\*[\\s\\S]*?\\*/',' ',c)\n")
al=[dict(id='r%d'%i,**{'class':r['cls']},code=r['code'],context=c(r)) for i,r in A]; de=[dict(id='r%d'%i,**{'class':r['cls']},code=r['code'],context=c(r),truth='SAFE',source='execution') for i,r in D]
for o in old_int if 'old_int' in globals() else []: pass
S=[json.loads(l) for l in gzip.open('/mnt/project-files/v2.4/addon/addon_rows.jsonl.gz')]
S=[o for o in S if o['cls']=='IntegerOU' and o['label']=='0' and o['use'].startswith('train')]; rnd.shuffle(S)
de+=[dict(id='v24_%s'%o['id'],**{'class':'IntegerOU'},code=o['code'],context='',truth='SAFE',source='v2.4 '+str(o.get('tier'))) for o in S[:12]]
D2=[x for x in take('DoSGas','G0',999) if x not in D][:15]
de+=[dict(id='dos_r%d'%i,**{'class':'DoS'},code=r['code'],context=c(r),truth='SAFE',source='execution') for i,r in D2]
S=[json.loads(l) for l in gzip.open('/mnt/project-files/v2.4/addon/addon_rows.jsonl.gz')]
for k,n in(('TOD',15),('CallToUnknown',10)):
    p=[o for o in S if o['cls']==k and o['label']=='1' and o['use']=='train_candidate']; rnd.shuffle(p)
    de+=[dict(id='v24_%s'%o['id'],**{'class':k},code=o['code'],context='\n```solidity\n// functions it calls\n%s\n```'%(o.get('callee_code') or '')[:3000],truth='VULN',source='v2.4') for o in p[:n]]
json.dump(sorted({x['class'] for x in al}),open('/dev/null','w'))
for n,x in(('al',al),('de',de)): open(n+'.jsonl','w').writelines(json.dumps(y)+'\n' for y in x)
print(collections.Counter(x['class'] for x in al),collections.Counter(x['class'] for x in de),sum(len(x['code'])+len(x['context']) for x in al+de))

import json,re,glob,random,collections
B='/mnt/project-files/'; rnd=random.Random(20261223)
def items(kit,g='opus'):
    d={}
    for f in glob.glob(f'{kit}/graders/{g}/*/items.md'):
        for x in re.split(r'(?m)^## (?=G\d+ - class )',open(f).read())[1:]:
            u,rest=x.split(' - class ',1); c,body=rest.split('\n',1); d[u]=(c.strip(),body.strip('\n'))
    return d
P=collections.defaultdict(list)
for name,k in(('k10',B+'ctu_ac_v14/kit_luot10'),('k9',B+'ctu_ac_v14/kit_luot9'),('tod',B+'tod_v15/kit')):
    I=items(k)
    for l in open(k+'/key/KEY.jsonl'):
        r=json.loads(l)
        if r['truth'] and r['id'] not in('V039','S055'):
            c,b=I[r['uid']['opus']]; m=re.match(r'([\s\S]*)```solidity\n([\s\S]*?)\n```\s*$',b)
            i=b.rfind('```solidity\n'); code=b[i+12:].rsplit('```',1)[0].strip('\n'); ctx=re.sub(r'^\s*Context:\s*','\n',b[:i]).rstrip()
            P[c,r['truth']].append(dict(id=f"{name}_{r['id']}",code=code,context=ctx,truth=r['truth'],source='reused from the kit '+name+'; answer from execution or a known edit',**{'class':c}))
for l in open(B+'rules_v14_incidents/decoys_v3.jsonl'):
    r=json.loads(l)
    if r['class']=='Timestamp': P['Timestamp',r['truth']].append(dict(id='ts_'+r['id'],code=r['code'],context=r.get('context') or '',truth=r['truth'],source=r['source'],**{'class':'Timestamp'}))
print({k:len(v) for k,v in P.items()})
N={('AccessControl','SAFE'):22,('CallToUnknown','SAFE'):6,('TOD','SAFE'):19,('Timestamp','SAFE'):16,('AccessControl','VULN'):12,('CallToUnknown','VULN'):4,('TOD','VULN'):12,('Timestamp','VULN'):7}
D=[]
for k,n in N.items():
    q=[x for x in P[k] if len(x['code'])+len(x['context'])<7000]; rnd.shuffle(q); D+=q[:n]; print(k,len(q),min(n,len(q)))
seen=set(); D=[x for x in D if not (x['code'] in seen or seen.add(x['code']))]
open('/home/user/fresh/decoys.jsonl','w').write(''.join(json.dumps(x)+'\n' for x in D)); print(len(D),collections.Counter(x['truth'] for x in D),sum(len(x['code'])+len(x['context']) for x in D)//4)

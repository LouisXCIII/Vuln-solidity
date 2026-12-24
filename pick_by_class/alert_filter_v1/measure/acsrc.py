import sys,os,subprocess,json; exec(open('/home/user/s/acjoin.py').read())
from concurrent.futures import ThreadPoolExecutor
REF=dict(arbitrum='465b149',optimism='0fdedeb',avalanche='ede8e9c',fantom='0d6afff',celo='64b7880',polygon='5e5bbae',ethereum='015d010',eth='015d010')
R=acrows(); print(collections.Counter(r['path'].split('/contracts/')[0] for r in R)); out=[]
for r in R:
    c=[x for x in REF if '/'+x+'/' in r['path'] or '-'+x+'/' in r['path']][0]; q=r['path'].split('/contracts/')[1]; c='ethereum' if c=='eth' else c
    r['p']=f'/home/user/src/{c}/{q.split("/",1)[1]}'; r['u']=f'https://raw.githubusercontent.com/tintinweb/smart-contract-sanctuary-{c}/{REF[c]}/contracts/{q}'
def g(x):
    p,u=x
    if os.path.exists(p): return True
    os.makedirs(os.path.dirname(p),exist_ok=True); return subprocess.run(['curl','-sfg','--retry','3','-o',p,u.replace(' ','%20')]).returncode==0
with ThreadPoolExecutor(16) as e: print(collections.Counter(e.map(g,{(r['p'],r['u']) for r in R})))
o=open('/home/user/dev/ac_dev.jsonl.x','w')
for i,r in enumerate(R): o.write(json.dumps(dict(order=i,p=r['p'],pid=r['pid'],contract=r['contract'],function=r['function'],line=r['line'],src=r['src'],old=r['a'],ok=r['ok'],round=r['round'],evidence=r.get('evidence')))+'\n')

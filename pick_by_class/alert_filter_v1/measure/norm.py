import json,glob,collections
from math import comb
def lb(k,n,a=.05):
    if n==0:return 0
    if k==0: return 0
    lo,hi=0,1
    for _ in range(60):
        m=(lo+hi)/2
        # P(X>=k|m)
        p=sum(comb(n,i)*m**i*(1-m)**(n-i) for i in range(k,n+1))
        if p<a: lo=m
        else: hi=m
    return lo
rows=[]
def add(**k): rows.append(k)
for f in sorted(glob.glob('/home/user/dev/*.jsonl')):
    b=f.split('/')[-1]
    for i,l in enumerate(open(f)):
        r=json.loads(l)
        if b.startswith('ac_'):
            if 'opus' not in r: continue
            o,s=r['opus'],r['sonnet']; o=o if isinstance(o,str) else o[0]; s=s if isinstance(s,str) else s[0]
            add(set=b[3:9],cls=r['pid'][:3],pid=r['pid'],ok=o==s=='VULN',o=o,s=s,evm=r.get('exec') or r.get('evm'),mine=(r.get('mine') or r.get('claude') or '').lower(),fn=r['contract']+'.'+r['function'],cluster=r.get('cluster'),addr=r.get('address') or r.get('file'),line=r['line'],raw=r)
        elif b.startswith('id'):
            add(set='id'+b[3],cls=r['cls'],pid=r['pid'],ok=r['right'],o=r['opus'][0],s=r['sonnet'][0],evm=r['evm'],mine='',fn=r['contract']+'.'+r['function'],addr=r['path'],line=r['line'],raw=r)
        elif b=='tod.jsonl':
            add(set='tod',cls='TOD',pid=r['shape'],ok=r['right'],o=r['v']['opus']['verdict'],s=r['v']['sonnet']['verdict'],evm=None,mine='',fn=r['contract']+'.'+r['entry'],addr=r['path'],line=r['line'],raw=r)
        else:
            v=r.get('v') or {g:{'verdict':r['rounds'][-1]['verdicts'][g],'note':r['rounds'][-1]['notes'][g]} for g in ('opus','sonnet')}
            if not all(v.get(g) for g in('opus','sonnet')): continue
            e=r.get('evm') or r.get('exec'); 
            if isinstance(e,dict): e=e.get('verdict') or str(e)[:30]
            if isinstance(e,list): e=e[0]
            add(set=b[:-6][:9],cls=r['cls'],pid=r['pid'],ok=v['opus']['verdict']==v['sonnet']['verdict']=='VULN',o=v['opus']['verdict'],s=v['sonnet']['verdict'],evm=e,mine='',fn=r['contract']+'.'+r['function'],addr=r['path'],line=r.get('line'),raw=r)

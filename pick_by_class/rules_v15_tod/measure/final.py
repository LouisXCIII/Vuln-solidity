import sys,json,csv,glob
from collections import Counter,defaultdict
sys.path.insert(0,'gk');import kit
R=kit.load(['kit1']);A={}
for g in('opus','sonnet'):
    for f in glob.glob('kit1/graders/%s/*/answers.tsv'%g):
        for r in csv.reader(open(f),delimiter='\t',quoting=csv.QUOTE_NONE):
            if r and r[0]!='uid':
                if len(r)!=6: print('cols',f,len(r),r[0])
                A[g,r[0]]=r
P=json.load(open('pages.json'));D={d['id']:d for d in map(json.loads,open('decoys.jsonl'))};out=[]
for x in R:
    a={g:A[g,x['uid'][g]] for g in x['v']}
    if x['order'] is None:
        if any(a[g][1]!=x['truth'] for g in a): print('DECOY',x['id'],x['truth'],D[x['id']]['shape'],D[x['id']]['source'][:40],D[x['id']]['entry'],{g:(a[g][1],a[g][5][:300]) for g in a if a[g][1]!=x['truth']})
        continue
    p=P[x['order']]
    out.append(dict(id=x['id'],shape=p['shape'],path=p['path'],contract=p['contract'],entry=p['entry'],function=p['function'],line=p['line'],how=p['how'],who=p['who'],right=set(x['v'].values())=={'VULN'},v={g:dict(verdict=a[g][1],confidence=a[g][2],gain=a[g][3],assumes=a[g][4],note=a[g][5]) for g in a}))
open('RESULT_alerts.jsonl','w').writelines(json.dumps(x)+'\n' for x in out)
for x in out:
    if not x['right']: print('ALERT',x['id'],x['shape'],x['path'][:14],x['contract'],x['entry'],x['function'],{g:(v['verdict'],v['note'][:330]) for g,v in x['v'].items()})
T=defaultdict(list)
for x in out: T[x['shape']].append(x)
for s,L in T.items():
    k=sum(x['right'] for x in L); q=[x for x in L if x['right']]
    print(s,'%d/%d'%(k,len(L)),'lb %.3f'%(1-kit.upper(len(L)-k,len(L))),Counter('/'.join(sorted(v['gain'] for v in x['v'].values())) for x in q),'assume',Counter(sum(v['assumes'].strip().upper()!='NO' for v in x['v'].values()) for x in q))

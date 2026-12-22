# round 4: scores items graded by both; batches stopped before any answer are listed as not graded, never as right
import sys,json,csv,glob
from collections import Counter
sys.path.insert(0,'kit2');import kit
K=[json.loads(l) for l in open('/home/user/keys/k5/KEY.jsonl')];A={}
for g in('opus','sonnet'):
    for f in glob.glob('grade5/graders/%s/*/answers.tsv'%g):
        for r in csv.reader(open(f),delimiter='\t',quoting=csv.QUOTE_NONE):
            if r and r[0]!='uid': assert len(r)==6 and r[1] in('VULN','SAFE','UNSURE') and (g,r[0]) not in A,(f,r); A[g,r[0]]=r
want={(g,u) for k in K for g,u in k['uid'].items()}; print('foreign uids',len(set(A)-want),'missing',Counter(g for g,u in want-set(A)))
P=json.load(open('r4.pick.json'));D={d['id']:d for d in map(json.loads,open('decoys_v3.jsonl'))};out=[]
for t in('SAFE','VULN'):
    q=[k for k in K if k['truth']==t]
    for g in('opus','sonnet'):
        w=[k for k in q if (g,k['uid'][g]) in A]; bad=[k for k in w if (A[g,k['uid'][g]][1]=='VULN')==(t=='SAFE')]
        print('decoys',t,g,'wrong',len(bad),'of',len(w)); [print('   ',k['id'],D[k['id']]['source'][:70],A[g,k['uid'][g]][1],A[g,k['uid'][g]][5][:250]) for k in bad]
    if t=='SAFE':
        b=[k for k in q if all((g,u) in A for g,u in k['uid'].items())];j=sum(all(A[g,u][1]=='VULN' for g,u in k['uid'].items()) for k in b);print('shared',j,'of',len(b),'upper %.3f'%kit.upper(j,len(b)))
for k in K:
    if k['order'] is None: continue
    p=P[k['order']];out.append(dict(id=k['id'],cls=p['cls'],tier=p['tier'],chain=p['id'][:3],path=p['path'],contract=p['contract'],function=p['function'],pid=p['pid'],slot=p.get('slot'),gain=p.get('gain'),why=p.get('why'),ext=p['ext'],
      v={g:dict(zip(('verdict','confidence','gain','assumes','note'),A[g,u][1:])) for g,u in k['uid'].items() if (g,u) in A}))
json.dump(out,open('r4.final.json','w'))
lb=lambda w,n:1-kit.upper(w,n)
for t in('Timestamp','main','limit'):
  for c in('all','r4e','r4p','r4b'):
    a=[x for x in out if x['tier']==t and c in('all',x['chain'])];b=[x for x in a if len(x['v'])==2];r=[x for x in b if all(v['verdict']=='VULN' for v in x['v'].values())]
    s=''
    if c=='all': s=' | gain '+str(Counter('/'.join(sorted(v['gain'] for v in x['v'].values())) for x in r))+' | opus alone on the ungraded: '+str(Counter(x['v']['opus']['verdict'] for x in a if len(x['v'])==1))
    print(t,c,'%d/%d'%(len(r),len(b)),'lower %.3f'%lb(len(b)-len(r),len(b)),'not graded twice',len(a)-len(b),s)
for x in out:
    if any(v['verdict']!='VULN' for v in x['v'].values()): print('ALERT',x['id'],x['tier'],x['pid'],x['path'][:12],x['contract'],x['function'],x['slot'],{g:(v['verdict'],v['note'][:300]) for g,v in x['v'].items()})

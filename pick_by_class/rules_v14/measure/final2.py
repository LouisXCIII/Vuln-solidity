import sys,json,csv,glob
from collections import Counter
sys.path.insert(0,'kit2');import kit
R=kit.load(['grade3']);A={}
for g in('opus','sonnet'):
    for f in glob.glob('grade3/graders/%s/*/answers.tsv'%g):
        for r in csv.reader(open(f),delimiter='\t',quoting=csv.QUOTE_NONE):
            if r and r[0]!='uid': A[g,r[0]]=r; assert len(r)==6,(f,r)
P=json.load(open('r2.pick.json'));E={(x['id'],x['fsrc']):x['exec'] for x in json.load(open('r2.exec.json'))};D={d['id']:d for d in map(json.loads,open('decoys_v2.jsonl'))};out=[]
for x in R:
    a={g:A[g,x['uid'][g]] for g in x['v']}
    if x['order'] is None:
        bad=[g for g in a if a[g][1]!=x['truth']]
        if bad: print('DECOY',x['id'],x['truth'],D[x['id']]['source'][:75],{g:(a[g][1],a[g][5][:330]) for g in bad})
        continue
    p=P[x['order']]; out.append(dict(id=x['id'],cls=x['cls'],path=p['path'],contract=p['contract'],function=p['function'],pid=p['pid'],slot=p.get('slot'),why=p.get('why'),ext=p['ext'],exec=E.get((p['id'],p['fsrc'])),
      v={g:dict(verdict=a[g][1],confidence=a[g][2],gain=a[g][3],assumes=a[g][4],note=a[g][5]) for g in a}))
json.dump(out,open('r2.final.json','w'))
for x in out:
    if any(v['verdict']!='VULN' for v in x['v'].values()): print('ALERT',x['id'],x['cls'],x['path'][-50:],x['contract'],x['function'],x['slot'],x['exec'],{g:(v['verdict'],v['note'][:400]) for g,v in x['v'].items()})
for c in('Timestamp','Reentrancy'):
    q=[x for x in out if x['cls']==c and all(v['verdict']=='VULN' for v in x['v'].values())]
    print(c,len(q),Counter('/'.join(sorted(v['gain'] for v in x['v'].values())) for x in q),'assumes(both,one,none)',Counter(sum(v['assumes'].strip().upper()!='NO' for v in x['v'].values()) for x in q),'ext',sum(bool(x['ext']) for x in q))

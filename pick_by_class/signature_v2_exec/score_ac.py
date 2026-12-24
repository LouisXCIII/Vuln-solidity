"""AccessControl test. score_ac.py -> prints counts, writes open_to_read.txt; verdicts for OPEN rows come from ac_judged_test.json {key8: 1|0|null}"""
import os,sys; from siglearn import *
rows,mixed=load('evalbf.jsonl'); L=pickle_rows=__import__('pickle').load(open('ac_rows2.pkl','rb'))
lk={r['key'] for r in L}; R1=[json.loads(l) for f in ('ruleA.jsonl','ruleB.jsonl') if os.path.exists(f) for l in open(f)]
HA,HB={},{}
for f,H in (('ruleA.jsonl',HA),('ruleB.jsonl',HB)):
    for l in open(f):
        r=json.loads(l)
        for h in r['hits']: H.setdefault((r['path'],h['function'],h['line']),set()).add(h['pid'])
B=[b['all'] for b in json.load(open('bank_ac.json'))['cover'] if b['keep']]; cache={}
def line(r):
    p=r['path']
    if p not in cache: cache.clear(); cache[p]=open(p,errors='replace').read().encode('utf-8','replace')
    return cache[p][:int(r['src'].split(':')[0])].count(b'\n')+1
hitfiles={k[0] for k in HA}|{k[0] for k in HB}
for r in rows:
    r['sig']=[i for i,a in enumerate(B) if set(a)<=set(r['features'])]
    if r['path'] in hitfiles: n=line(r); r['a']=HA.get((r['path'],r['function'],n),set()); r['b']=HB.get((r['path'],r['function'],n),set())
    else: r['a']=r['b']=set()
print('distinct functions',len(rows),'mixed dropped',len(mixed),collections.Counter(r['res'] for r in rows)); rows=[r for r in rows if r['key'] not in lk]
S=[r for r in rows if r['y'] or r['sig'] or r['a'] or r['b']]
LP=[r for r in L if r['y'] or r.get('judged') or any(set(a)<=set(r['features']) for a in B)]
reps=families(LP); old=len(reps[1]); families(S,reps=reps); print('after removing same text',len(rows),'relevant',len(S)); S=[r for r in S if r['family']>=old]; print('new-family rows',len(S),'families',len({r['family'] for r in S}))
J=json.load(open('ac_judged_test.json')) if os.path.exists('ac_judged_test.json') else {}
todo=[]
for r in S:
    if r['res']=='OPEN' or r['key'][:8] in J:
        if r['key'][:8] in J: r['y']=1 if J[r['key'][:8]]==1 else 0; r['read']=1
        else: todo.append(r); r['y']=0
text=lambda r:' '.join(re.sub(r'//[^\n]*|/\*[\s\S]*?\*/','',r['code']).split())
with open('open_to_read.txt','w') as o:
    for r in sorted(todo,key=lambda r:r['family']): print('#',r['key'][:8],'f%d'%r['family'],'sig',r['sig'],'A',*r['a'],'B',*r['b'],r['path'].split('mainnet/')[1][:9],r['contract'],'|',text(r)[:420],file=o)
print('OPEN rows still to read',len(todo),'families',len({r['family'] for r in todo}))
pf={r['family'] for r in S if r['y']}; run={r['family'] for r in S if r['y'] and not r.get('read')}
print('positive families',len(pf),'by the run',len(run))
F={}
for n,g in [('bank',lambda r:r['sig'])]+[('sig%d'%i,lambda r,i=i:i in r['sig']) for i in range(len(B))]+[('rule be6911e',lambda r:r['a']),('rule newest',lambda r:r['b'])]:
    f=[r for r in S if g(r)]; w=votes(f); F[n]={r['family'] for r in f if r['y']}; print('%-14s rows %d right/families %d/%d bound %.3f | EFFECT families found %d of %d'%(n,len(f),*w,bound(*w),len(F[n]&run),len(run)),collections.Counter(r['res'] for r in f))
for n,g in (('be6911e','a'),('newest','b')):
    fr={r['family'] for r in S if r[g]}; f=[r for r in S if r['sig'] and r['family'] not in fr]; w=votes(f); print('bank where rule',n,'is silent: %d/%d bound %.3f'%(*w,bound(*w)),'| right only rule',len(F['rule '+n if n!='newest' else 'rule newest']-F['bank']),'| neither, EFFECT',len(run-F['bank']-fr))
__import__('pickle').dump(S,open('ac_test.pkl','wb'))

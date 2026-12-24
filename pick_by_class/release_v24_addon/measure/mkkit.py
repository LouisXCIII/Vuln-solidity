# blind kit: 30 negatives per new generator, 8 known-VULN decoys per class (both blind graders said VULN before), known-SAFE decoys = N1 (both said SAFE before)
import json,gzip,random,collections,re,sys,multiprocessing as mp
sys.path.insert(0,'/home/user/b'); from page import page
R=[json.loads(l) for l in gzip.open('/home/user/b/out0/addon_rows.jsonl.gz','rt')]; T={}
T={r['sha']:r['text'] for r in map(json.loads,gzip.open('/home/user/b/out0/files_addon.jsonl.gz','rt'))}
rnd=random.Random(77); A=[];D=[]
KC={'UncheckedCall':'UnusedReturn'}
def pg(r):
    try: return page(T[r['sha']],r['contract'],r['func'],r['code'])
    except Exception as e: return None
def take(L,n,tag):
    out=[]; rnd.shuffle(L)
    for r in L:
        if len(out)==n: break
        p=pg(r)
        if not p or len(p[0])+len(p[1])>16000: continue
        out.append(dict(id=tag+r['id'],**{'class':KC.get(r['cls'],r['cls'])},code=p[0],context=p[1]))
    return out
for c in ('Timestamp','Reentrancy','TOD','IntegerOU','DoS'):
    A+=take([r for r in R if r['cls']==c and r['tier'] in('V24-N2','V24-S0')],30,'')
    if c!='UncheckedCall':
        D+=[dict(x,truth='VULN',source='both blind graders, earlier kit') for x in take([r for r in R if r['cls']==c and r['tier'] in('V24-P1','V24-R1')],8,'')]
        D+=[dict(x,truth='SAFE',source='both blind graders, earlier kit') for x in take([r for r in R if r['cls']==c and r['tier']=='V24-N1'],4,'')]
print(collections.Counter(x['class'] for x in A),collections.Counter((x['class'],x['truth']) for x in D),sum(len(x['code'])+len(x['context']) for x in A+D)//4)
for n,L in(('A',A),('D',D)): open('/home/user/b/kit/%s.jsonl'%n,'w').writelines(json.dumps(x)+'\n' for x in L)

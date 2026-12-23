import json,csv,glob,sys
sys.path.insert(0,'/mnt/project-files/ai_grading_kit'); import kit
from collections import Counter
P=json.load(open('pick2.json')); E={(h['id'],h['fsrc'],h['pid']):h.get('exec') for h in json.load(open('pick2.exec'))}
A={}
for g in('opus','sonnet'):
    for f in glob.glob('KIT2/graders/%s/*/answers.tsv'%g):
        for r in csv.reader(open(f),delimiter='\t',quoting=csv.QUOTE_NONE):
            if r and r[0]!='uid': A[g,r[0]]=r[1:]
K=[json.loads(l) for l in open('KIT2/key/KEY.jsonl')]; out=[]
for k in K:
    v={g:A[g,k['uid'][g]] for g in('opus','sonnet')}
    if k['order'] is None:
        if any(v[g][0]!=k['truth'] for g in v): print('DECOY',k['id'],k['cls'],k['truth'],[(g,v[g][0],v[g][-1][:230]) for g in v])
        continue
    x=P[k['order']]; out.append((x,v,E.get((x['id'],x['fsrc'],x['pid']))))
t=Counter();n=Counter();sp=Counter()
for x,v,e in out:
    ok=all(v[g][0]=='VULN' for g in v); n[x['pid']]+=1; t[x['pid']]+=ok; sp[x['cls'],v['opus'][0],v['sonnet'][0]]+=1
for p in n: print(p,t[p],n[p],round(1-kit.upper(n[p]-t[p],n[p]),3))
print("cast",[(sum(all(v[g][0]=="VULN" for g in v) for x,v,e in out if x["ev"].get("opr")==o and x["pid"]=="INT_V14_BYPASS"),sum(x["ev"].get("opr")==o and x["pid"]=="INT_V14_BYPASS" for x,v,e in out)) for o in("cast","+","*")]);print(sp); print('exec by verdict',Counter((e if not str(e).startswith('ERR') else 'ERR',all(v[g][0]=='VULN' for g in v)) for x,v,e in out if x['cls']=='IntegerOU'))
for i,(x,v,e) in enumerate(out):
    if not all(v[g][0]=='VULN' for g in v): print('---b%03d'%i,x['pid'],x['id'][:60],x['function'],e,'|',x['text'][:80].replace('\n',' '),{a:b for a,b in x['ev'].items() if a in('slot','why','joined_in','atom')}); [print('   ',g,v[g][0],v[g][1],v[g][-1][:330]) for g in v]
R='/home/user/Vuln-solidity/pick_by_class/rules_v14_int_dos/'
with open(R+'RESULT_round2.jsonl','w') as f:
    for i,(x,v,e) in enumerate(out):
        f.write(json.dumps(dict(id='b%03d'%i,cls=x['cls'],pid=x['pid'],path=x['path'],contract=x['contract'],function=x['function'],line=x['line'],evm=e if not str(e).startswith('ERR') else 'ERR',right=all(v[g][0]=='VULN' for g in v),opus=v['opus'],sonnet=v['sonnet']))+'\n')

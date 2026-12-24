"""pack.py : final rows. status: keep / wait_T2 (label depends on louis's open T2) / not_graded. Weight 0 everywhere."""
import json,re,hashlib,collections,subprocess,gzip,sys,os
from build import text,grams,near
R=json.load(open('rows.json')); V=json.load(open('verdicts.json'))
for k,v in json.load(open('verdicts2.json')).items(): V[k]=v
git=lambda p:subprocess.run(['git','-C','/home/user/pr29','show','origin/claude/confident-mendel-pqksv9:pick_by_class/'+p],capture_output=True,text=True).stdout.lower()
adr=lambda t:{x for x in re.findall(r'(?<![0-9a-f])([0-9a-f]{40})(?![0-9a-f])',t)}
SETS={'cve_lists':set().union(*[adr(git('cve_v1/'+f)) for f in('labels_cve.json','labels_cve_v2.json','labels_cve_v3.json','labels_cve_v6.json','labels_cve_vuln_addrs.json')]),
 'cgt_holdout':adr(git('tiered_corpus_v1/CGT_holdout_anchor_set.jsonl')),'gold_cgt':adr(git('tiered_corpus_v1/GOLD_cgt_manifest.jsonl')),'split_assignment':adr(git('tiered_corpus_v1/split_assignment.jsonl'))}
print({k:len(v) for k,v in SETS.items()})
OLD=[json.loads(l) for l in gzip.open('/mnt/project-files/v2.4/addon/addon_rows.jsonl.gz')]
RES=[(grams(o['code']),str(o.get('address') or '').lower().replace('0x','')) for o in OLD if o['use'].startswith('reserve')]; RA={a for _,a in RES if a}
WRONG0={550,600,558}
out=[];n=collections.Counter()
for i,r in enumerate(R):
    v=V.get('r%d'%i); want='VULN' if r['label'] else 'SAFE'
    if r.get('conflict') or r['tier'] in('C2',): st='drop'
    elif v and v['opus']==v['sonnet']==want: st='keep'
    elif r['tier']=='T0' and v and v['opus']==v['sonnet']=='VULN' and 'deadline' in (v['opus_note']+v['sonnet_note']).lower() and i not in WRONG0 and not re.search(r'minimum 0|minOut 0|minimum output 0',v['opus_note']): st='wait_T2'
    elif not v and r['tier'] in('G0','C0') : st='not_graded'
    else: st='drop'
    if r['in_v24'] and st!='drop': st='in_v24'
    n[r['cls'],r['label'],r['tier'],st]+=1
    if st in('drop','in_v24'): continue
    if r['address'] in SETS['cgt_holdout']: st='hold_cgt'
    elif r['address'] in RA or any(near(grams(r['code']),g) for g,_ in RES): st='hold_v24_test'
    s=text(r['file']) if not r['file'].startswith('horus') else open('/home/user/src2/%s.sol'%r['address'],errors='replace').read()
    p=re.findall(r'pragma solidity\s*([^;]*);',s)
    out.append(dict(id='rc_%s_%s'%(r['cls'],hashlib.sha256((r['address']+r['function']+r['code']).encode()).hexdigest()[:10]),cls=r['cls'],label=r['label'],status=st,weight=0,tier=r['tier'],chain='bsc' if r['file'].startswith('bsc') else 'eth',address=r['address'],contract=r['contract'],function=r['function'],line=r['line'],pragma=p[0] if p else '',code=r['code'],callee_code=r['callee_code'],copies=r['copies'],evidence=r['evidence'],ai_opus=v and v['opus'],ai_sonnet=v and v['sonnet'],in_lists=[k for k,x in SETS.items() if r['address'] in x],code_sha256=hashlib.sha256(r['code'].encode()).hexdigest()))
assert not [r for r in R if r['cls']=='CallToUnknown' and r['file'].startswith('eth') and re.search(r'/(1e|2d|4a|5a|68|79|82|83|90|ae|af|b9|df|ef|f4|f8)/',r['file'])]
out.sort(key=lambda o:o['id'])
if __name__=='__main__':
    D='/home/user/pr29_new'; os.makedirs('pkg',exist_ok=True)
    with gzip.GzipFile('pkg/rare_class_v1.jsonl.gz','wb',mtime=0) as f: f.write(''.join(json.dumps(o)+'\n' for o in out).encode())
    for k,c in sorted(n.items()): print(k,c)
    print(collections.Counter((o['cls'],o['label'],o['status']) for o in out)); print('contracts',len({o['address'] for o in out}))
    print('in lists',collections.Counter((o['cls'],o['label'],k) for o in out for k in o['in_lists']))
    def auc(a,b): return sum((x>y)+.5*(x==y) for x in a for y in b)/max(1,len(a)*len(b))
    for c in sorted({o['cls'] for o in out}):
        P=[o for o in out if o['cls']==c and o['label'] and o['status']=='keep'];N=[o for o in out if o['cls']==c and not o['label'] and o['status']!='wait_T2']
        era=lambda o:float((re.findall(r'0\.(\d+)',o['pragma']) or [0])[0])
        if P and N: print(c,'AUC length %.2f'%auc([len(o['code']) for o in P],[len(o['code']) for o in N]),'era %.2f'%auc([era(o) for o in P],[era(o) for o in N]),'onlyOwner share',round(sum('onlyOwner' in o['code'] for o in P)/len(P),2),round(sum('onlyOwner' in o['code'] for o in N)/len(N),2), 'contracts vuln',len({o['address'] for o in P}))

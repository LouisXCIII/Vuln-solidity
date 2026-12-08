"""Apples-to-apples OFF vs ON per-class anchor recall, restricted to the files present in BOTH caches."""
import os,sys,json,gzip,collections,importlib.util as u
HERE='/home/user/Vuln-solidity/pick_by_class/rules_v11'
sys.path.insert(0,HERE)
spec=u.spec_from_file_location('em',os.path.join(HERE,'ext_measure.py')); em=u.module_from_spec(spec); spec.loader.exec_module(em)
BENCH='/home/user/fsalzano/salzano'
OFF=os.path.join(HERE,'salzano_v10/ext_findings.jsonl.gz')
ON='/tmp/claude-0/s/831440846204/scratchpad/v11_on_sz/ext_findings.jsonl.gz'
def load(p): return {o['path']:o for o in map(json.loads,gzip.open(p,'rt'))}
A,B=load(OFF),load(ON)
common=set(A)&set(B)
print('OFF cache %d files, ON cache %d, common %d'%(len(A),len(B),len(common)))
GT=[e for e in em.load_gt(BENCH,'salzano') if e['path'] in common]
def score(R):
    L1=collections.Counter(); L2=collections.Counter(); N=collections.Counter()
    nfp=collections.Counter(); nneg=collections.Counter()
    for e in GT:
        o=R.get(e['path'])
        if o is None or not o['spans']: continue
        F=o['findings']
        ann=collections.defaultdict(set)
        for v in e['vulnerabilities']:
            c=em.CAT2CLS.get(v['category'])
            if not c: continue
            c=em.norm_cls(c) if hasattr(em,'norm_cls') else c
            for ln in v['lines']:
                hit=[(s,t) for _n,s,t in o['spans'] if s<=ln<=t]
                if hit: ann[min(hit,key=lambda q:q[1]-q[0])].add(c)
        for sp,cs in ann.items():
            s,t=sp; inside=[x for x in F if s<=x['line']<=t]
            got={x['cls'] for x in inside if x['cls']}
            for c in cs:
                N[c]+=1
                if c in got: L1[c]+=1
                if got: L2[c]+=1
        annspans={sp for sp in ann}
        for _n,s,t in o['spans']:
            if (s,t) in annspans: continue
            inside=[x for x in F if s<=x['line']<=t]
            got={x['cls'] for x in inside if x['cls']}
            for c in ('AccessControl','Reentrancy'):
                nneg[c]+=1
                if c in got: nfp[c]+=1
    return L1,L2,N,nfp,nneg
a1,a2,an,afp,aneg=score(A); b1,b2,bn,bfp,bneg=score(B)
print('\n%-15s %5s %8s %8s %6s   %8s %8s'%('class','npos','L1 OFF','L1 ON','+ca','L2 OFF','L2 ON'))
tot=[0,0,0]
for c in sorted(an,key=lambda k:-an[k]):
    n=an[c]; tot[0]+=n; tot[1]+=a1[c]; tot[2]+=b1[c]
    print('%-15s %5d %8.3f %8.3f %6d   %8.3f %8.3f'%(c,n,a1[c]/n,b1[c]/n,b1[c]-a1[c],a2[c]/n,b2[c]/n))
print('%-15s %5d %8.3f %8.3f %6d'%('ALL',tot[0],tot[1]/tot[0],tot[2]/tot[0],tot[2]-tot[1]))
print('\nnegative-pool firing rate (anchor of that class in an unannotated function):')
for c in ('AccessControl','Reentrancy'):
    print('  %-14s OFF %.4f (%d/%d)  ON %.4f (%d/%d)'%(c,afp[c]/max(1,aneg[c]),afp[c],aneg[c],bfp[c]/max(1,bneg[c]),bfp[c],bneg[c]))

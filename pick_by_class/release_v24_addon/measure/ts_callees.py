"""Timestamp positives of the v2.4 package: the row keeps only the entry function. Collect the helpers and modifiers it runs, and say where the block time is read. OUT"""
import sys,os,json,re,gzip
os.environ.setdefault('SOLC_DIR','/root/.solcx'); W=os.environ.get('W','/home/user/w/'); SRC=os.environ.get('SRC','/home/user/b/src/')
sys.path[:0]=[W+'3qqp3n/pick_by_class/rules_v14_ctu_ac',W+'ebu8y4/pick_by_class/rules_v14_int_dos',W+'v9o3ee/pick_by_class/rules_v13']; sys.setrecursionlimit(8000)
import facts as F,int_dos as I,ur_typed as U
from flat import flat
TIME=re.compile(r'\bnow\b|\bblock\s*\.\s*timestamp\b'); norm=lambda t:re.sub(r'\s+','',t); bare=lambda t:re.sub(r'//[^\n]*|/\*.*?\*/','',t,flags=re.S)
def one(r):
    o=dict(id=r['id'],use=r['use'],contract=r['contract'],func=r['func'],body=bool(TIME.search(bare(r['code']))),st='notfound')
    try:
        c={'sanctuary_eth':'eth'}.get(r['file'].split('/')[0],r['file'].split('/')[0].replace('sanctuary_','')); s=open(SRC+c+'/'+r['file'].split('/',1)[1],encoding='utf-8',errors='replace').read()
        a=None
        for t in (s,flat(s)):                      # many files put a base contract last or keep local imports
            for v in U.candidate_versions({'a.sol':t}):
                a,_=F._solc(v,{'a.sol':t},(),25)
                if a: break
            if a: s=t; break
        if not a: o['st']='nocompile'; return o
        u=F.Unit(a,{'a.sol':s})
        for con in sorted(u.leaves,key=lambda c:c['name']!=r['contract']):
            leaf=F.Leaf(u,con)
            for f in leaf.entries:
                if f.get('name')!=r['func'] or norm(r['code']) not in norm(u.text(f)) and norm(u.text(f)) not in norm(r['code']): continue
                H=[g for g in I.reach(leaf,f) if g is not f]; T=[g.get('name') for g in H if TIME.search(bare(u.text(g)))]
                o.update(st='ok',time_in=sorted(set(T)),callee_code='\n\n'.join(u.text(g) for g in sorted(H,key=lambda g:not TIME.search(bare(u.text(g)))))[:12000]); return o
    except Exception as e: o['st']='EXC '+repr(e)[:80]
    return o
if __name__=='__main__':
    from multiprocessing import Pool
    R=[r for r in map(json.loads,gzip.open(os.environ.get('ADDON','/mnt/project-files/v2.4/addon/addon_rows.jsonl.gz'),'rt')) if r['cls']=='Timestamp' and str(r['label'])=='1']
    with Pool(4) as p,open(sys.argv[1],'w') as o:
        for r in p.imap(one,R,chunksize=2): o.write(json.dumps(r)+'\n')

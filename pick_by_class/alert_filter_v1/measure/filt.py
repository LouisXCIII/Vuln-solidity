"""filt.py IN.jsonl OUT: run the filter on alerts {p,pid,contract,function,...}"""
import sys,json,os,hashlib,signal,time
os.environ['SOLC_DIR']='/home/user/solc'; P='/home/user/rules/pick_by_class/'
sys.path[:0]=['/home/user/s',P+'rules_v14_ctu_ac','/home/user/Vuln-solidity/pick_by_class/rules_v13','/home/user/Vuln-solidity/pick_by_class/alert_filter_v1']
import comp_v, ur_typed as U
import alert_filter as AF, exec_confirm as X, comp
from flat import flat
class Late(BaseException): pass
ORIG=U.candidate_versions
def boom(*a): signal.alarm(3); raise Late()
def one(r):
    signal.signal(signal.SIGALRM,boom); signal.alarm(240); t=time.time()
    try:
        s=open(r['p'],encoding='utf-8',errors='replace').read()
        comp.SRC=''; a=None; q=AF.shape(r['pid'])
        if q in AF.FLOW or q in AF.FLOW_AC: a=comp.build(os.path.dirname(r['p']),os.path.basename(r['p']),r['contract'])
        if a and q in AF.FLOW: a['venues']=comp.venues(os.path.dirname(r['p']),os.path.basename(r['p']))
        if q in AF.AC_CHECKED:
            pick=comp_v.versions(s); U.candidate_versions=lambda *a,**k:pick
            try: k=AF.keep(r['pid'],r['function'],source=flat(s),contract=r['contract'],art=a)
            finally: U.candidate_versions=ORIG
        else: k=AF.keep(r['pid'],r['function'],art=a)
    except Late: k=(False,'time limit'); U.candidate_versions=ORIG
    except Exception as e: k=(False,'ERR '+repr(e)[:120])
    finally: signal.alarm(0)
    return dict(r,keep=k[0],why=str(k[1])[:200],t=round(time.time()-t,1))
if __name__=='__main__':
    from multiprocessing import Pool; import collections
    L=[json.loads(l) for l in open(sys.argv[1])]; C=collections.Counter()
    with Pool(4) as p, open(sys.argv[2],'w',buffering=1) as o:
        for r in p.imap_unordered(one,L): o.write(json.dumps(r)+'\n'); C[AF.shape(r['pid']),r['keep']]+=1; C[r['why'][:12]]+=1
    for k,v in sorted(C.items(),key=str): print(k,v)

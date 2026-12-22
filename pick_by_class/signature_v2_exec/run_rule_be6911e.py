"""Run RULES_V14_CTU_AC on files: rule_ac.py FILES OUT RULEDIR -> rows {path, contract, function, pid, text}"""
import json,multiprocessing as mp,os,re,sys
def init(d):
    global C,F; sys.path.insert(0,d); import ctu_ac as C, facts as F
def one(p):
    s=open(p,errors='replace').read()
    try: f,why=C.analyze({'a.sol':s})
    except Exception as e: return p,None,repr(e)[:80]
    if f is None: return p,None,why
    L=s.split('\n')
    return p,[dict(path=p,contract=x['contract'],function=x['function'],pid=x['pid'],line=x['fn_line']) for v in f.values() for x in v],'ok'
if __name__=='__main__':
    n={}
    with mp.Pool(4,init,(sys.argv[3],),maxtasksperchild=100) as pool,open(sys.argv[2],'w') as o:
        for p,r,w in pool.imap_unordered(one,open(sys.argv[1]).read().splitlines(),2):
            n[w[:12]]=n.get(w[:12],0)+1
            o.write(json.dumps(dict(path=p,ok=r is not None,why=w,hits=r or []))+'\n')
    print(sorted(n.items(),key=lambda x:-x[1])[:6])

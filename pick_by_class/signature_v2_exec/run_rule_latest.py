"""Newest rule set (ctu_ac + ac_more, both flags): rule_ac2.py FILES OUT RULEDIR"""
import json,multiprocessing as mp,sys
def init(d):
    global C,M; sys.path.insert(0,d); import ctu_ac as C, ac_more as M
def one(p):
    s=open(p,errors='replace').read(); hits=[]; why='ok'
    for X in (C,M):
        try: f,w=X.analyze({'a.sol':s})
        except Exception as e: f,w=None,repr(e)[:80]
        if f is None: why=w or 'none'; continue
        hits+=[dict(contract=x['contract'],function=x['function'],pid=x['pid'],line=x['fn_line']) for v in f.values() for x in v if x['pid'] not in getattr(X,'WEAK',())]
    return p,hits,why
if __name__=='__main__':
    n={}
    with mp.Pool(4,init,(sys.argv[3],),maxtasksperchild=100) as pool,open(sys.argv[2],'w') as o:
        for p,r,w in pool.imap_unordered(one,[x for x in open(sys.argv[1]).read().split('\n') if x],2):
            n[w[:12]]=n.get(w[:12],0)+1; o.write(json.dumps(dict(path=p,ok=w=='ok',why=w,hits=r))+'\n')
    print(sorted(n.items(),key=lambda x:-x[1])[:6])

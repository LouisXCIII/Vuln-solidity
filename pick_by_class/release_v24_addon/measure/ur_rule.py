import sys,json,re
from multiprocessing import Pool
sys.path.insert(0,'/home/user/w/v9o3ee/pick_by_class/rules_v13'); import ur_typed as U
C=json.load(open('/home/user/b/ur_cand.json')); V={c['path']:c['solc'] for c in C}
def f(p):
    try: t=open('/home/user/b/src/eth/'+p,encoding='utf-8',errors='replace').read(); r,w=U.analyze({'a.sol':t},V[p],timeout=60)
    except Exception as e: return p,None,repr(e)[:80]
    return p,r and r['a.sol'],w
if __name__=='__main__':
    U.installed.__wrapped__ if 0 else None
    H=U.installed(); U.installed=lambda:H
    with open('/home/user/b/ur/rule.jsonl','w') as o,Pool(3) as P:
        for p,r,w in P.imap_unordered(f,sorted(V),8): o.write(json.dumps([p,r,w])+'\n'); o.flush()

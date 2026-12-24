"""trial.py CLASS_FILTER OUT : run flow_exec on graded dev rows"""
import os,sys,time,json,collections
sys.path[:0]=['/home/user/s','/home/user/Vuln-solidity/pick_by_class/alert_filter_v1']
from norm import rows,lb; from getsrc import loc; import comp, flow_exec as F
from multiprocessing import Pool
def one(i):
    r=rows[i]; t=time.time()
    try:
        c,f=r['fn'].split('.',1); a=comp.build(*loc(r['addr']),c)
        if not a: v=('NOCOMPILE','')
        else:
            if r['cls']=='TOD': a['venues']=comp.venues(*loc(r['addr']))
            v=F.confirm(a,f,'HASH_PRIZE' if r['pid']=='HASH_PRIZE' else r['cls'],runs=int(sys.argv[3]),role=r['cls']=='TOD' and r['pid']!='HASH_PRIZE')
    except Exception as e: v=('ERR',repr(e)[:120])
    return i,v[0],v[1],round(time.time()-t,1)
if __name__=='__main__':
    I=[i for i,r in enumerate(rows) if r['set'][:2] in('id','to','tr') and r['cls'] in sys.argv[1].split(',') and r['pid'] not in('SELLER_PRICE',)]
    # every wrong alert, and a fixed random part of the right ones
    import random; random.Random(3).shuffle(I)
    n=int(sys.argv[4]) if len(sys.argv)>4 else 10**9; W=[i for i in I if not rows[i]['ok']]; G=[i for i in I if rows[i]['ok']][:n]
    if os.environ.get('ONLY'): M={(x['set'],x['id']) for x in map(json.loads,open(os.environ['ONLY'])) if x['v']=='NOT_SEEN' and x['ok']}; W=[]; G=[i for i in G if (rows[i]['set'],rows[i]['raw']['id']) in M]
    t=time.time()
    with Pool(4) as p, open(sys.argv[2],'w') as o:
        D=collections.defaultdict(collections.Counter); E=collections.Counter(); T=0
        for i,v,d,s in p.imap_unordered(one,W+G):
            r=rows[i]; D[r['cls'],r['pid'],r['ok']][v]+=1; T+=s; o.write(json.dumps(dict(set=r['set'],id=r['raw']['id'],pid=r['pid'],fn=r['fn'],ok=r['ok'],v=v,d=d,s=s))+'\n')
            if v=='ERR': E[d]+=1
    for k in sorted(D,key=str): print(k,dict(D[k]))
    print(E.most_common(5),'cpu',round(T),'wall',round(time.time()-t))

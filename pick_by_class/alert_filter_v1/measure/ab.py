"""small A/B on a fixed mix of misses and hits"""
import os,sys,json,random,collections,time
sys.path[:0]=['/home/user/s','/home/user/Vuln-solidity/pick_by_class/alert_filter_v1']
sys.argv=['x','','',os.environ.get('B','800')]; import trial as T
from multiprocessing import Pool
L=[x for f in ('/tmp/m_ts.jsonl','/tmp/k_tod.jsonl') for x in map(json.loads,open(f)) if x['ok'] and x['s']<6]
random.Random(5).shuffle(L); key={(r['set'],r['raw'].get('id')):i for i,r in enumerate(T.rows)}
M=[x for x in L if x['v']=='NOT_SEEN'][:70]+[x for x in L if x['v']!='NOT_SEEN'][:50]
if __name__=='__main__':
    t=time.time()
    with Pool(2) as p: R=p.map(T.one,[key[x['set'],x['id']] for x in M],1)
    C=collections.Counter(('miss' if x['v']=='NOT_SEEN' else 'hit',x['set'][:2],r[1][:4]=='SEEN') for x,r in zip(M,R)); print({k:os.environ.get(k) for k in('X1','X2','X3')},sum(r[1][:4]=='SEEN' for r in R),sorted((k,v) for k,v in C.items() if k[2]),round(time.time()-t))

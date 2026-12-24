"""full.py CLASS OUT RUNS: the filter of alert_filter.py over every graded development alert of one group (TOD, Timestamp, AC)"""
import sys,json,time,os,signal,collections
CL,OUT,N=sys.argv[1],sys.argv[2],int(sys.argv[3])
sys.path[:0]=['/home/user/s','/home/user/Vuln-solidity/pick_by_class/alert_filter_v1']
import comp, flow_exec as F, alert_filter as AF
from norm import rows; from getsrc import loc
from multiprocessing import Pool
class Late(BaseException): pass
def boom(*a): signal.alarm(3); raise Late()
def one(j):
    t=time.time(); signal.signal(signal.SIGALRM,boom); signal.alarm(100)
    try:
        if CL=='AC':
            pid=j['pid']; fn=j['function']; c=AF.FLOW_AC.get(pid)
            if j['old']=='CONFIRMED': v=('CONFIRMED','')
            elif not c: v=('nocheck','')
            else: comp.SRC=''; a=comp.build(os.path.dirname(j['p']),os.path.basename(j['p']),j['contract']); v=F.confirm(a,fn,c,N) if a else ('NOCOMPILE','')
        else:
            c,fn=j['fn'].split('.',1); q=loc(j['addr']); a=comp.build(*q,c)
            if a and CL=='TOD': a['venues']=comp.venues(*q)
            k=AF.FLOW[j['pid']]; v=F.confirm(a,fn,k,N,role=k=='TOD') if a else ('NOCOMPILE','')
    except Late: v=('TIME','')
    except Exception as e: v=('ERR',repr(e)[:150])
    finally: signal.alarm(0)
    r=dict(set=j['set'],id=j['raw'].get('id'),pid=j['pid'],fn=j['fn'],ok=j['ok']) if CL!='AC' else dict({k:j.get(k) for k in('id','pid','contract','function','ok','old','round')})
    return dict(r,v=v[0],d=v[1],s=round(time.time()-t,1))
if __name__=='__main__':
    if CL=='AC': J=[json.loads(l) for l in open('/home/user/dev/ac_dev.jsonl.x')]
    else: J=[r for r in rows if r['set'][:2] in('id','to','tr') and r['cls']==CL and r['pid'] in AF.FLOW]
    C=collections.Counter()
    with Pool(4) as p, open(OUT,'w',buffering=1) as o:
        for r in p.imap_unordered(one,J): o.write(json.dumps(r)+'\n'); C[r['pid'],r['ok'],r['v']]+=1
    for k,v in sorted(C.items()): print(k,v)

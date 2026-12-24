"""Run the v13/v14 rules on the Sourcify batch, with the compiler, file names and remappings of the verified build.
usage: run_sourcify.py dev|held OUT   (held: only for the registered recall measurement). Prints counts only; alerts go to OUT."""
import sys,json,collections,concurrent.futures as cf
W='/home/user/wt/'
sys.path[:0]=[W+'aznvkz/pick_by_class/rules_v14',W+'3qqp3n/pick_by_class/rules_v14_ctu_ac',W+'v9o3ee/pick_by_class/rules_v13',W+'3qqp3n/pick_by_class/exec_check_v1']
def job(a):
    tool,c,ad=a
    j=json.load(open('/home/user/src/srcfy/%d_%s.json'%(c,ad))); k=j['compilation']
    if k['language']!='Solidity': return tool,c,ad,None,k['language']
    src={p:s['content'] for p,s in j['sources'].items()}
    try:
        if tool=='ur': import ur_typed as T
        elif tool=='tr': import time_reen_typed as T
        else: import ctu_ac as T
        r,why=T.analyze(src,compiler=k['compilerVersion'],remappings=(k.get('compilerSettings') or {}).get('remappings') or (),timeout=100)
        return tool,c,ad,(r if r is None or isinstance(r,list) else [dict(x,file=f) for f,v in r.items() for x in v]),why
    except Exception as e: return tool,c,ad,None,'ERR '+repr(e)[:200]
if __name__=='__main__':
    R=[json.loads(l) for l in open('/home/user/src/ra/split_sourcify.jsonl')]
    U=sorted({(r['chain_id'],r['address']) for r in R if r['split']==sys.argv[1]})
    with cf.ProcessPoolExecutor(4) as ex: res=list(ex.map(job,[(t,*u) for u in U for t in('ur','tr','ca')]))
    json.dump([dict(tool=a,chain_id=b,address=c,alerts=d,status=e) for a,b,c,d,e in res],open(sys.argv[2],'w'),default=str,indent=0)
    print(len(U),collections.Counter((a,str(e).split(' ')[0]) for a,b,c,d,e in res))
    for a,b,c,d,e in res:
        if d is None: print('NO',a,b,c,str(e)[:160])

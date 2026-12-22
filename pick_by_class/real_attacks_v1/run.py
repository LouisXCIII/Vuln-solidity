"""Run the current v13/v14 rules on one half of the split. usage: run.py dev|held OUT  (held: only for the registered recall measurement)"""
import sys,os,json,re,collections,concurrent.futures as cf
W='/home/user/wt/'
sys.path[:0]=[W+'aznvkz/pick_by_class/rules_v14',W+'3qqp3n/pick_by_class/rules_v14_ctu_ac',W+'v9o3ee/pick_by_class/rules_v13',W+'3qqp3n/pick_by_class/exec_check_v1']
def job(a):
    tool,key,files=a
    src={os.path.basename(f):open(f,errors='replace').read() for f in files}
    src={k:re.sub(r'import\s[^;]*;',lambda m:re.sub(r'[^\n]',' ',m[0]),v) if len(src)==1 else v for k,v in src.items()}
    try:
        if tool=='ur': import ur_typed as T
        elif tool=='tr': import time_reen_typed as T
        else: import ctu_ac as T
        r,why=T.analyze(src,timeout=100)
        return tool,key,(r if r is None else (r if isinstance(r,list) else [dict(x,file=k) for k,v in r.items() for x in v])),why
    except Exception as e: return tool,key,None,'ERR '+repr(e)[:200]
if __name__=='__main__':
    R=[r for r in json.load(open('/home/user/src/ra/split.json')) if r['split']==sys.argv[1]]
    C=json.load(open('/home/user/src/ra/comp_%s.json'%sys.argv[1])); jobs=[]
    ALLF=sorted(C)
    for f in ALLF:
        if C[f]['q']:
            for t in('ur','tr','ca'): jobs.append((t,f,['/home/user/src/'+C[f]['q']]))
    with cf.ProcessPoolExecutor(4) as ex: res=list(ex.map(job,jobs))
    json.dump([dict(tool=a,key=b,alerts=c,status=d) for a,b,c,d in res],open(sys.argv[2],'w'),default=str,indent=0)
    print(collections.Counter((a,str(d).split(' ')[0]) for a,b,c,d in res))
    for a,b,c,d in res:
        if c is None: print('NO',a,b[:60],str(d)[:160])
        for x in c or []: print(a,b.split('/')[-1][41:],x.get('pid') or x.get('rule') or x.get('shape'),x.get('fn') or x.get('function') or x.get('fn_name'),x.get('line') or x.get('site_line') or '')

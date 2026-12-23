"""Run one current rule set on the DEVELOPMENT incidents of both batches. usage: rerun.py tr|ca|tod|int OUT
One process per rule set, because two of them have a different `facts.py`. Held incidents are refused by address, not only by the split column."""
import sys,json,os,re,collections,concurrent.futures as cf
W='/home/user/wt/'; HERE=os.path.dirname(os.path.abspath(__file__))
P={'tr':'tr15/pick_by_class/rules_v14','ca':'ca16/pick_by_class/rules_v14_ctu_ac','tod':'tod/pick_by_class/rules_v15_tod','int':'intdos/pick_by_class/rules_v14_int_dos'}
def run(tool,src,comp,rm):
    if tool=='tr': import time_reen_typed as T; return T.analyze(src,compiler=comp,remappings=rm,timeout=100)
    if tool=='tod': import tod_typed as T; return T.analyze(src,compiler=comp,remappings=rm,timeout=100)
    if tool=='int': import int_dos as T; return T.analyze(src,compiler=comp,remappings=rm,timeout=100)
    import facts as F,ctu_ac,ac_more,ac_v16
    u,why=F.load(src,comp,rm,100)
    if u is None: return None,why
    return [f for m in(ctu_ac,ac_more,ac_v16) for f in m.findings(u)],why
def job(a):
    tool,key,src,comp,rm=a
    try:
        r,why=run(tool,src,comp,rm)
        return key,(r if r is None or isinstance(r,list) else [dict(x,file=f) for f,v in r.items() for x in v]),why
    except Exception as e: return key,None,'ERR '+repr(e)[:200]
def jobs(tool):
    rows=[json.loads(l) for f in('split.jsonl','split_sourcify.jsonl') for l in open(HERE+'/'+f)]
    held={x['address'].lower() for x in rows if x['split']=='held' and x.get('address')}
    C=json.load(open('/home/user/src/ra/comp_dev.json'))
    for f in sorted(C):
        if not C[f]['q']: continue
        assert not any(h[2:] in f.lower() for h in held),f
        s=open('/home/user/src/'+C[f]['q'],errors='replace').read()
        s=re.sub(r'import\s[^;]*;',lambda m:re.sub(r'[^\n]',' ',m[0]),s)
        yield tool,f,{os.path.basename(f):s},None,()
    for c,ad in sorted({(r['chain_id'],r['address']) for r in rows if r['split']=='dev' and 'chain_id' in r}):
        assert ad.lower() not in held,ad
        j=json.load(open('/home/user/src/srcfy/%d_%s.json'%(c,ad))); k=j['compilation']
        if k['language']=='Solidity': yield tool,'%d:%s'%(c,ad),{p:s['content'] for p,s in j['sources'].items()},k['compilerVersion'],(k.get('compilerSettings') or {}).get('remappings') or ()
if __name__=='__main__':
    tool=sys.argv[1]; sys.path.insert(0,W+P[tool])
    with cf.ProcessPoolExecutor(4) as ex: res=list(ex.map(job,list(jobs(tool))))
    json.dump([dict(tool=tool,key=a,alerts=b,status=c) for a,b,c in res],open(sys.argv[2],'w'),default=str,indent=0)
    print(tool,len(res),collections.Counter(str(c).split(' ')[0] for _,_,c in res))
    for a,b,c in res:
        if b is None: print('NO',a[:70],str(c)[:140])

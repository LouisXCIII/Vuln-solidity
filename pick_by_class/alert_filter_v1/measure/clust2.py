"""alerts of the scan -> one per new cluster, in the random file order"""
import sys,json,re; sys.path.insert(0,'/home/user/s')
from multiprocessing import Pool
import page as PG
from norm import rows; from getsrc import loc
sh=lambda p:p.replace('TOD_TOD_V15_','').replace('TOD_V15_','')
def grams(s):
    t=re.findall(r'\w+|[^\w\s]',re.sub(r'//[^\n]*|/\*.*?\*/','',s,flags=re.S)); return {tuple(t[i:i+4]) for i in range(max(1,len(t)-3))}
def old(i):
    r=rows[i]
    try: c,f=r['fn'].split('.',1); p=PG.page(open('/home/user/src/'+'/'.join(loc(r['addr'])),errors='replace').read(),c,f,'')
    except Exception: return None
    return (sh(r['pid']),p[0]) if p else None
if __name__=='__main__':
    N=int(sys.argv[1]); idx={p:i for i,p in enumerate(open('/home/user/fresh/scan2.lst').read().split())}
    S=sorted((json.loads(l) for l in open('/home/user/f2/scan.jsonl')),key=lambda r:idx[r['p']]); S=[r for r in S if idx[r['p']]<N]
    with Pool(4) as p: O=[x for x in p.map(old,[i for i,r in enumerate(rows) if r['cls'] in('TOD','Timestamp')],8) if x]
    for n in(7,8,9,10): O+=[(r['pid'],r['src']) for r in map(json.loads,open(f'/mnt/project-files/ctu_ac_v14/work/r{n}_rows.jsonl'))]
    O+=[(r['pid'],r.get('src') or r['code']) for r in map(json.loads,open('/mnt/project-files/ctu_ac_v14/fresh3_exec.jsonl'))]
    O+=[(r['pid'],r['src']) for r in map(json.loads,open('/home/user/fresh/clusters_v1.jsonl'))]          # version 1's sample
    G={}
    for p,s in O: G.setdefault(p,[]).append(grams(s))
    out=[];na=0
    for r in S:
        for h in r['h']:
            k=sh(h['pid'])
            if k=='SELLER_PRICE': continue
            na+=1; g=grams(h['src'])
            if any(min(len(g),len(q))*2>=max(len(g),len(q)) and len(g&q)/len(g|q)>=.5 for q in G.get(k,[])): continue
            G.setdefault(k,[]).append(g); out.append(dict(h,pid=k,p=r['p'],order=len(out)))
    import collections
    print('files',len(S),'compiled',sum(r['st']=='ok' for r in S),'alerts',na,'new clusters',len(out),collections.Counter(x['pid'] for x in out),'old',len(O))
    open('/home/user/f2/clusters.jsonl','w').write(''.join(json.dumps(x)+'\n' for x in out))

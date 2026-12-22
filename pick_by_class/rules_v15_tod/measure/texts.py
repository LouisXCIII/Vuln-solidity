# texts.py HITS.jsonl OUT.jsonl : path text + sink text of every alert (for clustering)
import sys,json,pages
from multiprocessing import Pool
def one(l):
    j=json.loads(l); out=[]
    if not j['hits']: return out
    u,n,why=pages.load(j['path'],j['v'])
    if u is None: return [dict(path=j['path'],i=i,pid=h['pid'],err=why) for i,h in enumerate(j['hits'])]
    for i,h in enumerate(j['hits']):
        try:
            leaf,f,r=pages.runs(u,h); p,s=pages.path_text(u,r,h); e=None
        except Exception as x: p,s,e=pages.strip(h['entry_code']),pages.strip(h['fn_code']),repr(x)[:90]
        out.append(dict(path=j['path'],i=i,pid=h['pid'],p=p,s=s,err=e))
    return out
if __name__=='__main__':
    with Pool(4) as P,open(sys.argv[2],'w') as o:
        n=b=0
        for r in P.imap_unordered(one,open(sys.argv[1]).read().splitlines(),4):
            for x in r: o.write(json.dumps(x)+'\n');n+=1;b+=bool(x['err']); 
            for x in r[:1]:
                if x['err'] and b<8: print(x['path'],x['err'])
    print(n,b)

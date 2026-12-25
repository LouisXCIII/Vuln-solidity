"""Addendum proposals (NOT the registered patterns): A1 = C4 sources in any function; A2 = A1, or time/number hashed (keccak256/sha3) in the same function and reduced with %"""
import sys;sys.path.insert(0,'/home/user/w')
import re,census as c
KH=re.compile(r'(?:keccak256|sha3|sha256)\s*\([^;]*(?:block\.(?:timestamp|number|difficulty|prevrandao|coinbase)|blockhash|\bnow\b)[^;]*',re.S)
Q=re.compile(r'blockhash|block\.(?:difficulty|prevrandao|timestamp|number)|\bnow\b')
def scan(raw):
    b=c.blank(raw);e=c.era(b);res=[]
    if not Q.search(b): return e,[]
    for s,j,k,kind in c.functions(b):
        tb=b[s:k];p=[]
        if c.C4.search(tb): p.append('A1')
        if p or (KH.search(tb) and '%' in tb): p.append('A2')
        if p:
            tk=c.TOK2.findall(tb);p2=c.hashlib.sha1
            res.append((p,s,p2(' '.join(tk).encode('utf-8','replace')).hexdigest(),p2(' '.join(c.ab(tk)).encode('utf-8','replace')).hexdigest(),tb))
    return e,res
c.scan=scan
c.filelevel=lambda raw,e,res: sorted({x for r in res for x in r[0]})
c.one.__globals__['scan']=scan
if __name__=='__main__':
    n=0;seen=set()
    with c.Pool(4) as p, c.gzip.open(sys.argv[2],'wt',compresslevel=1) as o:
        for a,e,f,r,sh in p.imap_unordered(c.one,c.rows(sys.argv[1]),chunksize=60):
            keep=[]
            for q,x,b,g in r:
                nw=x not in seen;seen.add(x);keep.append([q,x,b,g if nw else None])
            o.write(c.json.dumps([a,e,f,keep,sh])+'\n')

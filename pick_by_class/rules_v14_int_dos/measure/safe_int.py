# safe_int.py JOBS OUT I N [strict]: functions with raw arithmetic on a caller's number where z3 proves that no wrap is possible on any finished path
import sys,json,os,gzip,orjson,random,re,time,resource
sys.path.insert(0,'rule'); sys.setrecursionlimit(8000)
import z3, facts as F, symwalk as S, int_dos as I
from symwalk import names
I_,N=int(sys.argv[3]),int(sys.argv[4]); J=list(open(sys.argv[1])); random.Random(9).shuffle(J); end=time.time()+float(sys.argv[5])
def unsat(cs):
    s=z3.SolverFor('QF_BV'); s.set('rlimit',2000000); s.set('timeout',800); s.add(*cs); return s.check()==z3.unsat
def file(l,o):
    j=json.loads(l); f='ast/'+j['id']+'.json.gz'
    if not os.path.exists(f): return
    d=orjson.loads(gzip.open(f).read())
    if 'ast' not in d: return
    v=tuple(map(int,d['version'].split('.')))
    if v>=(0,8,0): return
    s=open(j['path'],encoding='utf-8',errors='replace').read(); u=F.Unit({'a.sol':d['ast']},{'a.sol':s}); t0=time.time()
    for con in u.leaves[:3]:
        leaf=F.Leaf(u,con)
        for f in leaf.entries:
            c=u.text(f)
            if time.time()-t0>8 or len(c)>1800 or not re.search(r'[-+*]=?\s*_?[a-z]',c) or 'onlyOwner' in c: continue
            if 'int' not in I.relevant(leaf,f,True): continue
            try: x=S.Exec(leaf,f,True)
            except (S.Budget,RecursionError): continue
            n=0; ok=True
            for p in x.paths:
                if any(k[:2]=='U:' for c0 in p.cons for k in names(c0)): ok=False
                w=I.world(x,p)
                if w is None: ok=False
                if not ok: break
                for op in p.ops:
                    if op['fn']['id']!=f['id'] and op['op']!='cast' and False: continue
                    if not any(k[:2] in('P:','V:','R:') for k in names(op['a'])|names(op['b'])): continue
                    pv=I.used(p,op['a'],'')|I.used(p,op['b'],'')
                    if not any(k[:2]=='P:' for k in pv): continue
                    core=p.cons+p.few+[op['wrap']]
                    if not unsat(core+I.need(p,core)+w): ok=False; break
                    n+=1
            if ok and n and x.paths:
                o.write(json.dumps(dict(id=j['id'],path=j['src'],version=d['version'],contract=con['name'],csrc=con['src'],function=f.get('name'),fsrc=f['src'],code=c,ev={},pid='SAFE_INT',n=n))+'\n'); o.flush()
with open(sys.argv[2],'w') as o:
    for l in J[I_::N]:
        if time.time()>end: break
        try: file(l,o)
        except Exception as e: pass

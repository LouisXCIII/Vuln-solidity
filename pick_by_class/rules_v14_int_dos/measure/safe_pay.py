# safe_pay.py JOBS OUT I N SECONDS: functions that pay ether, where every receiver is the caller, an argument, or an address set in the constructor only
import sys,json,os,gzip,orjson,random,re,time
sys.path.insert(0,'rule'); sys.setrecursionlimit(8000)
import z3, facts as F, symwalk as S, int_dos as I, ctx
from symwalk import names
J=list(open(sys.argv[1])); random.Random(11).shuffle(J); I_,N=int(sys.argv[3]),int(sys.argv[4]); end=time.time()+float(sys.argv[5])
def file(l,o):
    j=json.loads(l); f='ast/'+j['id']+'.json.gz'
    if not os.path.exists(f): return
    d=orjson.loads(gzip.open(f).read())
    if 'ast' not in d: return
    v=tuple(map(int,d['version'].split('.')))
    s=open(j['path'],encoding='utf-8',errors='replace').read(); u=F.Unit({'a.sol':d['ast']},{'a.sol':s}); t0=time.time()
    for con in u.leaves[:3]:
        leaf=F.Leaf(u,con)
        for f in leaf.entries:
            c=u.text(f)
            if time.time()-t0>8 or len(c)>1800 or 'onlyOwner' in c: continue
            used=I.reach(leaf,f)
            # no loop over anything stored, and no external call that is not a payment
            t=' '.join(u.text(g) for g in used)
            if not re.search(r'\.\s*(?:transfer|send|call)\b',t): continue
            loops=[n for g in used for n in F._walk(g) if n['nodeType'] in('ForStatement','WhileStatement','DoWhileStatement')]
            if any(m.get('nodeType')=='Identifier' and m.get('referencedDeclaration') in leaf.state for n in loops for m in F._walk(n)): continue
            try: x=S.Exec(leaf,f,v<(0,8,0))
            except (S.Budget,RecursionError): continue
            sends=[s0 for p in x.paths for s0 in p.sends]
            if not sends or any(p.exts for p in x.paths) or any('U:' in str(k) for p in x.paths for c0 in p.cons for k in names(c0)): continue
            kinds={(I.var_of(s0['target']) or '?') for s0 in sends}
            if not all(k=='W:sender' or k[:2]=='P:' for k in kinds): continue
            kind='list' if loops else 'caller' if kinds=={'W:sender'} else 'param'
            if kind=='param': continue
            o.write(json.dumps(dict(id=j['id'],path=j['src'],version=d['version'],contract=con['name'],csrc=con['src'],function=f.get('name'),fsrc=f['src'],code=c,ev={},pid='SAFE_PAY_'+kind))+'\n'); o.flush()
with open(sys.argv[2],'w') as o:
    for l in J[I_::N]:
        if time.time()>end: break
        try: file(l,o)
        except Exception as e: pass

"""IntegerOU and DoS negatives from real functions, as the decoys of PR 26 (safe_int.py, safe_pay.py) that two blind graders checked.
IntegerOU: raw arithmetic on a caller's number, solc < 0.8, z3 shows that no wrap is possible on any path a stranger finishes.
DoS: ether goes only to the caller or to a list that the caller gives; no loop over storage, no other external call. OUT SECONDS I N JOBS"""
import sys,os,re,json,time
os.environ.setdefault('SOLC_DIR',os.path.expanduser('~/.solcx')); W=os.environ.get('W','/home/user/w/')
sys.path[:0]=[W+'ebu8y4/pick_by_class/rules_v14_int_dos',W+'v9o3ee/pick_by_class/rules_v13']; sys.setrecursionlimit(8000)
import z3, facts as F, full_walk; full_walk.load(W+'ebu8y4/pick_by_class/rules_v14_int_dos')   # every path, see full_walk.py
import symwalk as S, int_dos as I, ur_typed as U
from symwalk import names
SRC='/home/user/b/src/'; own=re.compile(r'owner|admin|\bonly|minter|govern|auth',re.I)
def unsat(cs):
    s=z3.SolverFor('QF_BV'); s.set('rlimit',2000000); s.set('timeout',800); s.add(*cs); return s.check()==z3.unsat
def ints(u,v,t0):
    for con in u.leaves[:3]:
        leaf=F.Leaf(u,con)
        for f in leaf.entries:
            c=u.text(f)
            if time.time()-t0>8 or not f.get('name') or len(c)>1800 or not re.search(r'[-+*]=?\s*_?[a-z]',c) or own.search(c) or 'int' not in I.relevant(leaf,f,True): continue
            try: x=S.Exec(leaf,f,True); x.never=I.never(leaf)
            except (S.Budget,RecursionError): continue
            n=0; ok=not x.cut and not x.loopcut
            for p in x.paths:
                if any(k[:2]=='U:' for c0 in p.cons for k in names(c0)): ok=False
                w=I.world(x,p)
                if w is None: ok=False
                if not ok: break
                for op in p.ops:
                    if not any(k[:2] in('P:','V:','R:') for k in names(op['a'])|names(op['b'])): continue
                    if not any(k[:2]=='P:' for k in I.used(p,op['a'],'')|I.used(p,op['b'],'')): continue
                    core=p.cons+p.few+[op['wrap']]
                    if not unsat(core+I.need(p,core)+w): ok=False; break
                    n+=1
            if ok and n and x.paths: yield dict(cls='IntegerOU',pid='NEG_Z3_NO_WRAP',contract=con['name'],function=f['name'],body=c,why='z3: %d operations on caller values, none can wrap'%n)
def pays(u,v,t0):
    for con in u.leaves[:3]:
        leaf=F.Leaf(u,con)
        for f in leaf.entries:
            c=u.text(f)
            if time.time()-t0>8 or not f.get('name') or len(c)>1800 or own.search(c) or re.search(r'require\(\s*msg\.sender\s*==',c): continue
            t=' '.join(u.text(g) for g in I.reach(leaf,f))
            if not re.search(r'\.\s*(?:transfer|send|call)\b',t): continue
            loops=[n for g in I.reach(leaf,f) for n in F._walk(g) if n['nodeType'] in('ForStatement','WhileStatement','DoWhileStatement')]
            if any(m.get('nodeType')=='Identifier' and m.get('referencedDeclaration') in leaf.state for n in loops for m in F._walk(n)): continue
            try: x=S.Exec(leaf,f,v<(0,8,0)); x.never=I.never(leaf)
            except (S.Budget,RecursionError): continue
            if x.cut: continue
            sends=[s0 for p in x.paths for s0 in p.sends]
            if not sends or any(p.exts for p in x.paths) or any('U:' in str(k) for p in x.paths for c0 in p.cons for k in names(c0)): continue
            kinds={(I.var_of(s0['target']) or '?') for s0 in sends}
            if not all(k=='W:sender' or k[:2]=='P:' for k in kinds): continue
            kind='LIST' if loops else 'CALLER' if kinds=={'W:sender'} else None
            if kind: yield dict(cls='DoS',pid='NEG_PAY_'+kind,contract=con['name'],function=f['name'],body=c,why='every payment goes to the caller or to a list the caller gives')
def one(c,p,want):
    s=open(SRC+c+'/'+p,encoding='utf-8',errors='replace').read(); vs=U.candidate_versions({'a.sol':s})
    for v in vs:
        a,why=F._solc(v,{'a.sol':s},(),25)
        if a: break
    else: return 'nocompile',[]
    u=F.Unit(a,{'a.sol':s}); t0=time.time(); out=[]
    if 'I' in want and v<(0,8,0): out+=ints(u,v,t0)
    if 'P' in want: out+=pays(u,v,time.time())
    return 'ok',[dict(x,chain=c,path=p,solc='%d.%d.%d'%v,flat=False) for x in out]
if __name__=='__main__':
    out,sec,i,N=sys.argv[1],float(sys.argv[2]),int(sys.argv[3]),int(sys.argv[4]); end=time.time()+sec; k={}
    with open(out,'a') as o:
        for q,(c,p,w) in enumerate(json.load(open(sys.argv[5]))[i::N]):
            if time.time()>end: break
            try: st,r=one(c,p,w)
            except Exception as e: st,r='EXC '+repr(e)[:60],[]
            k[st]=k.get(st,0)+1
            for x in r: o.write(json.dumps(x)+'\n')
            o.flush()
    print(i,q,k)

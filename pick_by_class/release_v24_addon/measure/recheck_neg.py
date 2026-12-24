"""Re-check the generated SAFE rows of IntegerOU (z3) and DoS (payments) of the v2.4 package with every path walked. Adds: cut (paths left over), loopcut (a loop needs more than two rounds), 
wrap_plain (an operation can wrap with only the time and value bounds), wrap_world (also under the 'realistic storage' bounds the generator used). Usage: recheck_neg.py OUT"""
import sys,os,json,re,gzip,signal,time,glob
os.environ['SOLC_DIR']='/root/.solcx'; W='/home/user/w/'; D=W+'ebu8y4/pick_by_class/rules_v14_int_dos'; sys.path[:0]=[D,W+'v9o3ee/pick_by_class/rules_v13']; sys.setrecursionlimit(8000)
import z3,facts as F,full_walk; full_walk.load(D)
import symwalk as S,int_dos as I,ur_typed as U
from symwalk import names
T,V=z3.BitVec('T:now',S.W),z3.BitVec('V:value',S.W); LIM=[z3.UGT(T,1500000000),z3.ULT(T,2000000000),z3.ULT(V,z3.BitVecVal(2**90,S.W))]
def z(cs):
    s=z3.SolverFor('QF_BV'); s.set('timeout',1500); s.add(*cs); return str(s.check())
class Late(BaseException): pass
def boom(*a): signal.alarm(3); raise Late()
def one(r):
    signal.signal(signal.SIGALRM,boom); signal.alarm(110); o=dict(id=r['id'],use=r['use'],mech=r['mech'],func=r['func'],contract=r['contract'],st='notfound'); 
    try:
        c={'sanctuary_eth':'eth'}.get(r['file'].split('/')[0],r['file'].split('/')[0].replace('sanctuary_','')); p='/home/user/b/src/%s/%s'%(c,r['file'].split('/',1)[1])
        s=open(p,encoding='utf-8',errors='replace').read()
        for v in U.candidate_versions({'a.sol':s}):
            a,_=F._solc(v,{'a.sol':s},(),25)
            if a: break
        u=F.Unit(a,{'a.sol':s}); norm=lambda t:re.sub(r'\s+','',t)
        for con in u.leaves:
            leaf=F.Leaf(u,con)
            for f in leaf.entries:
                if f.get('name')!=r['func'] or con['name']!=r['contract'] or norm(u.text(f)) not in norm(r['code']) and norm(r['code']) not in norm(u.text(f)): continue
                x=S.Exec(leaf,f,True); x.never=I.never(leaf); o.update(st='ok',paths=len(x.paths),cut=x.cut,loopcut=x.loopcut)
                if r['cls']=='DoS':
                    sends=[q for p0 in x.paths for q in p0.sends]; o.update(kinds=sorted({I.var_of(q['target']) or '?' for q in sends}),exts=any(p0.exts for p0 in x.paths)); return o
                n=0; seen=set(); o.update(wrap_plain=None,wrap_world=None,unknown=0,ops=0)
                for q in x.paths:
                    w=I.world(x,q)
                    for op in q.ops:
                        if not any(k[:2]=='P:' for k in I.used(q,op['a'],'')|I.used(q,op['b'],'')): continue
                        core=q.cons+[op['wrap']]; full=core+I.need(q,core); o['ops']+=1
                        a=z(full+LIM)
                        if a=='unknown': o['unknown']+=1
                        if a=='sat':
                            o['wrap_plain']=str(z3.simplify(op['wrap']))[:160]
                            if w is None: o['wrap_world']='path not understood'
                            elif z(full+w)=='sat': o['wrap_world']=o['wrap_plain']; return o
                return o
    except Late: o['st']='late'
    except Exception as e: o['st']='EXC '+repr(e)[:80]
    finally: signal.alarm(0)
    return o
if __name__=='__main__':
    from multiprocessing import Pool
    R=[r for r in map(json.loads,gzip.open('/mnt/project-files/v2.4/addon/addon_rows.jsonl.gz','rt')) if r['mech'] in('NEG_Z3_NO_WRAP','NEG_PAY_CALLER','NEG_PAY_LIST')]
    R.sort(key=lambda r:r['cls'],reverse=True)
    with Pool(4) as p,open(sys.argv[1],'w',buffering=1) as o:
        for r in p.imap_unordered(one,R): o.write(json.dumps(r)+'\n')

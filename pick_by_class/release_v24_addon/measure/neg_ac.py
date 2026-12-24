"""Guarded siblings for AccessControl / CallToUnknown: the same sinks as the rule shapes, but the run shows that a stranger is refused
while the stored owner gets the effect. Not "the rule is silent": both halves are observed. OUT SECONDS I N"""
import sys,os,re,json,time,random
os.environ.setdefault('SOLC_DIR',os.path.expanduser('~/.solcx')); RD=os.environ.get('RULES','/home/user/w/3qqp3n/pick_by_class/rules_v14_ctu_ac')
sys.path[:0]=[RD]; sys.setrecursionlimit(6000)
import facts as F, ctu_ac as R, ac_more as M, exec_confirm as E
from flat import flat
SRC='/home/user/b/src/'
def load(s,timeout=25):
    vs=F.candidate_versions({'a.sol':s},None)
    for src in (s,flat(s)):
        for v in vs[:2]:
            a,why=F._solc(v,{'a.sol':src},(),timeout)
            if a: return F.Unit(a,{'a.sol':src}),'pragma solidity %d.%d.%d;\n'%v+re.sub(r'\bpragma\s+solidity\s+[^;]+;','',src),v,src is not s
    return None,None,None,None
def pids(u,con):
    leaf=F.Leaf(u,con); walks=[(f,F.Walk(leaf,f)) for f in leaf.entries]; auth=R.auth_vars(leaf,[w for _,w in walks]); books=R.ledgers(leaf)
    for f,w in walks:
        n=w.entry.get('name') or ''
        if not n or w.entry.get('kind') in('fallback','receive','constructor'): continue
        pid=None
        for x in w.sinks:
            if 'guard' not in R.path(leaf,w,x): continue
            k=x['kind']
            if k=='SELFDESTRUCT': pid='ACC_V14_SELFDESTRUCT'
            elif k=='WRITE' and x['var'] in auth and not x['path'] and x['tags']=={'param'}: pid='ACC_V14_AUTH_WRITE'
            elif k=='WRITE' and x['var'] in books and x['keys'] and x['keys'][0]=={'param'}: pid={1:'ACC_V14_OPEN_MINT',-1:'ACC_V14_BURN_OTHERS'}.get(R.direction(x['node']))
            elif k=='LOW' and x['target']=={'param'} and x['low'] not in('send','transfer') and x['args'] and 'param' in x['args'][0]: pid='CTU_V14_ARB_CALL' if x['low']=='barecall' else 'CTU_V14_ARB_DELEGATECALL'
            elif k=='TRANSFER_FROM' and x['frm']=={'param'}: pid='ACC_V14_SPEND_APPROVAL'
            if pid: break
        if not pid and n not in M._CALLBACK:
            w2=M.Walk(leaf,f)
            if w2.sinks and all('guard' in R.path(leaf,w2,x) for x in w2.sinks):
                if M._is_setter(leaf,w2) and M._SETTER.match(n): pid='ACC_V15_OPEN_SETTER'
                elif any(x['kind']=='APPROVE' and x['to']=={'param'} for x in w2.sinks): pid='ACC_V15_OPEN_APPROVE'
                elif any(x['kind']=='SEND' and x['to']=={'param'} and x['amount']=={'param'} for x in w2.sinks): pid='ACC_V15_OPEN_SEND'
        if pid: yield pid,f,n
def judge(src,pid,con,fn):
    a=E.run(src,pid,con,fn)[0]
    if a!='NOT_SEEN': return a,''
    o=E.STRANGER,E.SECOND; E.STRANGER,E.SECOND=E.OWNER,E.ARGS[0]
    try: return a,E.run(src,pid,con,fn)[0]
    finally: E.STRANGER,E.SECOND=o
def one(c,p,ctu_only):
    s=open(SRC+c+'/'+p,encoding='utf-8',errors='replace').read(); u,full,v,fl=load(s); out=[]
    if not u: return 'nocompile',out
    t0=time.time(); cnt={}
    for con in u.leaves[:4]:
        if R._TEST.search(con['name']): continue
        for pid,f,n in pids(u,con):
            cl='CTU' if pid[:3]=='CTU' else 'AC'
            if cl=='AC' and (ctu_only or cnt.get('AC',0)>=2 or cnt.get(pid)): continue
            if time.time()-t0>20: break
            cnt[pid]=1
            a,b=judge(full,pid,con['name'],n)
            if a=='NOT_SEEN' and b=='CONFIRMED':
                cnt[cl]=cnt.get(cl,0)+1; out.append(dict(chain=c,path=p,cls='CallToUnknown' if cl=='CTU' else 'AccessControl',pid=pid,contract=con['name'],function=n,body=u.text(f),solc='%d.%d.%d'%v,flat=fl,evm='stranger refused, owner succeeds'))
    return 'ok',out
if __name__=='__main__':
    out,sec,i,n=sys.argv[1],float(sys.argv[2]),int(sys.argv[3]),int(sys.argv[4]); end=time.time()+sec
    J=json.load(open(sys.argv[5])); k={}
    with open(out,'a') as o:
        for q,(c,p,ctu) in enumerate(J[i::n]):
            if time.time()>end: break
            try: w,r=one(c,p,ctu)
            except Exception as e: w,r='EXC '+type(e).__name__,[]
            k[w]=k.get(w,0)+1
            for x in r: o.write(json.dumps(x)+'\n')
            o.flush()
    print(i,q,k)

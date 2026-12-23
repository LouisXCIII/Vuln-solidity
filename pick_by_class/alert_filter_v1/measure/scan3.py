import sys,os,re,json,hashlib,random,time,signal
os.environ['SOLC_DIR']='/home/user/solc'; sys.setrecursionlimit(8000)
P='/home/user/rules/pick_by_class/'
sys.path[:0]=['/home/user/s',P+'rules_v14',P+'rules_v15_tod',P+'rules_v14_ctu_ac','/home/user/Vuln-solidity/pick_by_class/rules_v13']
import facts as F, ctu_ac as A, ac_more as M, ac_v16 as N, tod_typed as T, time_reen_typed as R, ur_typed as U
from flat import flat
import comp_v as CV
SKIP={'ACC_V15_CALLBACK_START','ACC_V15_OPEN_FIXED_MINT'}
class Late(BaseException): pass
CM=re.compile(r'//[^\n]*|/\*[\s\S]*?\*/')
SH=re.compile(r'\.\s*(?:swap\w*|exchange\w*|exact(?:Input|Output)\w*|\w*[tT]oToken\w*|\w*ToEth\w*|add_?[lL]iquidity\w*|remove_?[lL]iquidity\w*|increaseLiquidity|joinPool|exitPool)\s*(?:\{[^}]*\})?\s*(?:\.value\([^)]*\))?\(')
def one(p):
    s=open(p,encoding='utf-8',errors='replace').read(); t0=time.time(); c=CM.sub(' ',s); n=flat(s); why='nofit'; ast=None
    for v in CV.versions(s):
        a,why=U._solc(v,{'a.sol':n},(),40)
        if a: ast=a['a.sol']; break
    if not ast: return dict(p=p,st=str(why)[:60],h=[])
    out=[]; er=[]; b=n.encode('utf-8','replace'); m=b.decode('utf-8','replace')
    def tx(src): o,k=map(int,src.split(':')[:2]); return b[o:o+k].decode('utf-8','replace')
    signal.alarm(40)
    try:
        try:
            u=F.Unit({'a.sol':ast},{'a.sol':n})
            for x in A.findings(u)+M.findings(u)+N.findings(u):
                if x['pid'] not in SKIP: out.append(dict(pid=x['pid'],contract=x['contract'],function=x['function'],line=x['line'],src=u.text(u.functions[x['fn_id']])))
        except Late: raise
        except Exception as e: er.append('AC '+repr(e)[:80])
        if SH.search(c) or re.search(r'keccak256|sha3|sha256',c) and re.search(r'transfer|mint',c):
            try:
                e=[]
                for x in T.findings([ast],[m],v,e):
                    out.append(dict(pid='TOD_'+x['pid'],contract=x['contract'],function=x['entry'],line=x['line'],src=tx(x['fn_src']) if x['fn_src']==x['entry_src'] else tx(x['entry_src'])+'\n'+tx(x['fn_src'])))
            except Late: raise
            except Exception as e: er.append('TOD '+repr(e)[:80])
        if '%' in c and re.search(r'keccak256|sha3|sha256',c) and re.search(r'\bnow\b|block\.timestamp',c):
            try:
                for x in R.findings([ast],[m],v,want=('Timestamp',),errors=[]): out.append(dict(pid=x['pid'],contract=x['contract'],function=x['function'],line=x['line'],src=tx(x['fsrc'])))
            except Late: raise
            except Exception as e: er.append('TR '+repr(e)[:80])
    except Late: er.append('timeout')
    finally: signal.alarm(0)
    return dict(p=p,st='ok',v=v,h=out,er=er,t=round(time.time()-t0,2))
def boom(*a): signal.alarm(2); raise Late()
def init(): signal.signal(signal.SIGALRM,boom)
if __name__=='__main__':
    from multiprocessing import Pool; import collections
    L=open(sys.argv[1]).read().split(); C=collections.Counter(); t=time.time(); end=t+float(sys.argv[3])
    done=set(json.loads(l)['p'] for l in open(sys.argv[2])) if os.path.exists(sys.argv[2]) else set(); L=[x for x in L if x not in done]
    with Pool(4,init) as P_, open(sys.argv[2],'a',buffering=1) as o:
        for i,r in enumerate(P_.imap(one,L,2)):
            o.write(json.dumps(r)+'\n'); C['ok' if r['st']=='ok' else 'bad']+=1
            for e in r.get('er',[]): C[e]+=1
            for h in r['h']: C[h['pid']]+=1
            if time.time()>end: P_.terminate(); break
    print(i+1,round(time.time()-t),C.most_common(40))

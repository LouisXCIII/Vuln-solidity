# scan.py PRE.jsonl OUT.jsonl [i n]: compile each candidate file, run the rule. AST not kept; normalised source kept for hits.
import sys,os,re,json,hashlib,time,subprocess
sys.setrecursionlimit(8000)
sys.path[:0]=['/home/user/Vuln-solidity/pick_by_class/rules_v15_tod','/home/user/Vuln-solidity/pick_by_class/rules_v13','/home/user/w']
os.environ.setdefault('SOLC_DIR','/home/user/w/solc')
import tod_typed as T,ur_typed as U
from multiprocessing import Pool
src=open('/home/user/v14/measure/jobs.py').read(); a=src.index('MASK='); b=src.index('with open(sys.argv[2]')
exec(src[a:b])                                                      # norm() of the v14 measurement: bases first, imports dropped
ROOT=os.environ.get('ROOT','/home/user/tintinweb/smart-contract-sanctuary-ethereum/contracts/mainnet/')
HAVE=U.installed()
def comp(s,spec_src,t=40):
    fit=U.candidate_versions({'a':spec_src})
    if not fit:
        z=[tuple(map(int,y)) for x in re.findall(r'\bpragma\s+solidity\s+([^;]+);',U.V12.strip(spec_src)) for y in re.findall(r'(\d+)\.(\d+)\.(\d+)',x)]
        fit=[v for v in sorted(HAVE) if z and v[:2]==max(z)[:2] and v>=max(z)][-1:]
    why='nofit'
    for v in fit:
        asts,why=U._solc(v,{'a.sol':s},(),t)
        if asts: return v,asts['a.sol'],why
    return None,None,why
def one(l):
    j=json.loads(l); s=open(ROOT+j['path'],encoding='utf-8',errors='replace').read()
    try: n=norm(s)
    except Exception as e: n=s
    v,ast,why=comp(n,s)
    if not ast: return dict(path=j['path'],st=why,hits=[])
    er=[]
    try: H=T.findings([ast],[n.encode('utf-8','replace').decode()],v,er)
    except Exception as e: return dict(path=j['path'],st='EXC '+repr(e)[:100],hits=[])
    b=n.encode('utf-8','replace')
    for h in H:
        for k in('fn','entry'):
            o,m=map(int,h[k+'_src'].split(':')[:2]); h[k+'_code']=b[o:o+m].decode('utf-8','replace')
    if H:
        os.makedirs('norm',exist_ok=True); open('norm/'+j['path'].replace('/','_'),'w').write(n)
    return dict(path=j['path'],v='%d.%d.%d'%v,st='ok',err=er[:3],hits=H)
if __name__=='__main__':
    from collections import Counter
    L=open(sys.argv[1]).read().splitlines()
    if len(sys.argv)>3: i,n=map(int,sys.argv[3:5]); L=L[i::n]
    t=time.time(); C=Counter(); S=Counter(); E=Counter()
    with Pool(4) as p,open(sys.argv[2],'w') as o:
        for r in p.imap_unordered(one,L,4):
            S[r['st']]+=1
            for e in r.get('err',[]): E[e.split(': ')[1][:80]]+=1
            for h in r['hits']: C[h['pid']]+=1
            o.write(json.dumps(r)+'\n')
    print(len(L),round(time.time()-t),S,C,E.most_common(8))

# execs.py HITS.json OUT.json : EVM check of INT hits
import sys,json,subprocess,collections,os
os.environ['FORCED_EVM']='/home/user/Vuln-solidity/pick_by_class/exec_check_v1'; sys.path.insert(0,'/home/user/work/rule')
import int_exec as X
from multiprocessing import Pool
def one(t):
    h,c=t
    if 'err' in c or not c.get('code'): return h,'NOCOMPILE'
    try: return h,X.confirm(dict(h,op=h['ev'].get('opr','+')),c)
    except Exception as e: return h,'ERR '+repr(e)[:80]
H=json.load(open(sys.argv[1])); I=[h for h in H if h['pid'].startswith('INT')]
open('/tmp/cc.jobs','w').write('\n'.join(json.dumps(dict(key=i,version=h['version'],path='norm/'+h['id']+'.sol',contract=h['contract'])) for i,h in enumerate(I)))
subprocess.run(['node','--no-warnings','compile_code.js','/tmp/cc.jobs','/tmp/cc.out'],check=True,stderr=subprocess.DEVNULL)
C={c['key']:c for c in map(json.loads,open('/tmp/cc.out'))}
with Pool(2) as p: R=p.map(one,[(h,C[i]) for i,h in enumerate(I)],1)
for h,r in R: h['exec']=r; print(r,h['pid'],h['id'][:50],h['function'])
print(collections.Counter(r for _,r in R)); json.dump([h for h,_ in R]+[h for h in H if not h['pid'].startswith('INT')],open(sys.argv[2],'w'))

import sys,json,gzip,subprocess,re,collections
sys.path[:0]=['/home/user/work/rule','/home/user/Vuln-solidity/pick_by_class/exec_check_v1']
import reen_exec as R, forced_evm as E, unused_return_exec as X
from multiprocessing import Pool
def one(t):
    h,c=t
    if 'err' in c or not c['code']: return h,('NOCOMPILE',{})
    code=bytes.fromhex(re.sub(r'__.{38}','00'*20,c['code'])); ins,idx=E.decode(code)
    ent=[];cur=['','','','']
    for x in c['map'].split(';'):
        for i,v in enumerate(x.split(':')[:4]):
            if v: cur[i]=v
        ent.append(cur[0]+':'+cur[1])
    want=':'.join(h['call_src'].split(':')[:2])
    pcs={pc for pc,(op,_,_) in ins.items() if op==0xF1 and idx[pc]<len(ent) and ent[idx[pc]]==want}
    if not pcs: return h,('INCONCLUSIVE',{'why':'no pc'})
    cands=[a for a in c['abi'] if a['type']=='function' and a['name']==h['function']]
    # overloads: same number of parameters as the source function
    n=h.get('nparams'); cands=[a for a in cands if n is None or len(a['inputs'])==n]
    best=('INCONCLUSIVE',{'why':'no abi entry'})
    for a in cands:
        ty=lambda p: '('+','.join(map(ty,p['components']))+')'+p['type'][5:] if p['type'].startswith('tuple') else p['type']
        sel=c['ids'].get(a['name']+'('+','.join(map(ty,a['inputs']))+')')
        if not sel: continue
        def data(num,a=a,sel=sel):
            d=X.encode(a['inputs'],num,0xB0); return bytes.fromhex(sel)+d
        pay=a.get('payable') or a.get('stateMutability')=='payable'
        r=R.run(code,frozenset(pcs),data,(10**18,0) if pay else (0,))
        best=R.better(best,r)
    return h,best
if __name__=='__main__':
    hs=[h for h in json.load(open(sys.argv[1])) if h['pid'].startswith('REEN')]
    js=[]
    for i,h in enumerate(hs):
        h['k']=i; v=json.loads(gzip.open('ast/'+h['id']+'.json.gz').read(40).decode().split(',')[0]+'}')['version']; h['version']=v
        js.append(dict(key=i,version=v,path='norm/'+h['id']+'.sol',contract=h['contract']))
    open('/tmp/cc.jobs','w').write('\n'.join(map(json.dumps,js)))
    subprocess.run(['node','--no-warnings','bin/compile_code.js','/tmp/cc.jobs','/tmp/cc.out'],check=True,stderr=subprocess.DEVNULL)
    C={c['key']:c for c in map(json.loads,open('/tmp/cc.out'))}
    with Pool(3) as p: res=p.map(one,[(h,C[h['k']]) for h in hs],1)
    for h,r in res: h['exec']=r; print(r[0],r[1],h['path'][:60],h['function'],h['slot'])
    print(collections.Counter(r[0] for _,r in res)); json.dump([h for h,_ in res],open(sys.argv[2],'w'))

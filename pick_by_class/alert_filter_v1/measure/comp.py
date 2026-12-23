"""runtime bytecode of the contract behind each alert, cached. key = chain/path#contract"""
import json,os,re,subprocess,sys,hashlib,pickle
os.environ['SOLC_DIR']='/home/user/solc'
sys.path[:0]=['/home/user/s','/home/user/Vuln-solidity/pick_by_class/rules_v13','/home/user/rules/pick_by_class/rules_v14_ctu_ac']
import ur_typed as U
from flat import flat
SRC='/home/user/src/'
HAVE=U.installed()
def versions(s):
    fit=U.candidate_versions({'a':s})
    if not fit:
        z=[tuple(map(int,y)) for x in re.findall(r'\bpragma\s+solidity\s+([^;]+);',U.V12.strip(s)) for y in re.findall(r'(\d+)\.(\d+)\.(\d+)',x)]
        fit=[v for v in sorted(HAVE) if z and v[:2]==max(z)[:2] and v>=max(z)][-1:]
    return fit
def build(chain,path,contract):
    f='/home/user/art/'+hashlib.md5(f'{chain}/{path}#{contract}'.encode()).hexdigest()
    if os.path.exists(f): return pickle.load(open(f,'rb'))
    s=open(SRC+chain+'/'+path,encoding='utf-8',errors='replace').read(); r=None
    for v in versions(s):
        for txt in (s,flat(s)):
            for opt in ({"enabled":True,"runs":200},)+(({"enabled":True,"ir":1},) if v>=(0,8,13) else ()):
                req={'language':'Solidity','sources':{'a.sol':{'content':U._SPDX.sub('SPDX-License-Identifier.',txt)}},'settings':{'optimizer':opt,'outputSelection':{'*':{'*':['abi','evm.deployedBytecode.object','evm.deployedBytecode.immutableReferences','evm.methodIdentifiers']}}}}
                if req['settings']['optimizer'].pop('ir',0): req['settings']['viaIR']=True
                if v<(0,6,5): req['settings']['outputSelection']['*']['*'][2]='evm.bytecode.object'
                if 0: req['settings']['outputSelection']['*'][contract].pop(2)
                try:
                    o=json.loads(subprocess.run([HAVE[v],'--standard-json'],input=json.dumps(req).encode('utf-8','replace'),capture_output=True,timeout=60).stdout)
                    c=o['contracts']['a.sol'][contract]; b=c['evm']['deployedBytecode']; code=re.sub(r'__.{38}','00'*20,b['object'])
                    if code: r=dict(v=v,abi=c['abi'],code=bytes.fromhex(code),ids=c['evm']['methodIdentifiers'],imm=[(x['start'],k) for k,l in (b.get('immutableReferences') or {}).items() for x in l])
                except Exception as e:
                    if os.environ.get("DBG"): print(repr(e)[:300])
                    continue
                if r: break
            if r: break
        if r: break
    pickle.dump(r,open(f+'.t','wb')); os.rename(f+'.t',f); return r

def venues(chain,path):
    """all interfaces of the file, cached"""
    import flow_exec
    f='/home/user/art/ext_'+hashlib.md5(f'{chain}/{path}'.encode()).hexdigest()
    if os.path.exists(f): L=pickle.load(open(f,'rb'))
    else:
        s=open((SRC+chain if SRC else chain)+'/'+path,encoding='utf-8',errors='replace').read(); L=[]
        for v in versions(s):
            for txt in (s,flat(s)):
                req={'language':'Solidity','sources':{'a.sol':{'content':U._SPDX.sub('SPDX-License-Identifier.',txt)}},'settings':{'outputSelection':{'*':{'*':['abi','evm.methodIdentifiers']}}}}
                try: L=[(c['abi'],c['evm']['methodIdentifiers']) for c in json.loads(subprocess.run([HAVE[v],'--standard-json'],input=json.dumps(req).encode('utf-8','replace'),capture_output=True,timeout=60).stdout)['contracts']['a.sol'].values()]
                except Exception: continue
                if L: break
            if L: break
        pickle.dump(L,open(f+'.t','wb')); os.rename(f+'.t',f)
    return flow_exec.venues(L)

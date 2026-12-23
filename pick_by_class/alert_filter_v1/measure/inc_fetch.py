import json,subprocess,os
from concurrent.futures import ThreadPoolExecutor
g=lambda f:[json.loads(l) for l in subprocess.run(['git','-C','/home/user/Vuln-solidity','show',f'origin/iu9deh:pick_by_class/real_attacks_v1/{f}.jsonl'],capture_output=True,text=True).stdout.splitlines()]
S={r['id']:r for r in g('split')+[] if r['split']=='dev'}; Q={r['id']:r for r in g('split_sourcify') if r['split']=='dev'}
CL={'AccessControl','CallToUnknown','TOD','Timestamp'}; os.makedirs('/home/user/inc',exist_ok=True); out=[]
J=[(x,S[x['id']],0) for x in g('dev_labels') if x['cls'] in CL and x['id'] in S]+[(x,Q[x['id']],1) for x in g('dev_labels_sourcify') if x['cls'] in CL and x['id'] in Q]
def f(j):
    x,r,q=j; p='/home/user/inc/'+x['id'].replace(':','_')+'.sol'
    if q:
        o=subprocess.run(['curl','-s','--retry','3',f"https://sourcify.dev/server/v2/contract/{r['chain_id']}/{r['address']}?fields=sources,compilation"],capture_output=True,text=True).stdout
        try: d=json.loads(o); s='\n'.join(v['content'] for v in d['sources'].values())
        except Exception as e: return dict(x,err=repr(e)[:60]+o[:60])
        s='pragma solidity %s;\n'%d['compilation']['compilerVersion'].split('+')[0]+__import__('re').sub(r'pragma solidity[^;]*;','',s)
    else:
        s=subprocess.run(['curl','-sfg',f"https://raw.githubusercontent.com/tintinweb/smart-contract-sanctuary-{r['chain']}/{r['commit']}/{r['mirror']}"],capture_output=True,text=True).stdout
    open(p,'w').write(s); return dict(x,p=p)
with ThreadPoolExecutor(6) as e: out=list(e.map(f,J))
json.dump(out,open('/home/user/inc/list.json','w')); print(len(out),sum('err' in o for o in out),[o.get('err') for o in out if 'err' in o][:3])

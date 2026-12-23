# vulnerable functions of the DEV incidents only (never held) -> dev_fn.json, used to keep clones out of the add-on
import json,re,subprocess,os
from concurrent.futures import ThreadPoolExecutor
W='/home/user/w/iu9deh/pick_by_class/real_attacks_v1/'; J=lambda f:[json.loads(l) for l in open(W+f)]
meta={r['id']:r for f in('split.jsonl','split_sourcify.jsonl') for r in J(f)}
sp={}
for r in list(meta.values()): sp[r['address'].lower()]='held' if r['split']=='held' or sp.get(r['address'].lower())=='held' else 'dev'
R=[r for r in J('dev_recount.jsonl') if r.get('functions') and r.get('cls') and r['id'] in meta and sp[meta[r['id']]['address'].lower()]=='dev']
print(len(R)); os.makedirs('/home/user/b/dev',exist_ok=True)
def get(r):
    m=meta[r['id']]
    if m.get('mirror'): u='https://raw.githubusercontent.com/tintinweb/smart-contract-sanctuary-%s/%s/%s'%(m['chain'],m['commit'],m['mirror'])
    else: u='https://sourcify.dev/server/v2/contract/%s/%s?fields=sources'%(m['chain_id'],m['address'])
    p=subprocess.run(['curl','-sS','--fail','--retry','3','-m','40',u],capture_output=True)
    if p.returncode: return r,m,None
    t=p.stdout.decode('utf-8','replace')
    if not m.get('mirror'): t='\n'.join(s['content'] for s in json.loads(t).get('sources',{}).values())
    return r,m,t
out=[]
with ThreadPoolExecutor(6) as E:
    for r,m,t in E.map(get,R): out.append(dict(id=r['id'],cls=r['cls'],functions=r['functions'],in_detect=r['in_detect'],address=m['address'],text=t))
json.dump(out,open('/home/user/b/dev/dev_src.json','w')); print(sum(o['text'] is None for o in out),'missing')

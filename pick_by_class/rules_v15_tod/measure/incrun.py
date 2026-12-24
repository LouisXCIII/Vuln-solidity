import json,re,sys,urllib.request,os
sys.path[:0]=['/home/user/Vuln-solidity/pick_by_class/rules_v15_tod','/home/user/Vuln-solidity/pick_by_class/rules_v13']
import tod_typed as T,ur_typed as U
from collections import Counter
S={}
for f in('split.jsonl','split_sourcify.jsonl'):
    for l in open('inc/'+f):
        j=json.loads(l)
        if j['split']=='dev': S.setdefault(j['id'],[]).append(j)
for f in('dev_labels.jsonl','dev_labels_sourcify.jsonl'):
    for l in open('inc/'+f):
        j=json.loads(l)
        if j.get('cls')!='TOD': continue
        for x in S[j['id']]:
            c=x.get('chain_id') or {'bsc':56,'ethereum':1}[x['chain']]; p='inc/%s_%s.json'%(c,x['address'])
            if not os.path.exists(p):
                try: open(p,'wb').write(urllib.request.urlopen('https://sourcify.dev/server/v2/contract/%s/%s?fields=sources,compilation'%(c,x['address']),timeout=40).read())
                except Exception as e: print(j['name'],x['address'],e); continue
            d=json.load(open(p)); src={n:s['content'] for n,s in d['sources'].items()}
            v=tuple(map(int,re.match(r'(\d+)\.(\d+)\.(\d+)',d['compilation']['compilerVersion']).groups()))
            asts,why=U._solc(v,src,d['compilation']['compilerSettings'].get('remappings') or [],60)
            if not asts: print(j['name'],'no ast',v,why); continue
            n=list(asts); H=T.findings([asts[k] for k in n],[src[k] for k in n],v)
            print(j['name'],j['functions'],'=>',sorted(Counter((h['pid'][8:],h['entry'],h['function'],h['how']) for h in H)))

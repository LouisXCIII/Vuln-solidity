# addresses of incidents that must stay unread (held_back of incident_split.json, rows marked held in PR 22). Prints counts only.
import json,os,re,subprocess
D='/home/user/sunweb3sec/defihacklabs';G=['git','-C','/home/user/Vuln-solidity']
A=set()
subprocess.run(G+['fetch','-q','origin','refs/pull/22/head'],check=True)
n=0
for f in subprocess.run(G+['ls-tree','--name-only','FETCH_HEAD','pick_by_class/real_attacks_v1/'],capture_output=True,text=True).stdout.split():
    if os.path.basename(f).startswith('split') and f.endswith('.jsonl'):
        for l in subprocess.run(G+['show','FETCH_HEAD:'+f],capture_output=True,text=True).stdout.splitlines():
            r=json.loads(l)
            if r.get('split')!='dev': n+=1;A|={a.lower() for a in re.findall(r'0x[0-9a-fA-F]{40}',l)}
held={re.sub(r'\W','',h.split(' - ')[0]).lower() for h in json.load(open('incident_split.json'))['held_back']}
hit=set();poc=0
for r,_,fs in os.walk(D+'/src/test'):
    for f in fs:
        k=re.sub(r'(_exp|exp)?(\.t)?\.sol$','',f,flags=re.I).lower();k=re.sub(r'\W|_','',k)
        m=[h for h in held if k and (k in h or h in k)]
        if m: hit|=set(m);poc+=1;A|={a.lower() for a in re.findall(r'0x[0-9a-fA-F]{40}',open(os.path.join(r,f),errors='replace').read())}
# addresses named beside the held titles in the index files
for f in os.listdir(D):
    if f.endswith('.md'):
        for b in re.split(r'\n(?=###? )',open(D+'/'+f,errors='replace').read()):
            t=re.sub(r'\W','',b.split('\n')[0]).lower()
            if any(h in t for h in held): A|={a.lower() for a in re.findall(r'0x[0-9a-fA-F]{40}',b)}
print('rows held in PR 22',n,'| held titles',len(held),'with an attack file',len(hit),'files',poc,'| addresses kept out',len(A))
open('held.addr','w').write('\n'.join(sorted(a[2:] for a in A)))

import re,os,glob,json
R='/home/user/sunweb3sec/defihacklabs/'
E={}
for f in [R+'README.md']+glob.glob(R+'past/*/README.md'):
    t=open(f).read()
    for m in re.finditer(r'^### (2\d{7}) *-? *(.+?)$([\s\S]*?)(?=^### 2|\Z)',t,re.M):
        for p in set(re.findall(r'src/test/[\w./-]+\.sol',m.group(3))): E[p]=(m.group(1),m.group(2))
idx={}
for ch,base in(('eth','/home/user/tintinweb/smart-contract-sanctuary-ethereum'),('bsc','/home/user/tintinweb/smart-contract-sanctuary-bsc')):
    for l in os.popen('git -C %s ls-tree -r --name-only HEAD contracts/mainnet'%base):
        l=l.strip();b=os.path.basename(l)
        if b.endswith('.sol'): idx['0x'+b[:40].lower()]=(ch,l)
out=[]
for p in glob.glob(R+'src/test/**/*.sol',recursive=True):
    q=p[len(R):]; t=open(p,errors='replace').read(); d,n=E.get(q,('?',os.path.basename(p)))
    kind='reen' if re.search('reentran',n,re.I) else 'rand' if re.search(r'random|rng',n,re.I) else None
    if not kind and d=='?' and re.search('reentran',t[:3000],re.I): kind='reen?'
    if not kind: continue
    v=re.findall(r'(?i)(?:vuln\w*|victim|attacked)[^\n]*?(0x[0-9a-fA-F]{40})',t); a=set(x.lower() for x in re.findall(r'0x[0-9a-fA-F]{40}\b',t))
    out.append(dict(file=q,date=d,name=n,kind=kind,victim=[x.lower() for x in v],hit=[(x,)+idx[x] for x in a if x in idx],vhit=[(x.lower(),)+idx[x.lower()] for x in v if x.lower() in idx]))
json.dump(out,open('/home/user/work/inc.json','w'))
for o in sorted(out,key=lambda o:o['date']): print(o['kind'],o['date'],o['name'][:70],'|V',[(h[1],h[2][18:20],h[2][62:]) for h in o['vhit']],'|A',[(h[1],h[2][18:20],h[2][62:]) for h in o['hit']][:6])

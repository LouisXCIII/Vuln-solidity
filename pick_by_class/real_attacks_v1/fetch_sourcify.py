import json,os,subprocess,collections,concurrent.futures as cf,time
C={'ethereum':1,'bsc':56,'polygon':137,'arbitrum':42161,'optimism':10,'base':8453,'avalanche':43114,'fantom':250,'gnosis':100,'xdai':100,'moonriver':1285,'moonbeam':1284,'celo':42220,'cronos':25,'blast':81457,'linea':59144,'mantle':5000,'aurora':1313161554,'harmony':1666600000,'heco':128,'metis':1088,'zksync':324,'scroll':534352}
d=json.load(open('pre2025.json')); have={(v['chain'],v['address']) if 'chain' in v else v['address'] for v in d['vc'] if v['source_status']=='found_in_mirror'}
jobs={}; unk=collections.Counter()
for v in d['vc']:
    if v['source_status']=='found_in_mirror': continue
    ch=v.get('chain')
    if ch not in C: unk[ch]+=1; continue
    jobs.setdefault((C[ch],v['address'].lower()),set()).add(v['incident_id'])
print('addresses',len(jobs),'no chain id',unk)
def get(k,tries=4):
    p='srcfy/%d_%s.json'%k
    if os.path.exists(p): return json.load(open(p))
    for t in range(tries):
        r=subprocess.run(['curl','-s','-m','60','-w','\n%{http_code}','https://sourcify.dev/server/v2/contract/%d/%s?fields=sources,compilation,proxyResolution'%k],capture_output=True,text=True).stdout
        b,_,c=r.rpartition('\n')
        if c in('200','404'):
            try: j=json.loads(b)
            except ValueError: j={}
            if c=='404' or j.get('sources'): j['_http']=c; json.dump(j,open(p,'w')); return j
        time.sleep(3*(t+1))
    return {'_http':'fail '+c}
with cf.ThreadPoolExecutor(4) as ex: R=dict(zip(jobs,ex.map(get,jobs)))
print(collections.Counter(r['_http'] for r in R.values()))
# implementations behind proxies
imp={}
for k,r in R.items():
    for i in ((r.get('proxyResolution') or {}).get('implementations') or []):
        imp[(k[0],i['address'].lower())]=k
with cf.ThreadPoolExecutor(4) as ex: I=dict(zip(imp,ex.map(get,imp)))
print('implementations',len(imp),collections.Counter(r['_http'] for r in I.values()))
ok={k for k in R if R[k].get('sources')}
known={v['incident_id'] for v in d['vc'] if v['source_status']=='found_in_mirror'}
inc=collections.defaultdict(list)
for k in ok:
    for i in jobs[k]: inc[i].append(k)
print('incidents with source',len(inc),'new',len(set(inc)-known),'missing all',len({i for s in jobs.values() for i in s}-set(inc)-known))
json.dump(dict(new={i:v for i,v in inc.items() if i not in known},impl=[[list(k),list(p)] for k,p in imp.items()]),open('ra/srcfy_index.json','w'))
print(collections.Counter(R[k]['compilation']['language'] for k in ok))

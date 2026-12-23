import json,random,re,collections
P=json.load(open('/home/user/b/pool.json'))['files']; G=[json.loads(l) for l in open('/home/user/b/graded.jsonl')]; S='/home/user/b/src/'; rnd=random.Random(2)
own=collections.defaultdict(set)
for r in G: own[r['chain'],r['path']].add(r['cls'])
MIN=re.compile(r'\bswap\w*\s*\([^;]{0,200}\b\w*[mM]in\w*|exactInput\w*|\bexchange\w*\s*\([^;]{0,100}min')
J=[]
for c,p in P:
    s=open(S+c+'/'+p,encoding='utf-8',errors='replace').read(); o=own.get((c,p),set()); w=''
    if 'nonReentrant' in s and re.search(r'_safeMint|\.call\s*[{.]|sendValue|safeTransferETH|onERC',s) and c in('eth','polygon','bsc'): w+='R'
    if MIN.search(s): w+='D'
    if re.search(r'\bnow\b|block\.timestamp',s) and c in('eth','polygon','bsc') and ('Timestamp' in o or rnd.random()<.12 or re.search(r'(?:keccak256|sha3)\s*\([^;]{0,120}(?:timestamp|\bnow\b)',s)): w+='T'
    if w: J.append((c,p,w))
rnd.shuffle(J); J.sort(key=lambda x:(x[0],x[1]) not in own); print(len(J),collections.Counter(x[2] for x in J)); json.dump(J,open('TT.json','w'))

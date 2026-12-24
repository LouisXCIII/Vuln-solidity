import json,random,re,collections
P=json.load(open('prot.json'))['addr']; rnd=random.Random(20261224)
NM=dict(eth='ethereum',polygon='polygon',bsc='bsc',arbitrum='arbitrum',optimism='optimism',avalanche='avalanche',fantom='fantom',celo='celo')
SHA=dict(eth='015d0105102504dc8733a18c3543f87f1829a5e8',polygon='5e5bbae191cb03ae7ea58c80219e44edfb938a1d',bsc='74cf9ca766e80dc7fc2af7aee4ff6d896002b636',arbitrum='465b14914e025d2892dd0b484ef8bf8b1efbefe3',optimism='0fdedeb6844dabb8b311c70636e375edebaf2023',avalanche='ede8e9c020fe9e883a6969a45540a74a13bca307',fantom='0d6afffbe34c4443d482d9710bf39347ec4c0b00',celo='64b788062bc1e7a2dfc8d0c2e954343a0d23c72c')
NAMES=re.compile(r'ATMBlindBox|BiswapPoolV3|\bGDC\b|\bH2O\b|JoeAgent|Libertify|Midas|Minterest|\bORB\b|UnderwriterVault|RootNFTStaking|StarsArena|StepHero|UniswapExchange',re.I)
adr=lambda p:p.split('/')[1][:40].lower()
ok=lambda p:adr(p) not in P and not NAMES.search(p)
G=[json.loads(l) for l in open('graded.jsonl')]
want={(r['chain'],r['path']) for r in G if ok(r['path'])}; print('graded files',len(want),'dropped',sorted({r['path'] for r in G if not ok(r['path'])}))
U=set('1e 2d 4a 5a 68 79 82 83 90 ae af b9 df ef f4 f8'.split())
tree={c:[l.strip()[18:] for l in open(f'tree_{n}.txt')] for c,n in NM.items()}
rd=lambda f,lim=None:[m for l in list(open('/mnt/project-files/ctu_ac_v14/work/'+f))[:lim] for m in [re.match(r'/tmp/w/src/(\w+)/contracts/mainnet/(.*)$',l.strip())] if m]
L=collections.defaultdict(list)
L['eth']=[p for p in tree['eth'] if '30'<=p[:2]<='6f' and p[:2] not in U]
L['bsc']=[p for p in tree['bsc'] if p[:2]<='2f']
L['polygon']=[m[2] for m in rd('r10.txt',36300) if m[1]=='polygon']
for f in('r7.txt','r8.txt','r9.txt'):
    for m in rd(f):
        if m[1] in('arbitrum','avalanche','fantom','celo','optimism'): L[m[1]].append(m[2])
N=dict(eth=9000,bsc=2000,polygon=3500,arbitrum=2000,avalanche=1800,fantom=1500,celo=250,optimism=300)
ex=set()
for c,n in N.items():
    q=sorted({p for p in L[c] if ok(p)}); rnd.shuffle(q); ex|={(c,p) for p in q[:n]}; print(c,len(q),min(n,len(q)))
A=sorted(want|ex); print('total',len(A))
json.dump(dict(files=A,graded=sorted(want)),open('pool.json','w'))
from urllib.parse import quote
with open('dl.txt','w') as o:
    for c,p in A: o.write(f'url="https://raw.githubusercontent.com/tintinweb/smart-contract-sanctuary-{NM[c]}/{SHA[c]}/contracts/mainnet/{quote(p)}"\noutput="/home/user/b/src/{c}/{p}"\n')

import json,random,re,collections
P=json.load(open('/home/user/b/pool.json')); G=[json.loads(l) for l in open('/home/user/b/graded.jsonl')]; rnd=random.Random(1)
S='/home/user/b/src/'
own={(r['chain'],r['path']) for r in G if r['cls'] in('AccessControl','CallToUnknown')}&set(map(tuple,P['files']))
gr=set(map(tuple,P['graded'])); rest=[tuple(x) for x in P['files'] if tuple(x) not in gr]
rd=lambda x:open(S+x[0]+'/'+x[1],encoding='utf-8',errors='replace').read()
CT=re.compile(r'delegatecall\s*\(|\.call\s*[\({.]'); BY=re.compile(r'\bbytes\s+(?:memory|calldata)?\s*_?\w+')
A=[(c,p,False) for c,p in own]; rnd.shuffle(A)
C=[];O=[]
for x in rest:
    s=rd(x)
    if CT.search(s) and BY.search(s) and re.search(r'function\s+\w*(?:exec|call|proxy|forward|invoke|transact)\w*\s*\([^)]*address[^)]*bytes',s,re.I): C.append((*x,True))
    elif x[0]!='bsc': O.append((*x,False))
rnd.shuffle(C); w=dict(eth=1,polygon=.6,arbitrum=1,avalanche=1,fantom=1,celo=1,optimism=1)
O=[x for x in O if rnd.random()<w[x[0]]]; rnd.shuffle(O)
print(len(A),len(C),len(O),collections.Counter(x[0] for x in C)); json.dump([A[:40],C[:20],O[:20]],open('t.json','w')); json.dump(A,open('A.json','w')); json.dump(C,open('C.json','w')); json.dump(O,open('O.json','w')); json.dump(A[:40]+C[:40]+O[:20],open('t.json','w'))

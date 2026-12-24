import gzip,json,collections,sys
from fn import strip
import re
def grams(c):
    t=re.findall(r'\w+|[^\s\w]',strip(c)); return set(zip(t,t[1:],t[2:],t[3:]))
def near(a,b): return a and b and min(len(a),len(b))/max(len(a),len(b))>=.8 and len(a&b)/len(a|b)>=.8
rd=lambda p:[json.loads(l) for l in gzip.open(p,'rt')]
A=[r for r in rd('/mnt/project-files/rare_class_v1/rare_class_v1.jsonl.gz') if r['cls']=='DoSGas']
B=[r for r in rd('/mnt/project-files/dataset_factory/package_rounds_01_02.jsonl.gz') if r['cls']=='DoSGas']
print(collections.Counter((r['label'],r['status']) for r in A),collections.Counter((r['label'],r['status'],r['chain']) for r in B))
R=[dict(src='rare_class_v1',id=r['id'],label=int(r['label']),status=r['status'],tier=r['tier'],chain=r['chain'],address=r['address'],contract=r['contract'],function=r['function'],code=r['code'],path=None,pragma=r['pragma']) for r in A]+[dict(src='factory_01_02',id=r['id'],label=int(r['label']),status=r['status'],tier='factory',chain={'ethereum':'eth'}.get(r['chain'],r['chain']),address=r['address'],contract=r['contract'],function=r['function'],code=r['code'],path=r['path'],pragma=r['solc']) for r in B]
G=[grams(r['code']) for r in R]; 
def cluster(keys):
    p=list(range(len(R)))
    def f(x):
        while p[x]!=x: p[x]=p[p[x]]; x=p[x]
        return x
    for i in range(len(R)):
        for j in range(i):
            if keys(i,j): p[f(i)]=f(j)
    return [f(i) for i in range(len(R))]
code=cluster(lambda i,j:near(G[i],G[j])); con=cluster(lambda i,j:near(G[i],G[j]) or R[i]['address']==R[j]['address'])
for r,a,b in zip(R,code,con): r['code_family']=a; r['contract_family']=b
json.dump(R,open('dg_rows.json','w'))
K=[r for r in R if r['status']=='keep']
for l in(1,0):
    X=[r for r in K if r['label']==l]; print(l,'rows',len(X),'addresses',len({r['address'] for r in X}),'code fam',len({r['code_family'] for r in X}),'fam incl same contract',len({r['contract_family'] for r in X}),collections.Counter(r['src'] for r in X))
f=collections.defaultdict(set); s=collections.defaultdict(set)
for r in K: f[r['code_family']].add(r['label']); s[r['code_family']].add(r['src'])
print('mixed label code fam',sum(len(x)>1 for x in f.values()),'shared between packages',sum(len(x)>1 for x in s.values()))
f=collections.defaultdict(set); 
for r in K: f[r['contract_family']].add(r['label'])
print('contract fam with both labels',sum(len(x)>1 for x in f.values()))
KWS=set('function for while if else return returns uint uint256 address bool mapping memory storage public external internal private view payable require emit length push msg sender value delete true false'.split())
def ab(c): 
    t=[('I' if re.match(r'[A-Za-z_]',x) and x not in KWS else x) for x in re.findall(r'\w+|[^\s\w]',strip(c))]; return set(zip(t,t[1:],t[2:],t[3:],t[4:],t[5:]))
H=[ab(r['code']) for r in R]
for nm,GG,th in(('names kept',G,.6),('names hidden, 6-gram',H,.8),('names hidden, 6-gram',H,.9)):
    for l in(1,0):
        I=[i for i,r in enumerate(R) if r['status']=='keep' and r['label']==l]; p={i:i for i in I}
        def f(x):
            while p[x]!=x:x=p[x]
            return x
        for a in I:
            for b in I:
                if b<a and len(GG[a]&GG[b])>=th*len(GG[a]|GG[b]): p[f(a)]=f(b)
        q=dict(p); c1=len({f(i) for i in I})
        for a in I:
            for b in I:
                if b<a and R[a]['address']==R[b]['address']: p[f(a)]=f(b)
        print(nm,th,'label',l,'code fam',c1,'+contract',len({f(i) for i in I}))

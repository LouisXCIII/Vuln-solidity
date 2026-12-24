# clusters over the function to judge (4-gram Jaccard >= 0.5), one per cluster, seed 20261222, max 150 per class
import json,re,random,sys
TOK=re.compile(r'\w+|[^\w\s]')
def grams(c):
    t=TOK.findall(re.sub(r'//[^\n]*|/\*[\s\S]*?\*/',' ',c)); return frozenset(tuple(t[i:i+4]) for i in range(max(1,len(t)-3)))
def clusters(h):
    g=[grams(x['code']) for x in h]; par=list(range(len(h)))
    def f(i):
        while par[i]!=i: par[i]=par[par[i]]; i=par[i]
        return i
    for i in range(len(h)):
        for j in range(i):
            if len(g[i]&g[j])>=.5*len(g[i]|g[j]): par[f(i)]=f(j)
    return [f(i) for i in range(len(h))]
if __name__=='__main__':
    H=json.load(open('fresh.hits.json')); dev=json.load(open('dev1.hits.json'))+json.load(open('dev2.hits.json')); out=[]
    for cls,p in (('Timestamp','TIME'),('Reentrancy','REEN')):
        h=[x for x in H if x['pid'].startswith(p)]; d=[x for x in dev if x['pid'].startswith(p)]
        # clusters that also hold a development alert are not fresh
        c=clusters(d+h); old=set(c[:len(d)]); c=c[len(d):]
        by={}
        for x,k in zip(h,c):
            if k not in old: by.setdefault(k,[]).append(x)
        rnd=random.Random(20261222); ks=sorted(by); rnd.shuffle(ks); pick=[rnd.choice(by[k]) for k in ks[:150]]
        print(cls,'alerts',len(h),'files',len({x['id'] for x in h}),'clusters',len(set(c)),'new clusters',len(by),'picked',len(pick))
        for x in pick: x['cls']=cls
        out+=pick
    json.dump(out,open('fresh.pick.json','w'))

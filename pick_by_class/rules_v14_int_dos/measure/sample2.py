# sample.py OUT.json HITS.json...: one alert per new cluster (4-gram Jaccard >= 0.5; clusters that hold a development alert are left out), seed 20261228, at most 150 per class
import json,random,re,sys
sys.path[:0]=['rule','.']; sys.setrecursionlimit(8000)
import ctx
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
    H=[x for f in sys.argv[2:] for x in json.load(open(f))]; dev=[x for f in('dev.final','dev1.hits','t1.hits','t2.hits','r1.hits') for x in json.load(open(f))]; out=[]
    for cls,p in (('IntegerOU','INT'),('DoS','DOS')):
        u={}; [u.setdefault(x['fh'],x) for x in H if x['pid'].startswith(p)]; h=list(u.values()); d=[x for x in dev if x['pid'].startswith(p)]
        c=clusters(d+h); old=set(c[:len(d)]); c=c[len(d):]; by={}
        for x,k in zip(h,c):
            if k not in old: by.setdefault(k,[]).append(x)
        rnd=random.Random(20261228); ks=sorted(by); rnd.shuffle(ks); pick=[rnd.choice(by[k]) for k in ks[:150]]
        print(cls,'alerted functions',len(h),'clusters',len(set(c)),'new clusters',len(by),'picked',len(pick))
        out+=[dict(x,cls=cls,page=ctx.render(x)) for x in pick]
    json.dump(out,open(sys.argv[1],'w'))
    open(sys.argv[1]+'l','w').write('\n'.join(json.dumps(dict(id='a%03d'%i,**{'class':x['cls']},code=x['page'],context='')) for i,x in enumerate(out))+'\n')

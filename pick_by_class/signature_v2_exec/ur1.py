from siglearn import *
import random
def load_ur(p):
    rows={}; n=collections.Counter()
    for l in open(p):
        r=json.loads(l)
        if 'features' not in r or len(r['features'])<3: n['no feature']+=1; continue
        res,un=r['res'],r.get('bool_unread')
        y=1 if res=='IGNORED' else 0 if res=='HANDLED' or res=='DIFFERS' and not un else None
        n[res,un,y]+=1
        if y is None: continue
        o=int(r['src'].split(':')[0]); k=squash(r['code'])+'|'+' '.join(r['features'])
        q=rows.get(k)
        if q is None: rows[k]=dict(r,y=y,key=k,ys={y})
        else: q['ys'].add(y)
    print(p,dict(n),'mixed',sum(len(r['ys'])>1 for r in rows.values()))
    return [r for r in rows.values() if len(r['ys'])==1]
if __name__=='__main__':
    L=load_ur('urlf.jsonl'); families(L); c=collections.Counter(r['family'] for r in L)
    for r in L: r['w']=1/c[r['family']]
    print(len(L),'pos',sum(r['y'] for r in L),'families',len(c))
    rnd=random.Random(1); fo={f:rnd.random()<.67 for f in c}
    A=[r for r in L if fo[r['family']]];B=[r for r in L if not fo[r['family']]]
    T=Table(A);V=Table(B,T.atoms); al=np.zeros(len(B),bool)
    for k in cover(T,max_atoms=4,min_fam=5,min_prec=.97,max_rules=12):
        a=T.X[:,k].all(1);b=V.X[:,k].all(1);al|=b
        print([T.atoms[i][2:] for i in k],'train %.1f/%.1f'%(T.w[a&T.y].sum(),T.w[a].sum()),'held %.1f/%.1f'%(V.w[b&V.y].sum(),V.w[b].sum()))
    print('union held',votes([B[i] for i in np.where(al)[0]]),'covers',V.w[al&V.y].sum()/V.w[V.y].sum())
    ru=[r for r in B if r['rule']]; print('rule held',votes(ru),'covers',sum(r['w'] for r in ru if r['y'])/V.w[V.y].sum())
    for i in np.where(al&~V.y)[0][:15]: r=B[i]; print('FP',r['res'],r['rule'],[f[2:] for f in r['features'] if 'use' in f],' '.join(r['code'].split())[:400])

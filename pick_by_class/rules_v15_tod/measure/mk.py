import json,sys,pages
from multiprocessing import Pool
T=pages.T
def one(h):
    try:
        u,n,why=pages.load(h['path'],h['v'],h.get('src')); 
        if u is None: return dict(h,err='noast '+str(why))
        leaf,f,r=pages.runs(u,h); other=None
        if h['shape']=='SELLER_PRICE':
            z=[x for x in T.findings([u.asts[0]] if hasattr(u,'asts') else [json.loads(json.dumps(u.roots[0]))],[n],tuple(map(int,h['v'].split('.'))),[],raw=True) if x['pid']==h['pid'] and x['entry_src']==h['entry_src']] if 0 else []
        return dict(h,page=pages.render(u,leaf,f,r,h['v'],other),nsw=len(r.swaps))
    except Exception as e: return dict(h,err=repr(e))
if __name__=='__main__':
    H=json.load(open('pick.json'))
    with Pool(4) as p: R=p.map(one,H,4)
    json.dump(R,open('pages.json','w'))
    e=[r for r in R if r.get('err')]; print(len(e),e[:2] and [(x['path'],x['err']) for x in e])
    L=sorted(len(r['page']) for r in R if 'page' in r); print(L[::29],sum(L))

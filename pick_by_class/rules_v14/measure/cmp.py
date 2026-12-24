import json,sys;sys.path.insert(0,'bin')
from multiprocessing import Pool
import scan
if __name__=='__main__':
    old=[x for f in('fresh_v14.hits.json','dev2b.hits.json','r2eth.hits.json','r2bsc.hits.json') for x in json.load(open(f))]
    ids={x['id'] for x in old}; js=[l for f in('fresh.jobs','dev2.jobs','new.jobs','bsc.jobs') for l in open(f)]
    if sys.argv[1]=='hits': js=[l for l in js if json.loads(l)['id'] in ids]
    new={}
    with Pool(4) as p:
        for i,s,h,er in p.imap_unordered(scan.one,js,8):
            for e in er[:1]: print('EXC',i,e)
            for x in h: new[x['pid'][:4],x['fh']]=x
    O={(x['pid'][:4],x['fh']):x for x in old}
    lost=[O[k] for k in O if k not in new]; gain=[new[k] for k in new if k not in O]
    G={(p['id'],p['fsrc']):o for o,p in zip(json.load(open('r2.final.json')),json.load(open('r2.pick.json')))}
    print('old',len(O),'lost',len(lost),'gained',len(gain))
    for x in lost:
        g=G.get((x['id'],x['fsrc'])); print('LOST',x['pid'][:4],x['contract'],x['function'],g and (g['id'],[v['verdict']+'/'+v['gain'] for v in g['v'].values()]))
    json.dump(gain,open('gain.json','w'))

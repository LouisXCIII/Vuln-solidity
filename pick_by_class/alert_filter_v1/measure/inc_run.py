import sys,json,signal; sys.path.insert(0,'/home/user/s'); import scan3 as S
from multiprocessing import Pool
J=[x for x in json.load(open('/home/user/inc/list.json')) if 'p' in x]
if __name__=='__main__':
    with Pool(3,S.init) as p: R=p.map(S.one,[x['p'] for x in J],1)
    o=open('/home/user/inc/hits.jsonl','w'); n=0; b=0
    for x,r in zip(J,R):
        b+=r['st']!='ok'
        H=[h for h in r['h'] if h['function'] in x['functions'] or any(h['function']==f.split('(')[0] for f in x['functions'])]
        seen=set()
        for h in H:
            k=(h['pid'],h['contract'],h['function'])
            if k not in seen: seen.add(k); o.write(json.dumps(dict(h,p=x['p'],id=x['id'],cls=x['cls']))+'\n')
        n+=bool(H)
    print(len(J),'incidents, not compiled',b,', alert in the attacked function',n)

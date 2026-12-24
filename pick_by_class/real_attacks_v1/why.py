import sys,json,os,re
W='/home/user/wt/';sys.path[:0]=[W+'3qqp3n/pick_by_class/rules_v14_ctu_ac',W+'v9o3ee/pick_by_class/rules_v13','/home/user/src/ra']
import facts as F,ctu_ac as T
rows=json.load(open('/home/user/src/ra/dev_table.json')); C=json.load(open('/home/user/src/ra/comp_dev.json'))
todo=[(r['name'],f,set(r['fn'])) for r in rows if r['status']=='ok' and r['cls'] in('AccessControl','CallToUnknown') and not r['hit'] for f in r['files'] if C[f]['q']]
todo+=[(k,f,s) for f in C if f.startswith('cve') for k,s in [('UET',{'transferFrom'}),('EtherCartel',{'DrugDealer'})] if (k=='UET')==('Useless' in f)]
for name,f,fns in todo:
    src=open('/home/user/src/'+C[f]['q']).read(); u,why=F.load({'a.sol':src},None,(),60); print('\n##',name,why)
    for con in u.leaves:
        leaf=F.Leaf(u,con)
        for fn in leaf.entries:
            if fn.get('name') not in fns: continue
            try: w=F.Walk(leaf,fn)
            except Exception as e: print('  walk fails',type(e).__name__,con['name'],fn['name']); continue
            auth=T.auth_vars(leaf,[F.Walk(leaf,x) for x in leaf.entries if x is fn] )
            print('  fn',con['name'],fn['name'],'reverts' if w.always_reverts else '','sender_index',bool(w.sender_uses))
            for s in w.sinks[:9]:
                print('    ',s['kind'],leaf.state.get(s.get('var'),{}).get('name') if s['kind']=='WRITE' else s.get('low') or s.get('name') or '','path',sorted(T.path(leaf,w,s)),{k:(sorted(v) if isinstance(v,set) else v) for k,v in s.items() if k in('target','frm','to','amount','tags')},'keys',[sorted(x) for x in s.get('keys') or []],'args',[sorted(x) for x in s.get('args') or []][:3])

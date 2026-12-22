import sys,json
W='/home/user/wt/';sys.path[:0]=[W+'3qqp3n/pick_by_class/rules_v14_ctu_ac',W+'v9o3ee/pick_by_class/rules_v13']
import facts as F,ctu_ac as T
sys.path.insert(0,'/home/user/Vuln-solidity/pick_by_class/real_attacks_v1')
from show_sourcify import L,own
from labels_sourcify import L as LB
for k in map(int,sys.argv[1:]):
    i,rs=L[k]; fns=set(LB[k][1].split(','))
    print('\n##',k,i[13:])
    for r in rs:
        if r['chain_id'] is None: continue
        j=json.load(open('srcfy/%d_%s.json'%(r['chain_id'],r['address'])))['compilation']
        u,why=F.load(own(r),j['compilerVersion'],(j.get('compilerSettings') or {}).get('remappings') or (),90)
        if u is None: print(why); continue
        done=set()
        for con in u.leaves:
            leaf=F.Leaf(u,con)
            for fn in leaf.entries:
                if fn.get('name') not in fns or fn['id'] in done: continue
                done.add(fn['id'])
                try: w=F.Walk(leaf,fn)
                except Exception as e: print('  walk fails',type(e).__name__,e,con['name'],fn['name']); continue
                print('  fn',con['name'],fn['name'],'reverts' if w.always_reverts else '','sender_uses',bool(w.sender_uses))
                for s in w.sinks[:7]:
                    print('    ',s['kind'],leaf.state.get(s.get('var'),{}).get('name') if s['kind']=='WRITE' else s.get('low') or s.get('name') or '','path',sorted(T.path(leaf,w,s)),{a:(sorted(v) if isinstance(v,set) else v) for a,v in s.items() if a in('target','frm','to','amount')},[sorted(x) for x in s.get('keys') or []][:2])

"""What the current AccessControl/CallToUnknown walk sees in the attacked function of every development incident it misses. usage: why_now.py [name part ...]"""
import sys,json,os
import rerun; sys.path.insert(0,rerun.W+rerun.P['ca'])
import facts as F,ctu_ac as T,ac_more as M
R=[json.loads(l) for l in open('dev_recount.jsonl')]; ad={}
for f in('split.jsonl','split_sourcify.jsonl'):
    for l in open(f):
        r=json.loads(l)
        if r['split']=='dev': ad.setdefault(r['id'],[]).append(r['address'].lower()[2:])
J={(k.split(':')[1][2:] if ':' in k else k.split('/')[-1].split('_')[0]).lower():(s,c,rm) for _,k,s,c,rm in rerun.jobs('ca')}
for r in R:
    if r['status']!='ok' or r['cls'] not in('AccessControl','CallToUnknown') or r['in_detect'] or sys.argv[1:] and not any(x in r['id'] for x in sys.argv[1:]): continue
    print('\n##',r['cls'][:6],r['id'][4:],r['functions'])
    for a in ad[r['id']]:
        if a not in J: print('  no source',a); continue
        s,c,rm=J[a]; u,why=F.load(s,c,rm,90)
        if u is None: print('  ',why); continue
        done=set(); print('  leaves',len(u.leaves),[x['name'] for x in u.leaves][:5])
        for con in u.leaves:
            leaf=F.Leaf(u,con)
            for fn in leaf.entries:
                if fn.get('name') not in r['functions'] or fn['id'] in done: continue
                done.add(fn['id'])
                try: w=M.Walk(leaf,fn)
                except Exception as e: print('   WALK FAILS',type(e).__name__,con['name'],fn['name']); continue
                print('   fn',con['name'],fn['name'],'ALWAYS_REVERTS' if w.always_reverts else '','test-name' if T._TEST.search(con['name']) else '','sender_uses' if w.sender_uses else '')
                seen=set()
                for s_ in w.sinks[:14]:
                    nm=leaf.state.get(s_.get('var'),{}).get('name') if s_['kind']=='WRITE' else s_.get('low') or s_.get('name') or ''
                    bad=[u.text(x[0])[:90].replace('\n',' ') for x in s_['conds'] if T.judge(leaf,x)=='guard']
                    eb=[n for n,t in s_['ext_before'] if n not in F._TOKEN_CALLS and t&{'sender','origin','unknown'}]
                    d={k:sorted(v) for k,v in s_.items() if k in('target','frm','to','amount') and isinstance(v,set)}
                    print('     ',s_['kind'],nm,sorted(T.path(leaf,w,s_)),d,'GUARDS' if bad or eb else '',bad[:3],eb[:2])

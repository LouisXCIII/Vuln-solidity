"""Feasibility probe, NOT a rule: do two missed attack patterns fire on their own incidents, and how much else fires on the same development contracts?
A = the function trusts a contract that the caller supplies.  B = anybody spends tokens held by the contract, or approvals of a victim they name.
Written while looking at the incidents, so the hits are no recall figure. usage: probe_shapes.py OUT"""
import sys,re,json,concurrent.futures as cf
import rerun; sys.path.insert(0,rerun.W+rerun.P['ca'])
import facts as F,ctu_ac as T,ac_more as M
P=lambda t:{x for x in t if x.startswith('p:')}
def idents(e): return {n.get('name') for n in F._walk(e) if n['nodeType']=='Identifier'}
def soft(leaf,x):
    """A condition that anybody can meet by choosing the arguments, although the rule set calls it a guard."""
    e,t=x[0],set(x[1])
    if T.judge(leaf,x) in('open','lock'): return True
    if t&{'sender','origin','arg:sender','arg:origin','sig','hash','unknown','asm','block'}: return False
    if e.get('nodeType')!='BinaryOperation': return False
    l,r=F.tid(e['leftExpression']),F.tid(e['rightExpression'])
    if T.numeric(e['leftExpression']) and T.numeric(e['rightExpression']): return bool(t&{'param','arg:param'}) and not any(n['nodeType']=='IndexAccess' for n in F._walk(e))
    return e['operator']=='!='                                                             # pair != address(0), token != oEther
def trust(unit,leaf,w):
    names={p.get('name'):i for i,p in enumerate(F.params_of(w.entry)) if re.match('t_(address|contract)',F.tid(p))}
    for i,x in enumerate(w.sinks):
        if x['kind']!='EXTERNAL' or x['target']!={'param'} or x['name'] in F._TOKEN_CALLS or 'view' in F.tstr(F.callee(x['node'])[0]) or 'pure' in F.tstr(F.callee(x['node'])[0]): continue
        who=P(x['raw']['target']); mine={n for n,j in names.items() if 'p:%d'%j in who}
        if len(who)!=1 or not mine: continue
        for s in w.sinks[i+1:]:
            credit=s['kind']=='WRITE' and s['var'] in leaf.state and s['keys'] and T.direction(s['node'])>0 and any({'sender','param'}&k for k in s['keys']) \
                or s['kind']=='SEND' and s['to']&{'sender','param'} and s['token']&{'state','ext'} or s['kind']=='EXTERNAL' and re.match('mint',s['name'] or '',re.I) and 'state' in s['target']
            if not credit or s['kind']=='SEND' and P(s['raw']['token'])&who: continue
            own=[a for a in s['raw_conds'] if who&set(a[1]) and 'state' in a[1]]
            if any(a[0].get('operator')!='!=' for a in own): continue                      # the contract looks the address up in its own storage
            if any(t&{'sender','origin'} for n,t in s['ext_before'] if n not in F._TOKEN_CALLS and n!=x['name'] and not any(y['name']==n and P(y['raw']['target'])&who for y in w.sinks if y['kind']=='EXTERNAL')): continue
            if all(soft(leaf,a) or mine&idents(a[0]) or T.judge(leaf,a)=='state' for a in s['conds']): yield 'A_TRUST',s,x['name']; return
def spend(unit,leaf,w,checked,books):
    if (w.entry.get('name') or '') in M._CALLBACK: return
    pays=any(s['kind']=='TRANSFER_FROM' and 'sender' in s['frm'] for s in w.sinks) or any('value' in a[1] and 'param' in a[1] for s in w.sinks for a in s['conds'])
    downs=any(s['kind']=='WRITE' and s['keys'] and T.direction(s['node'])<0 for s in w.sinks)
    calls=any(s['kind']=='LOW' and s['low'].startswith('bare') for s in w.sinks)
    ok=lambda s:all(soft(leaf,a) or T.judge(leaf,a)=='state' for a in s['conds'])
    for s in w.sinks:
        if pays: break
        if s['kind']=='TRANSFER_FROM' and s['frm']=={'param'} and s['to']=={'self'}:
            v=P(s['raw']['frm'])
            consent=any(any(t.endswith('sender') for t in a[1]) and v&{t.split(':',1)[1] if t.startswith('arg:') else t for t in a[1]} for a in s['raw_conds'])
            if len(v)==1 and not consent and not w.sender_uses and all(soft(leaf,a) or T.judge(leaf,a) in('state','balance') for a in s['conds']): yield 'B_PULL',s,''; return
        if downs or calls or w.sender_uses or 'TRANSFER_FROM' in {x['kind'] for x in w.sinks} or not(checked or books): continue
        if s['kind']=='SEND' and s['amount']=={'param'} and (s['to'] in({'param'},{'sender'}) or s['to']=={'state'} and s['token']=={'param'} and books) and s['token']<={'state','param'} and ok(s) \
           and not any(x['kind']=='EXTERNAL' and x['name'] not in M._READ|M._APPROVE|M._SEND for x in w.sinks): yield 'B_SEND',s,''; return
        if s['kind']=='EXTERNAL' and re.match('swapExact(?!ETH|AVAX|BNB|MATIC)',s['name'] or '') and s['args'] and s['args'][0]=={'param'} and s['target']=={'state'} and ok(s) \
           and any(t=={'param'} and F.tid(n).startswith('t_address') for t,n in zip(s['args'],s['node'].get('arguments') or [])): yield 'B_SEND',s,s['name']; return
def one(j):
    _,key,src,c,rm=j; out=[]
    try:
        u,why=F.load(src,c,rm,90)
        if u is None: return key,None
        seen=set()
        for con in u.leaves:
            leaf=F.Leaf(u,con); W=[]
            for f in leaf.entries:
                try: W.append(M.Walk(leaf,f))
                except (F.TooBig,RecursionError): pass
            books=T.ledgers(leaf); chk=any({'sender','state'}<=a[1] and T.judge(leaf,a)=='guard' for w in W for s in w.sinks for a in s['conds'])
            for w in W:
                if w.always_reverts or w.entry['id'] in seen: continue
                for pid,s,x in [*trust(u,leaf,w),*spend(u,leaf,w,chk,books)]:
                    seen.add(w.entry['id']); out.append((pid,con['name'],w.entry.get('name') or 'fallback',s['fn'].get('name'),x,re.sub(r'\s+',' ',u.text(w.entry))[:1500]))
        return key,out
    except Exception as e: return key,repr(e)[:150]
if __name__=='__main__':
    with cf.ProcessPoolExecutor(4) as ex: res=list(ex.map(one,list(rerun.jobs('ca'))))
    json.dump(res,open(sys.argv[1],'w'))
    ad={}
    for f in('split.jsonl','split_sourcify.jsonl'):
        for l in open(f):
            r=json.loads(l)
            if r['split']=='dev': ad.setdefault(r['address'].lower()[2:],set()).add(r['id'])
    lab={json.loads(l)['id']:json.loads(l) for l in open('dev_recount.jsonl')}
    for k,o in res:
        if isinstance(o,str): print('ERR',k,o); continue
        a=(k.split(':')[1][2:] if ':' in k else k.split('/')[-1].split('_')[0]).lower()
        for h in o or []:
            L=[lab[i] for i in ad.get(a,()) if i in lab]; t=any(h[2] in r['functions'] or h[3] in r['functions'] for r in L)
            print(h[0],'TARGET' if t else 'other ',[(r['name'],r['cls'],r['status']) for r in L],h[1:5])

"""DoS SAFE rows: can a stranger write a state variable that a condition of the function depends on? OUT"""
import sys,os,json,re,gzip
os.environ['SOLC_DIR']='/root/.solcx'; W='/home/user/w/'; sys.path[:0]=[W+'ebu8y4/pick_by_class/rules_v14_int_dos',W+'v9o3ee/pick_by_class/rules_v13']; sys.setrecursionlimit(8000)
import facts as F,int_dos as I,ur_typed as U
def reach(leaf,f):
    """int_dos.reach, plus modifiers: from solc 0.8 on their name is an IdentifierPath, which the original skips"""
    out,todo={},[f]
    while todo:
        g=todo.pop()
        if g['id'] in out: continue
        out[g['id']]=g
        for n in F._walk(g):
            if n['nodeType'] in('Identifier','MemberAccess','IdentifierPath'):
                r=n.get('referencedDeclaration'); h=leaf.resolve(r) or leaf.u.modifiers.get(r)
                if h is not None and h.get('body') and h['id'] not in out: todo.append(leaf.mods.get(h['name'],h) if h['nodeType']=='ModifierDefinition' else h)
    return list(out.values())
def ids(n): return {m.get('referencedDeclaration') for m in F._walk(n) if m.get('nodeType')=='Identifier'}
def base(e):
    ix=[]
    while e and e.get('nodeType') in('IndexAccess','MemberAccess'):
        if e['nodeType']=='IndexAccess': ix.append(e.get('indexExpression')); e=e['baseExpression']
        else: e=e['expression']
    return (e or {}).get('referencedDeclaration'),ix
def writes(g):
    for n in F._walk(g):
        t=n.get('nodeType'); L=[]
        if t=='Assignment': L=[n['leftHandSide']]
        elif t=='UnaryOperation' and n.get('operator') in('++','--','delete'): L=[n['subExpression']]
        elif t=='FunctionCall' and (n.get('expression') or {}).get('memberName') in('push','pop'): L=[n['expression']['expression']]
        for l in L:
            for x in (l.get('components') or [l]) if l.get('nodeType')=='TupleExpression' else [l]:
                if x: yield base(x)
def one(r):
    o=dict(id=r['id'],use=r['use'],st='notfound',code=r['code'],contract=r['contract'],func=r['func'])
    try:
        c={'sanctuary_eth':'eth'}.get(r['file'].split('/')[0],r['file'].split('/')[0].replace('sanctuary_','')); p='/home/user/b/src/%s/%s'%(c,r['file'].split('/',1)[1])
        s=open(p,encoding='utf-8',errors='replace').read()
        for v in U.candidate_versions({'a.sol':s}):
            a,_=F._solc(v,{'a.sol':s},(),25)
            if a: break
        u=F.Unit(a,{'a.sol':s}); norm=lambda t:re.sub(r'\s+','',t)
        for con in u.leaves:
            if con['name']!=r['contract']: continue
            leaf=F.Leaf(u,con)
            for f in leaf.entries:
                if f.get('name')!=r['func'] or norm(r['code']) not in norm(u.text(f)) and norm(u.text(f)) not in norm(r['code']): continue
                R=reach(leaf,f); need=set().union(*[ids(g) for g in R])&set(leaf.state); hits=[]
                for g in leaf.entries:
                    if g is f or g.get('stateMutability') in('view','pure') or g.get('constant') or g.get('isConstructor') or g.get('kind')=='constructor': continue
                    G=reach(leaf,g); t=' '.join(u.text(h) for h in G)
                    guard=bool(re.search(r'(msg\.sender|_msgSender\(\)|tx\.origin)\s*[=!]=|[=!]=\s*(msg\.sender|_msgSender\(\)|tx\.origin)|isOwner\(',t))
                    for h in G:
                        for b,ix in writes(h):
                            if b in need:
                                own=any('msg.sender' in u.text(i) or '_msgSender' in u.text(i) for i in ix if i)
                                hits.append((leaf.state[b].get('name') if isinstance(leaf.state,dict) and isinstance(leaf.state[b],dict) else str(b),g.get('name') or '(fallback)',guard,own))
                o.update(st='ok',hits=sorted(set(hits)),src={g.get('name') or '(fallback)':' '.join(u.text(h) for h in reach(leaf,g))[:1500] for g in leaf.entries if any(h[1]==(g.get('name') or '(fallback)') and not h[2] and not h[3] for h in hits)}); return o
    except Exception as e: o['st']='EXC '+repr(e)[:100]
    return o
if __name__=='__main__':
    from multiprocessing import Pool
    R=[r for r in map(json.loads,gzip.open('/mnt/project-files/v2.4/addon/addon_rows.jsonl.gz','rt')) if r['mech'] in('NEG_PAY_CALLER','NEG_PAY_LIST')]
    with Pool(4) as p,open(sys.argv[1],'w') as o:
        for r in p.imap(one,R,chunksize=1): o.write(json.dumps(r)+'\n')

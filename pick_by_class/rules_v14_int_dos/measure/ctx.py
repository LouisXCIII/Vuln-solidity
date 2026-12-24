# the page for graders: the alerted function, all it can run, the state it touches, and every function that writes that state or joins the list
import sys,json,gzip,re,orjson
sys.path.insert(0,'/home/user/work/rule'); sys.setrecursionlimit(8000)
import facts as F, int_dos as I
CMT=re.compile(r'//[^\n]*|/\*[\s\S]*?\*/')
clean=lambda t:re.sub(r'\n\s*\n+','\n',CMT.sub('',t))
def load(i):
    d=orjson.loads(gzip.open('ast/'+i+'.json.gz').read()); s=open('norm/'+i+'.sol',encoding='utf-8',errors='replace').read()
    return F.Unit({'a.sol':d['ast']},{'a.sol':s}),d['version']
def state_refs(leaf,fs,write=False):
    out=set()
    for f in fs:
        for n in F._walk(f):
            if write:
                t=n['nodeType']
                l=n.get('leftHandSide') if t=='Assignment' else n.get('subExpression') if t=='UnaryOperation' and n.get('operator') in('++','--','delete') else n['expression'] if t=='FunctionCall' and (n.get('expression') or {}).get('memberName') in('push','pop') else None
                if l is None: continue
                n=l
                while n.get('nodeType') in('IndexAccess','MemberAccess','TupleExpression'): n=n.get('baseExpression') or n.get('expression') or (n.get('components') or [{}])[0] or {}
            if n.get('nodeType')=='Identifier' and n.get('referencedDeclaration') in leaf.state: out.add(n['referencedDeclaration'])
    return out
def render(h,cap=16000):
    u,v=load(h['id']); con=next(c for c in u.leaves if c['src']==h['csrc']); leaf=F.Leaf(u,con)
    f=next(f for f in leaf.entries if f['src']==h['fsrc'])
    used=I.reach(leaf,f); refs=state_refs(leaf,used)
    ctor=[m for c in leaf.line for m in c.get('nodes',[]) if m.get('nodeType')=='FunctionDefinition' and F.is_constructor(m) and m.get('body')]
    ctor+=[m for c in leaf.line for m in c.get('nodes',[]) if m.get('nodeType')=='FunctionDefinition' and m.get('name')==c['name'] and m not in ctor]
    others=[]
    for g in ctor+leaf.entries:
        if g is f: continue
        r=I.reach(leaf,g)
        if state_refs(leaf,r,True)&refs: others.append((g,r))
    joined=set(h['ev'].get('joined_in') or [])|{h['ev'].get('blocks')}
    others.sort(key=lambda x:(x[0].get('name') or 'fallback') not in joined)
    out='pragma solidity %s;\n\n// ===== state of contract %s\n'%(v,con['name'])
    shown=set(refs)
    for g,r in others[:12]: shown|=state_refs(leaf,r)
    structs=[m for c in leaf.line for m in c.get('nodes',[]) if m.get('nodeType') in('StructDefinition','EnumDefinition')]
    decl='\n'.join(u.text(leaf.state[r])+';' for r in leaf.state if r in shown)
    out+='\n'.join(clean(u.text(m)) for m in structs if m['name'] in decl)+'\n'+clean(decl)+'\n\n// ===== THE FUNCTION TO JUDGE\n'+clean(u.text(f))+'\n\n// ===== functions and modifiers it uses\n'
    done={f['id']}
    for g in used[1:]:
        done.add(g['id']); out+=clean(u.text(g))+'\n'
    out+='\n// ===== other functions that write the state it uses\n'; left=[]
    for g,r in others:
        for x in r:
            if x['id'] in done: continue
            t=clean(u.text(x))+'\n'
            if len(out)+len(t)>cap and not (g.get('name') or 'fallback') in joined: left.append(x.get('name') or '?'); continue
            done.add(x['id']); out+=t
    if left: out+='// not shown (they also write this state): '+', '.join(sorted(set(left)))+'\n'
    return out
if __name__=='__main__':
    H=json.load(open(sys.argv[1])); print(render([h for h in H if re.search(sys.argv[2],h['id']+h['pid'])][0]))

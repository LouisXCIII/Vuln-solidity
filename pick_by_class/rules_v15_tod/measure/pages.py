# page for graders: entry, every function / modifier it reaches, state it touches, struct and interface declarations that matter; nothing is cut
import sys,re,json,os
sys.setrecursionlimit(8000)
import scan
T=scan.T
CM=re.compile(r'"(?:\\.|[^"\\\n])*"|//[^\n]*|/\*[\s\S]*?\*/')
strip=lambda s:re.sub(r'\n\s*\n+','\n',CM.sub(lambda m:m[0] if m[0][0]=='"' else ' ',s))
class Rec(T.Run):
    def __init__(s,*a): s.vars=[]; s.structs=[]; s.ifs=[]; super().__init__(*a)
    def ev(s,e):
        x=T.untuple(e)
        if x and x.get('nodeType') in('Identifier','MemberAccess'):
            d=s.u.node.get(x.get('referencedDeclaration'))
            if s.state(d) and d not in s.vars: s.vars.append(d)
        return super().ev(e)
    def place(s,e):
        x=T.untuple(e)
        if x.get('nodeType')=='Identifier':
            d=s.u.node.get(x.get('referencedDeclaration'))
            if s.state(d) and d not in s.vars: s.vars.append(d)
        return super().place(e)
    def external(s,e,c,d,name,*a):
        if d is not None and d.get('nodeType')=='FunctionDefinition' and d not in s.ifs: s.ifs.append(d)
        return super().external(e,c,d,name,*a)
def load(path,ver,src=None):
    n=src if src is not None else open('norm/'+path.replace('/','_'),encoding='utf-8').read()
    v=tuple(map(int,ver.split('.'))); asts,why=scan.U._solc(v,{'a.sol':n},(),60)
    return (T.Unit([asts['a.sol']],[n]) if asts else None),n,why
def runs(u,h):
    con=next(c for c in u.leaves if c['name']==h['contract']); leaf=T.Leaf(u,con)
    f=next(f for f in leaf.entries if f['src']==h['entry_src'])
    return leaf,f,Rec(leaf,f)
def path_text(u,r,h):
    s=next((s for s in r.swaps if u.line(s['node'])==h['line']),None)
    if s is None: return strip(h['entry_code']),strip(h['fn_code'])
    names=s['chain']; fs=[f for f in r.used if (f.get('name') or f.get('kind')) in names and f['nodeType']=='FunctionDefinition']
    return '\n'.join(strip(u.text(f)) for f in fs),strip(h['fn_code'])
def render(u,leaf,f,r,ver,other=None):
    vs=[strip(u.text(v))+';' for v in r.vars]; st=[]
    for v in r.vars+[p for g in r.used for p in T.params(g)]:
        for n in T.walk(v.get('typeName')):
            d=u.node.get(n.get('referencedDeclaration'))
            if d and d.get('nodeType')=='StructDefinition' and d not in st: st.append(d)
    out='pragma solidity %s;\n// state\n'%ver+'\n'.join([strip(u.text(s)) for s in st]+vs)
    if r.ifs: out+='\n// functions of other contracts that are called\n'+'\n'.join(sorted({re.sub(r'\s+',' ',strip(u.text(d)).split('{')[0]).strip(' ;')+';' for d in r.ifs}))
    out+='\n// the function to judge (contract %s)\n'%leaf.con['name']+strip(u.text(f))+'\n// functions and modifiers it uses\n'
    used=[g for g in r.used if g is not f]
    if other is not None:
        q=Rec(leaf,other); used+= [g for g in q.used if g not in used and g is not f]
    triv=re.compile(r'^(add|sub|mul|div|mod|_msgSender|_msgData|toString)$')
    for g in sorted(used,key=lambda g:bool(triv.match(g.get('name') or ''))): out+=strip(u.text(g))+'\n'
    return re.sub(r'[ \t]+\n','\n',re.sub(r'\n[ \t]{2,}',lambda m:'\n'+m[0][1:].replace('    ',' '),out))

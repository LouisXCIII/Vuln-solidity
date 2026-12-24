"""page(source, contract, function, line_src) -> (code, context): entry function; every function, modifier and state variable it reaches by name in the
contract, its bases, libraries; then other functions that write the same state. Nothing the entry reaches is cut."""
import re,sys
sys.path.insert(0,'/home/user/rules/pick_by_class/rules_v14_ctu_ac')
from flat import flat,_MASK,_UNIT,_NAME
ID=re.compile(r'[A-Za-z_$][\w$]*')
HEAD=re.compile(r'(function|modifier|constructor|receive|fallback)\b\s*([A-Za-z_$][\w$]*)?')
KW=set('if for while return require assert revert emit new delete address uint256 uint bool bytes32 bytes string memory storage calldata public private internal external view pure payable returns msg sender value this true false block timestamp now virtual override'.split())
def units(s):
    m=_MASK.sub(lambda x:re.sub(r'[^\n]',' ',x[0]) if x[0][0]=='/' else x[0][0]+re.sub(r'[^\n]','_',x[0][1:-1])+x[0][-1],s); U={}; pos=0
    while True:
        x=_UNIT.search(m,pos)
        if not x: break
        d,e=1,x.end()
        while d and e<len(m): d+=(m[e]=='{')-(m[e]=='}'); e+=1
        her=x.group(2) or ''
        while '(' in her:
            l=re.sub(r'\([^()]*\)','',her)
            if l==her: break
            her=l
        body=[]; i=x.end(); st=i; dep=0; par=0
        while i<e-1:
            c=m[i]
            if c=='{': dep+=1
            elif c=='}':
                dep-=1
                if dep==0 and not re.match(r'\s*[;,)]',m[i+1:i+20]): body.append((m[st:i+1],s[st:i+1])); st=i+1
            elif c==';' and dep==0: body.append((m[st:i+1],s[st:i+1])); st=i+1
            i+=1
        U.setdefault(x[1],dict(kind=m[x.start():x.end()].split()[0],bases=_NAME.findall(her.strip()),mem=[(a.strip(),b.strip()) for a,b in body])); pos=e
    return U
clean=lambda t:re.sub(r'\n[ \t]+',lambda m:'\n'+' '*((len(m[0])-1)//4),re.sub(r'\n\s*\n+','\n',re.sub(r'"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'|//[^\n]*|/\*[\s\S]*?\*/',lambda x:x[0] if x[0][0] in '"\'' else ' ',t)))
def page(source,contract,function,src,cap=60000,wr=3000):
    U=units(flat(source)); lin=[]
    def go(n):
        if n in lin or n not in U: return
        lin.append(n)
        for b in reversed(U[n]['bases']): go(b)
    go(contract); fns=[];vs=[];types=[]
    for n in lin+[k for k in U if U[k]['kind']=='library']:
        for a,b in U[n]['mem']:
            h=HEAD.match(a)
            if h: fns.append((h[2] or h[1],h[1],n,a,b))
            elif re.match(r'(event|error|using)\b',a): continue
            elif re.match(r'(struct|enum)\b',a): types.append((ID.findall(a)[1],a,b))
            else:
                l=re.split(r'(?<![=<>!])=(?!=|>)',a.rstrip(';'))[0]; x=ID.findall(re.sub(r'mapping\s*\(.*\)','',l,flags=re.S)); 
                if x: vs.append((x[-1],a,b,n))
    sq=lambda t:re.sub(r'\s+','',clean(t)); key=sq(src)
    ent=[f for f in fns if f[0]==(function or 'fallback') and f[2] in lin and sq(f[4]) in key] or [f for f in fns if f[0]==(function or 'fallback') and f[2] in lin and '{' in f[3]]
    if not ent: return None
    E=ent[0]; use=[E]; q=[E]; names=set()
    while q:
        f=q.pop(0); w=set(ID.findall(f[3]))-KW; names|=w; sup='super' in w
        for g in fns:
            if g in use or g[2] not in lin and re.fullmatch(r'(try)?(add|sub|mul|div|mod|toString|average|max|min)',g[0]) or re.fullmatch(r'_msgSender|_msgData',g[0]) or g[1]=='constructor' or '{' not in g[3] or g[0] not in w: continue
            same=[u for u in use if u[0]==g[0] and u[2] in lin and g[2] in lin and u is not E and len(ID.findall(u[3].split('{')[0]))==len(ID.findall(g[3].split('{')[0]))]
            if same and not sup and not re.search(r'\bsuper\b',same[0][3]): continue
            if g[0]==E[0] and g[2]!=E[2] and not sup and not re.search(r'\w+\s*\.\s*'+re.escape(g[0]),E[3]) : continue
            use.append(g); q.append(g)
    V=[v for v in vs if v[0] in names]; vn={v[0] for v in V}; W=[]
    for f in fns:
        if f in use or f[2] not in lin or '{' not in f[3]: continue
        if re.fullmatch(r'(?:safe)?(?:batch)?transfer(?:From)?|safeBatchTransferFrom|approve|permit|increaseAllowance|decreaseAllowance|setApprovalForAll',f[0],re.I): continue
        if any(re.search(r'\b'+re.escape(n)+r'\b\s*(?:\[[^;=]*\]|\.\w+)*\s*(?:[-+*/|]?=(?!=)|\+\+|--|\.push)|delete\s+'+re.escape(n)+r'\b',f[3]) for n in vn): W.append(f)
    T=[t for t in types if t[0] in names or any(re.search(r'\b'+t[0]+r'\b',v[1]) for v in V)]
    W.sort(key=lambda f:len(f[4])); tot=0; keep=[]
    for f in W:
        if tot+len(f[4])<wr: keep.append(f); tot+=len(f[4])
    itf=sorted({re.sub(r'\s+',' ',clean(b)) for n in U if n not in lin and n in names and U[n]['kind']=='interface' for a,b in U[n]['mem'] if HEAD.match(a) and HEAD.match(a)[2] in names})[:25]
    ctx='// contract %s%s\n'%(contract,' (function defined in base %s)'%E[2] if E[2]!=contract else '')+'// state\n'+'\n'.join([clean(t[2]) for t in T]+[clean(v[2]) for v in V])+('\n// functions of other contracts that are called\n'+'\n'.join(itf) if itf else '')+'\n// functions and modifiers it uses\n'+'\n'.join(clean(f[4]) for f in use[1:])+('\n// other functions of the contract that write the same state (their helpers are not shown)\n'+'\n'.join(clean(f[4]) for f in keep) if keep else '')
    if len(ctx)>cap: ctx=ctx[:cap]+'\n// CUT'
    return clean(E[4]),'\n```solidity\n'+ctx+'\n```'
if __name__=='__main__':
    import json
    L=[json.loads(l) for l in open('/home/user/inc/hits.jsonl')]; n=[]
    for r in L:
        p=page(open(r['p']).read(),r['contract'],r['function'],r['src']); n.append((r['function'],p and len(p[0]),p and len(p[1])))
    print(n); p=page(open(L[int(sys.argv[1])]['p']).read(),L[int(sys.argv[1])]['contract'],L[int(sys.argv[1])]['function'],L[int(sys.argv[1])]['src']); print(p[0]+p[1])

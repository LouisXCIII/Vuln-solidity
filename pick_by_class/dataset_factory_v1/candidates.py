"""candidates.py RUN.jsonl JOBS.jsonl OUT.jsonl : effects seen while running -> one candidate per (class, function), with the text a grader needs."""
import sys,re,json,hashlib,collections
CLS=dict(WRAP='IntegerOU',REFUSE='DoS',FORCED='DoS',STUCK='DoS',COPY='TOD',SHIFT='TOD',PARAM='TOD',GROW='DoSGas',DELEG='CallToUnknown',ANYCALL='CallToUnknown')
MASK=re.compile(r'//[^\n]*|/\*[\s\S]*?\*/|"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'')
def strip(s): return MASK.sub(lambda m:m[0] if m[0][0] in '"\'' else re.sub(r'[^\n]',' ',m[0]),s)
def close(m,i):
    d=1
    while d and i<len(m): d+=(m[i]=='{')-(m[i]=='}'); i+=1
    return i
class Src:
    """functions, modifiers and state lines of one flattened source, seen from one contract"""
    def __init__(s,text,name):
        s.t=text; b=MASK.sub(lambda m:re.sub(r'[^\n]',' ',m[0]),text); s.b=b; U={}
        for m in re.finditer(r'\b(abstract\s+contract|contract|interface|library)\s+([A-Za-z_$][\w$]*)\s*(?:is\s+([^{]*))?\{',b): U.setdefault(m[2],(m[1].split()[-1],re.findall(r'([A-Za-z_$][\w$.]*)\s*(?:\([^)]*\))?\s*(?:,|$)',(m[3] or '').strip()),m.start(),close(b,m.end())))
        s.U=U; s.line=[]
        def add(n):
            if n not in U or n in s.line: return
            s.line.append(n)
            for x in reversed(U[n][1]): add(x.split('.')[-1])
        add(name); s.libs=[n for n in U if U[n][0]=='library']
        s.F=[]; c=strip(text)
        for n in s.line+s.libs:
            k,_,a,e=U[n]
            if k=='interface': continue
            for m in re.finditer(r'\b(?:function\s*([A-Za-z_$][\w$]*)?|(constructor|fallback|receive))\s*\(([^)]*)\)[^;{}]*([;{])',b[a:e]):
                if m[4]==';': continue
                i,j=a+m.start(),close(b,a+m.end()); ps=[x for x in m[3].split(',') if x.strip()]
                s.F.append(dict(name=m[1] or m[2] or 'fallback',n=len(ps),types=[re.split(r'[\s]',x.strip())[0] for x in ps],code=c[i:j],a=i,e=j,con=n,line=text.count('\n',0,i)+1,head=c[i:a+m.end()]))
        s.M=[(m[1],c[a+m.start():close(b,a+m.end())]) for n in s.line for _,_,a,e in [U[n]] for m in re.finditer(r'\bmodifier\s+([A-Za-z_$][\w$]*)[^{;]*\{',b[a:e])]
        s.state=[]
        for n in s.line:
            _,_,a,e=U[n]; x=b[a:e]; i=x.index('{')+1; d=0; buf=''
            for q in range(i,len(x)-1):
                ch=x[q]
                if ch=='{': d+=1; buf=''
                elif ch=='}': d-=1; buf=''
                elif d==0:
                    buf+=c[a+q]
                    if ch==';':
                        y=re.sub(r'\s+',' ',buf).strip(); buf=''
                        if not re.match(r'(function|event|using|modifier|constructor|error|receive|fallback)\b',y) and len(y)<300: s.state.append(y)
    def entry(s,sig):
        n,ts=sig.split('(')[0],sig[sig.index('(')+1:-1] if '(' in sig else ''
        k=0;d=0
        for ch in ts: d+=(ch=='(')-(ch==')'); k+=ch==',' and d==0
        k=k+1 if ts else 0
        L=[f for f in s.F if f['name']==n and f['n']==k and f['con'] in s.line] if '(' in sig else [f for f in s.F if f['name'] in('receive','fallback') and f['con'] in s.line]
        if len({f['con'] for f in L})<len(L):                       # overloads in one contract: compare the plain types
            tt=re.sub(r'\([^()]*\)','tuple',ts).split(','); fix=lambda x:re.sub(r'^(u?int)(?=\[|$)',r'\g<1>256',x); M=[f for f in L if all(fix(a)==b or not re.match(r'(u?int|address|bool|bytes|string)',a) for a,b in zip(f['types'],tt))]; L=M or L
        return L[0] if L else None
    def callees(s,f,depth=3):
        out=[];todo=[f]
        for _ in range(depth):
            nx=[]
            for g in todo:
                body=MASK.sub(' ',g['code']); body=body[body.index('{'):] if '{' in body else ''; hd=g['head']
                mods=[x for n,x in s.M if re.search(r'\b%s\b'%re.escape(n),hd)]
                for w in dict.fromkeys(re.findall(r'\b([A-Za-z_$][\w$]*)\s*\(',body+' '.join(x[x.index('{'):] for x in mods))):
                    h=next((h for h in s.F if h['name']==w and h['con'] in (s.line if not re.search(r'super\s*\.\s*'+re.escape(w),body) else s.line[1:]) and h is not g),None) or next((h for h in s.F if h['name']==w and h['con'] in s.libs and re.search(r'\.\s*'+re.escape(w)+r'\s*\(',body)),None)
                    if h and h is not f and h not in out: out.append(h); nx.append(h)
            todo=nx
        return out
    def context(s,f,extra=(),cap=9000):
        cal=s.callees(f); ids=set(re.findall(r'[A-Za-z_$][\w$]*',f['code']+' '.join(g['code'] for g in cal)+' '.join(g['code'] for g in extra)))
        mods=[x for n,x in s.M if n in ids]; ids|=set(re.findall(r'[A-Za-z_$][\w$]*',' '.join(mods)))
        st=[y for y in s.state if set(re.findall(r'[A-Za-z_$][\w$]*',y.split('=')[0]))&ids]
        pr=re.findall(r'pragma\s+solidity[^;]*;',s.t)[:1]; out=[pr[0] if pr else '','// contract '+s.line[0],'// state variables it uses',*st[:60]]
        if mods: out+=['// modifiers',*dict.fromkeys(mods)]
        seen=[]; t='\n'.join(out)
        ctor=[g for g in s.F if g['con'] in s.line and (g['name']=='constructor' or g['name']==g['con'])]
        for title,L in(('// functions it calls',cal),('// other functions of the contract',list(extra)+ctor+sorted((g for g in s.F if g['con'] in s.line and g not in cal and set(re.findall(r'\b[A-Za-z_$][\w$]*\b(?=[^;=<>!]*(?:=[^=]|\+\+|\.push))',g['code']))&{re.findall(r'([A-Za-z_$][\w$]*)\s*$',y.split('=')[0].rstrip('; '))[0] for y in st if re.findall(r'([A-Za-z_$][\w$]*)\s*$',y.split('=')[0].rstrip('; '))}),key=lambda g:len(g['code'])))):
            t+='\n'+title
            for g in L:
                if g is f or g in seen: continue
                if len(t)+len(g['code'])<cap: t+='\n'+re.sub(r'\n\s*\n+','\n',g['code']); seen.append(g)
        return t
def body_key(c): return hashlib.md5(re.sub(r'\s+','',c).encode()).hexdigest()
def main():
    J={}; want={}
    for l in open(sys.argv[1]):
        r=json.loads(l)
        if r.get('found'): want[r['path']]=r['found']
    out=[];C=collections.Counter()
    for l in open(sys.argv[2]):
        if json.loads(l[:l.index(', "st"')]+'}')['path'] not in want: continue
        j=json.loads(l); S=Src(j['text'],j['name']); G={}
        for x in want[j['path']]:
            e=S.entry(x['fn']); C['effects']+=1
            if x['kind']=='WRAP':
                s=next(s for s in j['sites'] if s[0]==x['pc']); a,n=map(int,s[4].split(':')[:2]); b=j['text'].encode(); a=len(b[:a].decode('utf-8','replace')); f=min((f for f in S.F if abs(f['a']-a)<200 or f['a']<=a<f['e']),key=lambda f:abs(f['a']-a),default=None)
                if f and f['name']!=s[5] and s[5] not in('fallback','constructor','receive'): f=next((f for f in S.F if f['name']==s[5]),None)
                q,m=map(int,s[3].split(':')[:2]); x['op_text']=b[q:q+m].decode('utf-8','replace')
            else: f=e
            if not f: C['no text '+x['kind']]+=1; continue
            by=S.entry(x['by']) if x.get('by') else None
            G.setdefault((CLS[x['kind']],f['a']),[f,[],[]]); g=G[CLS[x['kind']],f['a']]; g[1].append(x)
            for h in (by,e if e is not f else None):
                if h and h is not f and h not in g[2]: g[2].append(h)
        for (c,_),(f,X,ex) in G.items():
            out.append(dict(cls=c,path=j['path'],adr=j['adr'],contract=j['name'],defined_in=f['con'],function=f['name'],line=f['line'],solc=j['solc'],code=f['code'],context=S.context(f,ex),evidence=X,key=body_key(f['code'])))
    with open(sys.argv[3],'w') as o: o.writelines(json.dumps(x)+'\n' for x in out)
    print(dict(C)); print(collections.Counter(x['cls'] for x in out),'distinct',collections.Counter(c for c,_ in {(x['cls'],x['key']) for x in out}))
if __name__=='__main__': main()

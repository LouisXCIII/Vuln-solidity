"""Make a sanctuary file compile alone: drop imports, put base contracts first, drop repeated definitions. Line numbers change;
callers map alerts back by function name + text."""
import re
def blank(t): return re.sub(r'/\*[\s\S]*?\*/|//[^\n]*|"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'',lambda k:re.sub(r'[^\n]',' ',k[0]),t)
def prep(t):
    t=t.lstrip('\ufeff')
    al=re.findall(r'(\w+)\s+as\s+(\w+)',' '.join(re.findall(r'^\s*import\s[^;]*;',blank(t),re.M)))
    c=blank(t)
    for m in reversed(list(re.finditer(r'(?m)^[ \t]*import\b[^;]*;',c))): t=t[:m.start()]+re.sub(r'[^\n]',' ',t[m.start():m.end()])+t[m.end():]
    c=blank(t); P=[];Q=[];i=0
    rx=re.compile(r'\b(?:(abstract)\s+)?(contract|interface|library|struct|enum)\s+(\w+)([^{;]*)\{')
    pos=0;pre=[]
    while True:
        m=rx.search(c,pos)
        if not m: break
        d=0
        for j in range(m.end()-1,len(c)):
            d+=(c[j]=='{')-(c[j]=='}')
            if d==0: break
        pre.append(t[pos:m.start()]); P.append((m[2],m[3],m[4],t[m.start():j+1])); pos=j+1
    pre.append(t[pos:])
    D={}
    for k,n,h,b in P: D.setdefault(n,(k,h,b))
    seen=[];st=set()
    def go(n):
        if n in st or n not in D: return
        st.add(n)
        h=D[n][1]
        if re.search(r'\bis\b',h):
            for x in re.findall(r'[\w.]+',re.sub(r'\([^()]*(?:\([^()]*\)[^()]*)*\)','',h.split('is',1)[1])): go(x)
        seen.append(n)
    for n in D: go(n)
    g='\n'.join(pre); g=re.sub(r'pragma\s+(?!experimental|abicoder)[^;]*;','',g)
    ex='\n'.join(dict.fromkeys(re.findall(r'pragma\s+(?:experimental|abicoder)[^;]*;',g))); g=re.sub(r'pragma[^;]*;','',g)
    fre='\n'.join(re.findall(r'(?m)^\s*(?:error\s+\w+\([^)]*\);|type\s+\w+\s+is\s+\w+;|using\s[^;]*global;|\w[\w\[\]]*\s+constant\s+[^;]*;)',blank(g)))
    ff=[g[m.start():] for m in []]
    return ex+'\n'+fre+'\n'+g_free(g)+'\n'+'\n'.join(D[n][2] for n in seen)
def g_free(g):
    c=blank(g);o=[]
    for m in re.finditer(r'\bfunction\s+\w+[^{;]*\{',c):
        d=0
        for j in range(m.end()-1,len(c)):
            d+=(c[j]=='{')-(c[j]=='}')
            if d==0: break
        o.append(g[m.start():j+1])
    return '\n'.join(o)

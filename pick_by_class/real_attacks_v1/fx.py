import re,sys
sys.argv0=sys.argv; from importlib import util
s=util.spec_from_file_location('show','ra/show.py');m=util.module_from_spec(s);s.loader.exec_module(m);L=m.L
def funcs(t):
    # blank comments/strings, keep offsets
    c=re.sub(r'/\*[\s\S]*?\*/|//[^\n]*|"(?:\\.|[^"\\\n])*"',lambda k:re.sub(r'[^\n]',' ',k[0]),t); o=[]
    for f in re.finditer(r'\b(?:function\s+(\w+)|(constructor|fallback|receive)\s*\(|function\s*(?=\()|modifier\s+(\w+))',c):
        k=c.find('{',f.start());q=c.find(';',f.start())
        if k<0 or 0<=q<k: continue
        d=0
        for j in range(k,len(c)):
            d+=(c[j]=='{')-(c[j]=='}')
            if d==0:break
        o.append((f[1] or f[2] or f[3] or 'fallback',f.start(),j+1))
    return o
def show(a,names,cap=70):
    i,rs=L[a]; print('\n########',a,i)
    for r in rs:
        t=open(r['file'],errors='replace').read()
        for n,s,e in funcs(t):
            if n in names:
                b=[l.rstrip() for l in t[s:e].splitlines() if l.strip() and not re.match(r'\s*(//|\*|/\*)',l)]
                print('--',r['file'].split('/')[-1][41:],'L%d'%(t.count('\n',0,s)+1)); print('\n'.join(x[:180] for x in b[:cap]))
if __name__=='__main__':
    if sys.argv[1]=='auto':
        for a in map(int,sys.argv[2:]):
            i,rs=L[a];r=rs[0]
            p=open('DeFiHackLabs/'+r['poc']).read() if r['poc'] else ''
            called=set(re.findall(r'\.(\w+)\s*[({]',p))|set(re.findall(r'"(\w+)\(',p))|set(re.findall(r'function (\w+)\([^)]*\) (?:external|public)',p))
            print(a,i[4:],{x['file'].split('/')[-1][41:]:sorted({n for n,_,_ in funcs(open(x['file'],errors='replace').read())}&called) for x in rs})
    else:
        for x in sys.argv[1:]:
            a,ns=x.split(':'); show(int(a),set(ns.split(',')))

"""ctx.py : what a grader sees next to the function: state it uses, its modifiers, and the functions that change the lists it loops over"""
import re
from fn import funcs,strip
def ctx(src,row,cap=3800):
    s=strip(src); code=strip(row['code']+'\n'+row['callee_code']); ids=set(re.findall(r'[A-Za-z_]\w*',code))
    depth=0;decl=[];buf='';
    for m in re.finditer(r'(?m)^[ \t]*((?:mapping\s*\(.*|[A-Za-z_][\w.]*(?:\s*\[\w*\])*)\s+(?:(?:public|private|internal|constant|immutable|override)\s+)*(\w+)\s*(?:=[^;{}]*)?;)',s):
        if m[2] in ids and not re.match(r'\s*(return|emit|delete|import|using|require)',m[1]) and re.sub(r'\s+',' ',m[1]) not in decl: decl.append(re.sub(r'\s+',' ',m[1]))
    out=['// state'] + decl[:40]
    for m in re.finditer(r'\bmodifier\s+(\w+)[^{;]*\{',s):
        if m[1] in ids:
            d=1;j=m.end()
            while d and j<len(s): d+={'{':1,'}':-1}.get(s[j],0); j+=1
            out.append(re.sub(r'\s+',' ',s[m.start():j])[:400])
    arrs=set(re.findall(r'(\w+)(?:\s*\[[^\]]*\])?\.length',code))|set(re.findall(r'[<>]=?\s*(\w+)\s*;',code))
    fs=[f for f in funcs(src) if '{' in f['code'] and f['code'] not in row['code']]
    w=[]
    for a in arrs:
        if len(a)<2 or a in('msg','data','_data'): continue
        for f in fs:
            if re.search(r'\b%s\b(?:\s*\[[^\]]*\])?\s*(?:\.push\b|\.length\s*(?:\+\+|\+=|-)|\+\+|\+=|=[^=])|\+\+\s*%s\b'%(a,a),f['s'].split('{',1)[1]) and f['s'] not in w: w.append(f['s'])
    out.append('// other functions that change what this function loops over')
    t='\n'.join(out); 
    for x in w[:5]:
        if len(t)+len(x)<cap: t+='\n'+re.sub(r'[ \t]+',' ',re.sub(r'\n\s*\n','\n',x))
    return t

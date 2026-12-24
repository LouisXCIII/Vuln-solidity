import re
from eth_utils import keccak
def strip(s):
    return re.sub(r'//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'',lambda m:(m.group(0) if m.group(0)[0] in '"\'' else re.sub(r'[^\n]',' ',m.group(0))),s,flags=re.S)
def body(s,i):
    d=0;j=i
    while j<len(s):
        c=s[j]
        if c=='{': d+=1
        elif c=='}':
            d-=1
            if d==0: return j+1
        elif c==';' and d==0: return j+1
        j+=1
    return j
def funcs(src):
    s=strip(src); st={m.group(1) for m in re.finditer(r'\bstruct\s+(\w+)',s)}; en={m.group(1) for m in re.finditer(r'\benum\s+(\w+)',s)}
    cons=[(m.start(),m.group(2)) for m in re.finditer(r'^\s*(?:abstract\s+)?(contract|library|interface)\s+(\w+)',s,re.M)]
    for m in re.finditer(r'\bfunction\s*(\w*)\s*\(([^)]*)\)',s):
        ts=[];ok=True
        for a in filter(None,[x.strip() for x in m.group(2).split(',')]):
            t=a.split()[0]; b=re.match(r'[\w.]+',t); b=b.group(0) if b else t; arr=t[len(b):]
            n=b.split('.')[-1]
            if n=='uint':b='uint256'
            elif n=='int':b='int256'
            elif n=='byte':b='bytes1'
            elif n in en:b='uint8'
            elif n in st: ok=False
            elif not re.match(r'(u?int\d+|bytes\d*|address|bool|string)$',n): b='address'
            ts.append(b+arr)
        e=body(s,m.end()); c=[x for x in cons if x[0]<m.start()]
        yield dict(name=m.group(1),sel='0x'+keccak(text=f"{m.group(1)}({','.join(ts)})")[:4].hex(),code=src[m.start():e],s=s[m.start():e],contract=c[-1][1] if c else '',line=src.count('\n',0,m.start())+1,exact=ok)

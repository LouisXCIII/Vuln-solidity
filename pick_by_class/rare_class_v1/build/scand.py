"""scand.py CHAIN : text prefilter for spy.py -> ctu.jsonl, tod.jsonl, approve bodies"""
import sys,os,re,json,hashlib,collections
from multiprocessing import Pool
ROOT='/home/user/data/src/'
CM=re.compile(r'//[^\n]*|/\*[\s\S]*?\*/|"(?:\\.|[^"\\\n])*"')
FN=re.compile(r'\bfunction\s+(\w+)\s*\(([^)]*)\)([^;{}]*)\{')
H=lambda b:hashlib.md5(re.sub(r'\s+','',b).encode()).hexdigest()[:16]
def one(p):
    raw=open(ROOT+p,encoding='utf-8',errors='replace').read()
    a=re.search(r'\.\s*(?:delegatecall|call|functionCall\w*|functionDelegateCall)\s*[({]',raw) or '.call.value' in raw; t=re.search(r'\.\s*(?:swapExact\w+|exactInput\w*)\s*[({]',raw)
    if not a and not t: return
    s=CM.sub(lambda m:' ' if m[0][0]!='"' else '""',raw); C=[];T=[]
    B={}
    for m in re.finditer(r'\bfunction\s+(\w+)[^;{}]*\{',s):
        x,j=1,m.end()
        while x and j<len(s): x+=(s[j]=='{')-(s[j]=='}'); j+=1
        B[m[1]]=B.get(m[1],'')+s[m.end():j]
    def clo(rx):
        R={n for n,b in B.items() if re.search(rx,b)}
        for _ in range(3):
            if not R: break
            q=re.compile(r'\b(?:'+'|'.join(R)+r')\s*\('); R|={n for n,b in B.items() if n not in R and q.search(b)}
        return R
    LA=clo(r'\.\s*(?:delegatecall|call|functionCall\w*|functionDelegateCall)\s*[({]|\.call\.value|\bdelegatecall\s*\(|:?=\s*call\s*\(') if a else (); LT=clo(r'\.\s*(?:swapExact\w+|exactInput\w*)\s*[({]') if t else ()
    for m in FN.finditer(s):
        n,ar,h=m[1],m[2],m[3]
        if re.search(r'\b(?:internal|private|view|pure|constant)\b',h): continue
        c=a and re.search(r'\bbytes\s*(?:\[|calldata|memory|\w)',ar) and 'address' in ar and not re.match(r'(?:safeTransferFrom|on\w+Received|\w*[cC]allback|upgradeToAndCall|execTransaction|executeOperation|onFlashLoan)$',n)
        d=t and re.search(r'uint\d*\s+\w*(?:min|slip|expected|limit)\w*',ar,re.I)
        c=c and n in LA; d=d and n in LT
        if not c and not d: continue
        x,j=1,m.end()
        while x and j<len(s): x+=(s[j]=='{')-(s[j]=='}'); j+=1
        b=s[m.start():j]
        if c: C.append((n,H(b)))
        if d: T.append((n,H(b)))
    return (p,C,T) if C or T else None
if __name__=='__main__':
    c=sys.argv[1]; fs=[f'{c}/{d}/{f}' for d in sorted(os.listdir(ROOT+c)) if sys.argv[3]<=d<=sys.argv[4] for f in sorted(os.listdir(ROOT+c+'/'+d)) if f.endswith('.sol')]
    S=[set(),set()]; k=[0,0]
    with Pool(2) as p, open(c+sys.argv[3]+'_ctu.jsonl','w') as A, open(c+sys.argv[3]+'_tod.jsonl','w') as B:
        for r in p.imap(one,fs,40):
            if not r: continue
            for i,o in ((0,A),(1,B)):
                new=[n for n,h in r[1+i] if h not in S[i]]; S[i]|={h for _,h in r[1+i]}
                if new: o.write(json.dumps(dict(path=r[0],fns=sorted(set(new))))+'\n'); k[i]+=1
    print(len(fs),k)

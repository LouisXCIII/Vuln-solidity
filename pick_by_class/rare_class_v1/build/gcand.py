"""gcand.py CHAIN OUT : files with a list that a non-owner function grows and a changing function that loops over it"""
import sys,os,re,json,hashlib
from multiprocessing import Pool
sys.path.insert(0,'/home/user/w')
ROOT='/home/user/data/src/'
CM=re.compile(r'//[^\n]*|/\*[\s\S]*?\*/|"(?:\\.|[^"\\\n])*"')
FN=re.compile(r'\b(function\b\s*(\w*)|constructor|receive|fallback)\s*(\([^;{}]*)\{')
ADM=re.compile(r'\bonly(?!Active|Open|When|Valid|Human|Not|Once|After|Before|Started|During|Existing|If|EOA|Real|Reg|Hold|Player|Member|Bag|Strong|Token)[A-Z]\w*|\bauth\b|isOwner|requiresAuth|hasRole|(?:require|if)\s*\(\s*(?:msg\.sender|_msgSender\(\))\s*[!=]=\s*(?!address\(0|tx)|[!=]=\s*(?:msg\.sender|_msgSender\(\))\s*[,)|]')
def one(p):
    s=CM.sub(lambda m:' ' if m[0][0]!='"' else '""',open(ROOT+p,encoding='utf-8',errors='replace').read())
    if not re.search(r'\bfor\b|\bwhile\b',s) or not re.search(r'\.push\s*\(|\.length\s*\+\+|\.length\s*\+=|\+\+',s): return
    B={}; spans=[]
    for m in FN.finditer(s):
        d,j=1,m.end()
        while d and j<len(s): d+=(s[j]=='{')-(s[j]=='}'); j+=1
        spans.append((m.start(),j)); B.setdefault(m[2] or m[1].split()[0].replace('receive','').replace('fallback','').replace('function',''),[]).append((m[3],s[m.end():j]))
    top='';q=0
    for a,b in spans:
        if a>=q: top+=s[q:a]; q=b
    top+=s[q:]
    SV=set(re.findall(r'(\w+)\s*(?:=[^;]*)?;',top))
    loop={};grow={}
    for n,xs in B.items():
        for h,b in xs:
            ar=set(re.findall(r'\]\s*(?:calldata|memory)?\s+(\w+)',h))
            for x in re.finditer(r'\b(?:for\s*\(([^;]*);([^;]*);|while\s*\(([^{;]*)\))',b):
                c=(x[2] or x[3] or '')+(x[1] or '') 
                ids=set(re.findall(r'([A-Za-z_]\w*)(?:\[[^\]]*\]|\.\w+)*\.length',c))-ar-set(re.findall(r'\]\s*memory\s+(\w+)',b))
                ids={i for i in ids if i in SV}
                nl=not ids and not re.search(r'\.length',c) and any(i in SV for i in re.findall(r'[A-Za-z_]\w*',x[2] or x[3] or '')) and not re.search(r'\.length',c) and re.search(r'<=?\s*[a-zA-Z_]\w*|[a-z]\w*\s*[>!]=?',x[2] or x[3] or '')
                if ids or nl: loop[n]=loop.get(n,'')+b[x.start():x.start()+400]; 
            if re.search(r'\w+(?:\[[^\]]*\]|\.\w+)*\.push\s*\(|\.length\s*(?:\+\+|\+=)|\b\w*(?:count|num|total|index|id|length|next|last|size)\w*\s*(?:\+\+|\+=\s*1\b|=\s*\w+\s*\+\s*1\b|=\s*\w+\.add\(1\))|\+\+\s*\w*(?:count|num|total|index|id|length|size)',b,re.I): grow[n]=1
    if not loop or not grow: return
    def close(S):
        R=set(S)
        for _ in range(3): R|={n for n,xs in B.items() if n not in R and any(re.search(r'(?<![.\w])(?:'+'|'.join(map(re.escape,filter(None,R)))+r')\s*\(',b) for h,b in xs) } if any(R) else set()
        return R
    L,G=close(loop),close(grow)
    ext=lambda n:n not in('constructor',) and any(not re.search(r'\b(?:internal|private|view|pure|constant)\b',h) for h,b in B[n])
    gate=lambda n:all(ADM.search(h) or ADM.search(b[:300]) for h,b in B[n])
    L=[n for n in L if ext(n)]; G=[n for n in G if ext(n) and not gate(n) and n not in('transfer','transferFrom','safeTransferFrom','approve','burn','initialize','init','burnFrom')]
    L=[n for n in L if not re.fullmatch(r'exclude\w*|include\w*|deliver|reflect',n)]; skip={'transfer','transferFrom','approve','','safeTransferFrom'}
    if not [n for n in L if n not in skip] or not G: return
    k=hashlib.md5(re.sub(r'\s+','',''.join(v for _,v in sorted(loop.items()))).encode()).hexdigest()[:16]
    return dict(path=p,loopers=sorted(L,key=lambda n:(n in skip,n))[:8],growers=sorted(G,key=lambda n:(n in skip,n))[:8],loopfns=sorted(loop),h=k,cap=len(s))
if __name__=='__main__':
    c=sys.argv[1]; fs=[f'{c}/{d}/{f}' for d in sorted(os.listdir(ROOT+c)) if sys.argv[3]<=d<=sys.argv[4] for f in sorted(os.listdir(ROOT+c+'/'+d)) if f.endswith('.sol')]
    seen=set(); n=0
    with Pool(4) as p, open(sys.argv[2],'w') as o:
        for r in p.imap(one,fs,40):
            if r and r['h'] not in seen: seen.add(r['h']); o.write(json.dumps(r)+'\n'); n+=1
    print(len(fs),'files',n,'unique candidates')

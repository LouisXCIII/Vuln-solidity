# text prefilter: files of given folders whose code can hold one of the shapes; unique by function text
import sys,os,re,hashlib,json
from multiprocessing import Pool
ROOT=os.environ['ROOT'].rstrip('/')+'/'
CM=re.compile(r'//[^\n]*|/\*[\s\S]*?\*/')
FN=re.compile(r'\b(?:function\b[^;{}]*|constructor\b[^;{}]*|receive\s*\(\)[^;{}]*|fallback\s*\(\)[^;{}]*)\{')
def bodies(s):
    for m in FN.finditer(s):
        d,j=1,m.end()
        while d and j<len(s):
            c=s[j]; d+= (c=='{')-(c=='}'); j+=1
        yield m.group(0),s[m.start():j]
H=re.compile(r'\b(?:keccak256|sha3|sha256)\s*\(')
TS=re.compile(r'\bnow\b|\bblock\.timestamp\b')
CALL=re.compile(r'\.call\.value\s*\(|\.call\s*\{[^}]*value|\bsendValue\s*\(|\b_?_?safeMint\w*\s*\(|\b_mint(?:Batch)?\s*\([^;]*,[^;]*,[^;]*,|safeTransferETH\s*\(|\b\w*[mM]int\w*\s*\(\s*(?:msg\.sender|_msgSender\(\))')
WR=re.compile(r'(?:\]|\b\w+)\s*(?:\.\w+\s*)?(?:[-+]?=(?!=)|\+\+|--)|\+\+\s*\w|\bdelete\s')
def one(p):
    try: s=open(p,encoding='utf-8',errors='replace').read()
    except OSError: return None
    s=CM.sub(' ',s); t=[];r=[]
    hts=bool(H.search(s) and TS.search(s) and '%' in s)
    for h,b in bodies(s):
        k=hashlib.md5(re.sub(r'\s+','',b).encode()).hexdigest()[:12]
        if hts and H.search(b) and TS.search(b): t.append(k)
        if re.search(r'\b(?:view|pure|constant|internal|private)\b',h) or re.search(r'nonReentrant|\block\b|onlyOwner|callerIsUser|tx\.origin',b): continue
        m=CALL.search(b)
        if m and WR.search(b,m.end()) and re.search(r'\brequire|\bif\b|assert',b[:m.start()]): r.append(k)
    return (p[len(ROOT):],t,r) if t or r else None
if __name__=='__main__':
    lo,hi,out=int(sys.argv[1],16),int(sys.argv[2],16),sys.argv[3]
    fs=[ROOT+d+'/'+f for d in sorted(os.listdir(ROOT)) if re.fullmatch('[0-9a-f]{2}',d) and lo<=int(d,16)<=hi for f in sorted(os.listdir(ROOT+d)) if f.endswith('.sol')]
    st,sr,n=set(),set(),0
    for q in sys.argv[4:]:
        for l in open(q):
            j=json.loads(l); st|=set(j['t']); sr|=set(j['r'])
    n0=(len(st),len(sr))
    with Pool(4) as p, open(out,'w') as o:
        for x in p.imap(one,fs,50):
            n+=1
            if not x: continue
            t=[k for k in x[1] if k not in st]; r=[k for k in x[2] if k not in sr]
            st|=set(t); sr|=set(r)
            if t or r: o.write(json.dumps(dict(path=x[0],t=t,r=r))+'\n')
    print('files',n,'new unique t',len(st)-n0[0],'new unique r',len(sr)-n0[1])

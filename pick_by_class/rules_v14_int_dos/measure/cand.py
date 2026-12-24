# text prefilter: files whose code may hold one of the shapes; unique by function text. usage: cand.py LO HI OUT [earlier cand files]
import sys,os,re,hashlib,json
from multiprocessing import Pool
ROOT=os.environ.get('ROOT','/home/user/data/sanct/contracts/mainnet').rstrip('/')+'/'
CM=re.compile(r'//[^\n]*|/\*[\s\S]*?\*/|"(?:\\.|[^"\\\n])*"')
FN=re.compile(r'\b(?:function\b[^;{}]*|receive\s*\(\)[^;{}]*|fallback\s*\(\)[^;{}]*|modifier\b[^;{}]*)\{')
def bodies(s):
    for m in FN.finditer(s):
        d,j=1,m.end()
        while d and j<len(s):
            c=s[j]; d+= (c=='{')-(c=='}'); j+=1
        yield m.group(0),s[m.start():j]
AR=re.compile(r'[\w\])]\s*(?:[-*]|\+(?!\+))=?\s*[\w(]|uint(?:8|16|32|64|96|112|128)\s*\(\s*[a-z_]')
MATHN=re.compile(r'function\s+_?(?:safe|try)?_?(?:add|sub|mul|div|mod|sqrt|pow|toString|average|min|max|mulDiv|plus|minus|times|safe\w+)\w{0,8}\s*\(',re.I)
PAR=re.compile(r'\(([^)]*)\)'); UI=re.compile(r'\buint\d*\b')
PRA=re.compile(r'pragma\s+solidity\s*([^;]*);')
PAY=re.compile(r'\.\s*(?:transfer|send|sendValue)\s*\([^,;]*\)|\.call\.value|\.call\s*\{\s*value|sendValue\s*\(|safeTransferETH\s*\(')
def one(p):
    try: s=open(p,encoding='utf-8',errors='replace').read()
    except OSError: return None
    s=CM.sub(' ',s); I=[];D=[]
    vs=[tuple(map(int,v)) for x in PRA.findall(s) for v in re.findall(r'(\d+)\.(\d+)\.(\d+)',x)]
    old=not vs or max(vs)<(0,8,0)
    guardI=False
    for h,b in bodies(s):
        k=hashlib.md5(re.sub(r'\s+','',b).encode()).hexdigest()[:12]
        ro=re.search(r'\b(?:view|pure|constant)\b',h)
        body=b[len(h):]
        if not ro and not MATHN.match(h) and not re.search(r'onlyOwner|onlyRole|onlyAdmin|onlyMinter|onlyGovern|onlyAuth|\bauth\b',h):
            src=body if old else ' '.join(re.findall(r'unchecked\s*\{([^{}]*(?:\{[^{}]*\}[^{}]*)*)\}',body)) if 'unchecked' in body else ' '.join(re.findall(r'uint(?:8|16|32|64|96|112|128)\s*\(\s*[a-z_][^)]*\)',body))
            if src and AR.search(src) and (UI.search(PAR.search(h).group(1)) if PAR.search(h) else False): I.append(k)
        if not ro and PAY.search(body) and (re.search(r'\b(?:for|while)\s*\(',body) or re.search(r'=\s*(?:payable\s*\(\s*)?(?:msg\.sender|_msgSender\(\))',body)): D.append(k)
        elif re.search(r'\bbalance\s*==|==\s*(?:address\s*\(\s*this\s*\)|this)\.balance',body): D.append(k)
        elif not ro and re.search(r'\[\s*(?!msg\.sender|_msgSender|sender\b)\w+\s*\]\s*=\s*[^;=]*(?:block\.timestamp|\bnow\b)',body) and re.search(r'address',h) and not re.search('onlyOwner',h): D.append(k)
    return (p[len(ROOT):],I,D) if I or D else None
if __name__=='__main__':
    lo,hi,out=int(sys.argv[1],16),int(sys.argv[2],16),sys.argv[3]
    fs=[ROOT+d+'/'+f for d in sorted(os.listdir(ROOT)) if re.fullmatch('[0-9a-f]{2}',d) and lo<=int(d,16)<=hi for f in sorted(os.listdir(ROOT+d)) if f.endswith('.sol')]
    st,sr,n=set(),set(),0
    for q in sys.argv[4:]:
        for l in open(q):
            j=json.loads(l); st|=set(j['i']); sr|=set(j['d'])
    n0=(len(st),len(sr)); nf=0
    with Pool(4) as p, open(out,'w') as o:
        for x in p.imap(one,fs,50):
            n+=1
            if not x: continue
            t=[k for k in x[1] if k not in st]; r=[k for k in x[2] if k not in sr]
            st|=set(t); sr|=set(r)
            if t or r: o.write(json.dumps(dict(path=x[0],i=t,d=r))+'\n'); nf+=1
    print('files',n,'cand files',nf,'new unique int',len(st)-n0[0],'dos',len(sr)-n0[1])

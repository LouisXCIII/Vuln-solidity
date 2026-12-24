# text prefilter for REEN_V14_TARGET / WINDOW on development folders; unique by function text
import sys,os,re,hashlib,json
from multiprocessing import Pool
sys.path.insert(0,'bin');from cand import bodies,CM
ROOT=os.environ['ROOT'].rstrip('/')+'/'
BAL=re.compile(r'balanceOf\s*\(\s*(?:address\s*\(\s*)?this|\bthis\)?\.balance\b')
EXT=re.compile(r'\b[A-Z]\w*\s*\(\s*(?:msg\.sender|_msgSender\(\)|_?\w+)\s*\)\s*\.\s*\w+\s*(?:\{[^}]*\})?\(|\.call\b|\.\s*(?:safeT|t)ransfer(?:From)?\s*\(|[a-z]\w*\.\w+\s*\(')
def one(p):
    try: s=open(p,encoding='utf-8',errors='replace').read()
    except OSError: return None
    s=CM.sub(' ',s);r=[]
    for h,b in bodies(s):
        if not re.search(r'\b(?:public|external)\b',h) or re.search(r'\b(?:view|pure|constant)\b',h) or re.search(r'onlyOwner|tx\.origin',b): continue
        lk=re.search(r'nonReentrant|\block\b',b)
        w=len(BAL.findall(b))>=2 and (not lk or re.search('flash|loan',h,re.I))
        t=not lk and re.search(r'\bdelete\s|=\s*(?:0|false)\s*;',b) and re.search(r'\.\s*(?:safeT|t)ransfer\s*\([\s\S]*\.\s*(?:safeT|t)ransfer(?:From)?\s*\(|\.call[\s\S]*\.\s*(?:safeT|t)ransfer|\.\s*(?:safeT|t)ransfer[\s\S]*\.call',b)
        f=re.search(r'function\s+\w*(?:flash|loan)\w*',h,re.I) and re.search(r'[A-Z]\w*\([^()]*\)\.\w+\(',b)
        if w or t or f: r.append(hashlib.md5(re.sub(r'\s+','',b).encode()).hexdigest()[:12])
    return (p[len(ROOT):],[],r) if r else None
if __name__=='__main__':
    lo,hi,out=int(sys.argv[1],16),int(sys.argv[2],16),sys.argv[3]
    fs=[ROOT+d+'/'+f for d in sorted(os.listdir(ROOT)) if re.fullmatch('[0-9a-f]{2}',d) and lo<=int(d,16)<=hi for f in sorted(os.listdir(ROOT+d)) if f.endswith('.sol')]
    seen=set();n=k=0
    with Pool(4) as p,open(out,'w') as o:
        for x in p.imap(one,fs,50):
            n+=1
            if not x or not set(x[2])-seen: continue
            seen|=set(x[2]);k+=1;o.write(json.dumps(dict(path=x[0],t=[],r=x[2]))+'\n')
    print(n,k,len(seen))

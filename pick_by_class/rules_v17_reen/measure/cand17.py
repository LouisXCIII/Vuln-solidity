# text prefilter for rules_v17_reen on development folders; unique by function text. cand17.py LO HI OUT  (ROOT env)
import sys,os,re,hashlib,json
from multiprocessing import Pool
sys.path.insert(0,'bin');from cand import bodies,CM
ROOT=os.environ['ROOT'].rstrip('/')+'/'
NFT=re.compile(r'\.\s*safe(?:Batch)?TransferFrom\s*\(\s*(?:address\s*\(\s*this\s*\)|_this)')
CLR=re.compile(r'\bdelete\s|=\s*(?:0|false|address\s*\(\s*0\s*\))\s*;|-=|--|_remove|remove\w*\(|\.pop\(')
VAL=re.compile(r'\.call\.value\s*\(|\.call\s*\{[^}]*value|\bsendValue\s*\(|safeTransferETH\s*\(|sendETH\w*\s*\(',re.I)
WR=re.compile(r'(?:\]|\b\w+)\s*(?:\.\w+\s*)?(?:[-+]=|(?<![=!<>])=(?!=)|\+\+|--)|\bdelete\s|_burn\w*\(|_mint\w*\(|_transfer\(')
def one(p):
    try: s=open(p,encoding='utf-8',errors='replace').read()
    except OSError: return None
    s=CM.sub(' ',s);r=[];k=''
    market=re.search(r'redeemAllowed\s*\(',s) and VAL.search(s)
    price=re.search(r'\bthis\)?\.balance\b',s)
    for h,b in bodies(s):
        if re.search(r'\b(?:view|pure|constant)\b',h): continue
        lk=re.search(r'nonReentrant|\block\b|onlyOwner|onlyRole|onlyAdmin',b)
        a=0
        if NFT.search(b) and not lk: a=1
        if market and re.search(r'redeemFresh|doTransferOut|borrowFresh',h): a=1
        m=VAL.search(b)
        if price and m and not lk and WR.search(b,m.end()): a=1
        if len(re.findall(r'balanceOf\s*\(\s*address\s*\(\s*this',b))>=2 and re.search(r'\bbytes\b',b) and not lk and re.search(r'\b(?:public|external)\b',h): a=1
        if a: r.append(hashlib.md5(re.sub(r'\s+','',b).encode()).hexdigest()[:12])
    return (p[len(ROOT):],[],r) if r else None
if __name__=='__main__':
    lo,hi,out=int(sys.argv[1],16),int(sys.argv[2],16),sys.argv[3]
    held={l.strip().lower() for l in open('held.addr')}
    fs=[ROOT+d+'/'+f for d in sorted(os.listdir(ROOT)) if re.fullmatch('[0-9a-f]{2}',d) and lo<=int(d,16)<=hi for f in sorted(os.listdir(ROOT+d)) if f.endswith('.sol') and f[:40].lower() not in held]
    seen=set();n=k=0
    with Pool(4) as p,open(out,'w') as o:
        for x in p.imap(one,fs,50):
            n+=1
            if not x or not set(x[2])-seen: continue
            seen|=set(x[2]);k+=1;o.write(json.dumps(dict(path=x[0],t=[],r=x[2]))+'\n')
    print(n,k,len(seen))

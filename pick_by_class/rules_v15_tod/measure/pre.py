# text survey: unique function bodies per rough shape
import sys,os,re,hashlib,json
from multiprocessing import Pool
ROOT='/home/user/tintinweb/smart-contract-sanctuary-ethereum/contracts/mainnet/'
HELD=set(open('/home/user/w/held.txt').read().split())
CM=re.compile(r'"(?:\\.|[^"\\\n])*"|//[^\n]*|/\*[\s\S]*?\*/')
FN=re.compile(r'\b(?:function\b[^;{}]*|receive\s*\(\)[^;{}]*|fallback\s*\(\)[^;{}]*)\{')
def bodies(s):
    for m in FN.finditer(s):
        d,j=1,m.end()
        while d and j<len(s):
            c=s[j]; d+=(c=='{')-(c=='}'); j+=1
        yield m.group(0),s[m.start():j]
SH={
 'swap':re.compile(r'\.\s*(?:swap\w*|exchange\w*|exact(?:Input|Output)\w*|\w*[tT]oToken\w*|\w*ToEth\w*|\w*ToToken\w*)\s*(?:\{[^}]*\})?\s*(?:\.value\([^)]*\))?\('),
 'liq':re.compile(r'\.\s*(?:add_?[lL]iquidity\w*|remove_?[lL]iquidity\w*|increaseLiquidity|decreaseLiquidity|joinPool|exitPool)\s*(?:\{[^}]*\})?\s*(?:\.value\([^)]*\))?\('),
 'hash':re.compile(r'(?:keccak256|sha3|sha256)\s*\([\s\S]*?\)[\s\S]*?(?:\.transfer|\.send|\.call|\.transferFrom|_mint|mint)\s*[\(\{.]'),
 'pull':re.compile(r'[tT]ransferFrom\s*\(\s*(?:\w+\s*,\s*)?(?:msg\.sender|_msgSender\(\))[^;]*(?:[pP]rice|[cC]ost|\.\w*[aA]mount|[fF]ee)'),
 'v3':re.compile(r'(?:amountOutMinimum|minAmountOut|min_dy|minReturn\w*|amountOutMin)\s*:\s*0\b'),
}
def one(p):
    if os.path.basename(p)[:40].lower() in HELD: return None
    s=open(p,encoding='utf-8',errors='replace').read(); s=CM.sub(' ',s); r={}
    for h,b in bodies(s):
        if re.search(r'\b(?:view|pure|constant)\b',h): continue
        for k,x in SH.items():
            if x.search(b): r.setdefault(k,[]).append((hashlib.md5(re.sub(r'\s+','',b).encode()).hexdigest()[:12],b[:1500] ))
    return (p[len(ROOT):],r) if r else None
if __name__=='__main__':
    lo,hi,out=int(sys.argv[1],16),int(sys.argv[2],16),sys.argv[3]
    fs=[ROOT+d+'/'+f for d in sorted(os.listdir(ROOT)) if re.fullmatch('[0-9a-f]{2}',d) and lo<=int(d,16)<=hi for f in sorted(os.listdir(ROOT+d)) if f.endswith('.sol')]
    seen={}
    with Pool(4) as p,open(out,'w') as o:
        for x in p.imap_unordered(one,fs,50):
            if not x: continue
            new={}
            for k,v in x[1].items():
                S=seen.setdefault(k,set())
                q=[(h,b) for h,b in v if h not in S]; S|={h for h,_ in v}
                if q: new[k]=q
            if new: o.write(json.dumps(dict(path=x[0],s=new))+'\n')
    print(len(fs),{k:len(v) for k,v in seen.items()})

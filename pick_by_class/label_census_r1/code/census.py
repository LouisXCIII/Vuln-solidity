"""Census R1 (count only). Registered patterns C1-C8 applied to raw text; no source text is written to any output.
python3 -I cen.py eth|disl OUT.jsonl.gz"""
import re,os,sys,json,gzip,hashlib,collections,glob
from multiprocessing import Pool
W='/home/user/w/'
ADDR=re.compile(r'0x([0-9a-fA-F]{40})')
def blank(s):
    s=re.sub(r'/\*.*?\*/',lambda m:re.sub(r'[^\n]',' ',m.group()),s,flags=re.S)
    return re.sub(r'//[^\n]*',lambda m:' '*len(m.group()),s)
# build_pick_v1 FN_HEAD, plus the unnamed fallback `function ()` of old Solidity
FN=re.compile(r'\b(function(?:\s+[A-Za-z_$][\w$]*)?|constructor|fallback|receive|modifier\s+[A-Za-z_$][\w$]*)\s*\(')
def functions(b):
    out=[];n=len(b)
    for m in FN.finditer(b):
        i=m.end();d=1
        while i<n and d: d+={'(':1,')':-1}.get(b[i],0);i+=1
        j=i
        while j<n and b[j] not in '{;': j+=1
        if j>=n or b[j]==';': continue
        k=j+1;d=1
        # jump between braces
        for x in re.finditer(r'[{}]',b[k:]):
            d+=1 if x.group()=='{' else -1
            if not d: k+=x.end();break
        else: k=n
        out.append((m.start(),j,k,m.group(1).split()[0]))
    return out
TOK=re.compile(r'[A-Za-z_]\w*|\d+|==|!=|<=|>=|&&|\|\||[{}()\[\];=<>+\-*/%!.,]')       # neardup_fn_vs_eval
KEEP=set('''function modifier constructor fallback receive returns return if else for while do break continue require assert revert
emit event error mapping struct enum memory storage calldata public private internal external view pure payable virtual override
constant immutable new delete msg sender value data sig tx origin block timestamp number difficulty prevrandao gasleft this super
address uint int bool bytes string unchecked try catch call delegatecall staticcall send transfer transferFrom approve balanceOf
selfdestruct keccak256 abi encode encodePacked decode ecrecover true false'''.split())
TOK2=re.compile(r'[A-Za-z_$][\w$]*|0x[0-9a-fA-F]+|\d+(?:\.\d+)?|"(?:[^"\\]|\\.)*"|\'(?:[^\'\\]|\\.)*\'|[^\s\w]')
def ab(tk): return ['ID' if (re.match(r'[A-Za-z_$]',t) and t not in KEEP and not re.match(r'u?int\d+$|bytes\d+$',t)) else ('LIT' if re.match(r'\d|0x|["\']',t) else t) for t in tk]
PR=re.compile(r'pragma\s+solidity\s+([^;]+);')
OUTV=re.compile(r'\.transfer\s*\(|\.send\s*\(|\.call\s*\{\s*value|\.call\.value')
C1=re.compile(r'^(?=.*tx\.origin)(?=.*(?:require|==|!=)).*$',re.M)
C2=re.compile(r'\.delegatecall\s*\(');C3=re.compile(r'selfdestruct\s*\(|suicide\s*\(')
C4=re.compile(r'blockhash|block\.difficulty|block\.prevrandao');C7=re.compile(r'ecrecover\s*\(')
HEADOK=set('external public internal private view pure payable constant virtual override returns nonpayable'.split())
def era(b):
    # lowest 0.N allowed by all pragmas; -1 unknown
    v=[int(x) for p in PR.findall(b) for x in re.findall(r'0\.(\d+)',p)[:1]]
    return max(v) if v else -1
def scan(raw):
    b=blank(raw);e=era(b);res=[]
    if not(re.search(r'tx\.origin|\.delegatecall|selfdestruct|suicide|blockhash|block\.(?:difficulty|prevrandao)|payable|ecrecover|\.transfer\s*\(|\.call',raw) or (0<=e<5)): return e,[]
    fs=functions(b)
    structs=set(re.findall(r'\bstruct\s+(\w+)\s*\{',b)) if 0<=e<5 else set()
    c5=None
    if 0<=e<5:
        alt='|'.join(map(re.escape,structs))
        ty=r'(?:(?:uint\d*|int\d*|address|bool|bytes\d*|string|byte%s)\s*\[[^\]]*\]%s)'%('|'+alt if alt else '',('|(?:%s)'%alt) if alt else '')
        c5=re.compile(r'(?:^|[;{}])\s*'+ty+r'\s+(?!memory\b|storage\b|calldata\b)[A-Za-z_]\w*\s*(?:;|=)')
    locked=('payable' in b) and not re.search(OUTV,b)
    for s,j,k,kind in fs:
        t=raw[s:k];tb=b[s:k];head=b[s:j];body=b[j:k];c=[]
        if 'tx.origin' in t and C1.search(t): c.append('C1')
        if C2.search(t): c.append('C2')
        if C3.search(t): c.append('C3')
        if C4.search(t) and OUTV.search(t): c.append('C4')
        if c5 and kind!='modifier' and c5.search(body): c.append('C5')
        if C7.search(t) and not re.search('nonce|chainid',t,re.I): c.append('C7')
        close=head.rfind(')');
        if locked and kind!='modifier':
            i=head.index('(');d=0
            for q in range(i,len(head)):
                d+={'(':1,')':-1}.get(head[q],0)
                if not d: break
            if re.search(r'\bpayable\b',head[q+1:]): c.append('C6')
        if kind=='function' and ('.transfer' in tb or 'value' in tb):
            i=head.index('(');d=0
            for q in range(i,len(head)):
                d+={'(':1,')':-1}.get(head[q],0)
                if not d: break
            params={w for p in head[i+1:q].split(',') for w in re.findall(r'[A-Za-z_]\w*',p)[-1:]}
            tail=re.sub(r'\breturns\s*\([^)]*\)|\boverride\s*\([^)]*\)',' ',head[q+1:])
            if params and not(set(re.findall(r'[A-Za-z_]\w*',tail))-HEADOK):
                P='|'.join(map(re.escape,params))
                if re.search(r'\b(?:(?:payable|address)\s*\(\s*)*(?:%s)\s*\)*\s*\.\s*(?:transfer\s*\(|call\s*\{\s*value|call\.value\s*\()|\.transfer\s*\(\s*(?:payable\s*\(\s*)?(?:%s)\s*\)?\s*,'%(P,P),body): c.append('C8')
        if c:
            tk=TOK2.findall(tb)
            res.append((c,s,hashlib.sha1(' '.join(tk).encode('utf-8','replace')).hexdigest(),hashlib.sha1(' '.join(ab(tk)).encode('utf-8','replace')).hexdigest(),tb))
    return e,res
def grams(t):
    k=TOK.findall(t)
    return sorted({int.from_bytes(hashlib.blake2b(' '.join(k[i:i+4]).encode(),digest_size=8).digest(),'little') for i in range(max(0,len(k)-3))})
D=collections.Counter()
def filelevel(raw,e,res):
    c=set(x for r in res for x in r[0])
    if 'tx.origin' in raw and C1.search(raw): c.add('C1')
    if C2.search(raw): c.add('C2')
    if C3.search(raw): c.add('C3')
    return c
def flat(t):
    s=t.strip()
    if s.startswith('{'):
        try:
            if s.startswith('{{'): s=s[1:-1]
            d=json.loads(s);d=d.get('sources',d);return '\n'.join(v['content'] for v in d.values())
        except Exception: pass
    return t
def one(a):
    addr,raw=a
    if raw is None: raw=open(W+'ceth/'+addr+'.sol',encoding='utf-8',errors='replace').read()
    raw=flat(raw)
    try: e,res=scan(raw)
    except Exception as x: return addr,None,repr(x)[:80],[],None
    return addr,e,sorted(filelevel(raw,e,res)),[(r[0],r[2],r[3],grams(r[4])) for r in res],hashlib.md5(re.sub(r'\s+','',re.sub(r'/\*.*?\*/|//[^\n]*','',raw,flags=re.S)).encode('utf-8','replace')).hexdigest()
def rows(which):
    if which=='eth':
        for f in sorted(os.listdir(W+'ceth')): yield f[:-4],None
    else:
        import pyarrow.parquet as pq
        ad=lambda f:set(p.split('/')[-1][:40].lower() for p in open(W+f).read().split())
        bad=set(json.load(open(W+'bad.json')));al=ad('eth.txt');cs=ad('census_eth.txt');K=set('1e 2d 4a 5a 68 79 82 83 90 ae af b9 df ef f4 f8'.split())
        for p in sorted(glob.glob(W+'disl/*.parquet')):
            for b in pq.ParquetFile(p).iter_batches(2000,columns=['contract_address','source_code','language']):
                for r in b.to_pylist():
                    if r['language']!='Solidity': D['not_solidity']+=1;continue
                    q=(r['contract_address'] or '').lower().replace('0x','')
                    w='set_aside_or_held' if q in bad or (q in al and q[0] in 'bcdef') else 'reserved_16_prefixes' if q[:2] in K else 'counted_in_eth' if q in cs else 'opened_before' if q in al and q[0]!='a' else ''
                    if w: D[w]+=1;continue
                    D['scanned']+=1;yield q,r['source_code'] or ''
if __name__=='__main__':
    n=0
    seen=set()
    with Pool(4) as p, gzip.open(sys.argv[2],'wt',compresslevel=1) as o:
        for a,e,f,r,sh in p.imap_unordered(one,rows(sys.argv[1]),chunksize=60):
            n+=1
            keep=[]
            for c,x,b,g in r:
                nw=x not in seen; seen.add(x); keep.append([c,x,b,g if nw else None])
            o.write(json.dumps([a,e,f,keep,sh])+'\n')
    print('files',n,'distinct functions',len(seen),dict(D))

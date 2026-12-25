exec(open('/home/user/w/page3.py').read())
NAME=dict(C1='TxOriginAuth',C2='DelegatecallUntrusted',C3='UnprotectedSelfdestruct',C6='LockedEther',C7='SigReplay',C8='ArbitrarySend')
Q=pickle.load(open(W+'rk/pool.pkl','rb'));A=[];K=[];D=[];sk={c:collections.Counter() for c in NAME};used=set()
def whole(raw,ct,fn):
    U=CP.units(flat(raw));line=[]
    def go(n):
        if n in U and n not in line: line.append(n);[go(b) for b in U[n]['bases']]
    go(ct);libs=[n for n in U if U[n]['kind']=='library' and any(re.search(r'\b%s\b'%re.escape(n),b) for u in line for a,b in U[u]['mem'])]
    sq=CP.squeeze(fn);T=[]
    for n in line+libs: T.append('// ---- '+U[n]['kind']+' '+n+(' is '+', '.join(U[n]['bases']) if U[n]['bases'] else ''));T+=[CP.clean(b) for a,b in U[n]['mem'] if CP.squeeze(b)!=sq]
    return '\n```solidity\n// deployed contract: %s; every member of it, its bases and the libraries it uses\n%s\n```\nThe function to judge:\n'%(ct,'\n'.join(T))
def build(c,raw,nm,m,fn):
    ct=deployed(raw,nm,fn)
    if not ct: return 'library or unused code'
    U=CP.units(flat(raw))
    if c=='C6':
        if fn.strip().startswith('function') and re.search(r'\babstract\b',fn): return 'x'
        x=whole(raw,ct,fn);return dict(code=CP.clean(fn),context=x) if len(x)<=60000 else 'page too long'
    if fn.strip().startswith('modifier') : es=[1] if any(re.search(r'\b%s\b'%re.escape(m),a.split('{')[0]) for u in U for a,b in U[u]['mem'] if a.startswith('function')) else []
    else:
        es=ents(raw,ct,fn,m)
        if not es and re.search(r'\b(internal|private|view|pure|constant)\b',C.blank(fn).split('{')[0]): return 'nobody uses it for a state change'
    p=pg(raw,m,fn,nm)
    if p['missing'] or not p.get('code'): return 'page incomplete'
    try: e=ext(raw,ct,m,fn,p) or p
    except Exception: e=p
    if len(e['context'])>60000: e=p
    return dict(code=e['code'],context=e['context']) if len(e['context'])<=60000 else 'page too long'
def tr(c,raw,fn): # owner-only known answers
    if c not in('C2','C3','C8') or not re.match(r'function\s+\w+\s*\([^)]*\)[^{]*\bonlyOwner\b',fn) or len(fn)>700: return None
    H,_,B=C.blank(fn).partition('{')
    if re.search(r'msg\.sender\s*==|_msgSender|onlyOwner|require|if\s*\(|modifier',B): return None
    if re.search(r'\bwhen\w+|\bonly(?!Owner\b)\w+|\binternal\b|\bprivate\b',H): return None
    if c=='C8' and not re.search(r'\.(transfer|call)\b',B): return None
    return True
for c in NAME:
    n=0;tot=0;tv=ts=0
    for (cc,cl,cn,ad,nm,raw,m,fn) in Q:
        if cc!=c: continue
        if n<30:
            tot+=1
            try: e=build(c,raw,nm,m,fn)
            except Exception as x: e='page error'
            if isinstance(e,str): sk[c][e]+=1;continue
            n+=1;i='rk_%s_%02d'%(c,n);A.append(dict(id=i,**{'class':NAME[c]},**e));K.append(dict(id=i,pattern=c,cluster=cl,canon_sha256=cn,addr=ad,function=m,contract=nm,modifier=fn.strip().startswith('modifier')))
        elif tr(c,raw,fn) and (tv<3 or ts<3):
            v=tv<=ts and tv<3;f2=re.sub(r'\bonlyOwner\b\s*(\(\s*\))?','',fn,count=1) if v else fn;r2=raw.replace(fn,f2)
            try: e=build(c,r2,nm,m,f2)
            except Exception: continue
            if isinstance(e,str): continue
            if v and c=='C2' and not re.search(r'\w+\s*\([^)]*address\s+(\w+)[\s\S]*\b\1\.delegatecall',f2): continue
            D.append(dict(id='kt_%s_%s%d'%(c,'v' if v else 's',tv if v else ts),**{'class':NAME[c]},**e,truth='VULN' if v else 'SAFE'))
            if v: tv+=1
            else: ts+=1
    print(c,'kept',n,'of',tot,'clusters read',dict(sk[c]),'traps',tv,ts,'mean chars',sum(len(a['context']) for a in A if a['class']==NAME[c])//max(n,1))

G={'C2':re.compile(r'function\s+\w+\s*\([^)]*\baddress\s+(?:payable\s+)?(\w+)[^)]*\)[^{;]*\bonlyOwner\b[^{;]*\{[^{}]*\b\1\.delegatecall\s*\([^{}]*\}'),
   'C8':re.compile(r'function\s+\w+\s*\([^)]*\baddress\s+(?:payable\s+)?(\w+)[^)]*\)[^{;]*\bonlyOwner\b[^{;]*\{[^{}]*(?:\b\1\.transfer\s*\(|\.transfer\s*\(\s*\1\s*,)[^{}]*\}')}
seenf=set();cnt=collections.Counter()
for (cc,cl,cn,ad,nm,raw,m0,fn0) in Q[::-1]:
    fl=C.blank(raw)
    for c in G:
        if cnt[c]>=6: continue
        for z in G[c].finditer(fl):
            fn=raw[z.start():z.end()];m=re.match(r'function\s+(\w+)',fn)[1];h=canon(re.sub(r'\w+\s*\(','(',fn,count=1))
            H,_,B=C.blank(fn).partition('{')
            if h in seenf or raw.count(fn)!=1 or re.search(r'msg\.sender|_msgSender|onlyOwner|\bif\b',B) or re.search(r'\bwhen\w+|\bonly(?!Owner\b)\w+|\binternal\b|\bprivate\b',H): continue
            v=cnt[c]%2==0;f2=re.sub(r'\bonlyOwner\b\s*(\(\s*\))?','',fn,count=1) if v else fn
            try: e=build(c,raw.replace(fn,f2),nm,m,f2)
            except Exception: continue
            if isinstance(e,str): continue
            seenf.add(h);D.append(dict(id='kt_%s_%s%d'%(c,'v' if v else 's',cnt[c]//2),**{'class':NAME[c]},**e,truth='VULN' if v else 'SAFE'));cnt[c]+=1;break
wr=lambda f,R:open(W+'rk/'+f,'w').write(''.join(json.dumps(x)+'\n' for x in R))
wr('alerts.jsonl',A);wr('decoys.jsonl',D);wr('sample_key.jsonl',K);json.dump({c:dict(v) for c,v in sk.items()},open(W+'rk/skipped.json','w'))
for d in D: print(d['id'],re.sub(r'\s+',' ',d['code'])[:260])

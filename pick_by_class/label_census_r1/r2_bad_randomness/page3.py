"""Attempt 3 pages: context_page.py plus what it leaves out: the functions that READ what the judged function or its callers store, and who WRITES what those
callers read. gate3() skips, before any grader sees it, a candidate whose answer lies in another contract."""
exec(open('/home/user/w/pchk.py').read())
VALUE=re.compile(r'\b_?(?:safe)?mint\w*\s*\(|\btransfer(?:From)?\s*\(|\.send\s*\(|\bsafeTransfer\w*\s*\(|\.call\s*(?:\{|\.value)|_burn\w*\s*\(|sendValue\s*\(',re.I)
ROLE=re.compile(r'owner|admin|dev|operator|govern|manager|keeper|deployer|creator|team|auth|ceo|cfo|coo|boss|master|controller',re.I)
def model(raw,c):
    U=CP.units(flat(raw));line=[]
    def go(n):
        if n in U and n not in line: line.append(n);[go(b) for b in reversed(U[n]['bases'])]
    go(c);F=[];V=[]
    for n in line:
        for a,b in U[n]['mem']:
            h=CP.HEAD.match(a)
            if h:
                if '{' in a: F.append(dict(n=h[2] or h[1],k='constructor' if h[1]=='function' and h[2]==n else h[1],m=a,t=b))
            elif not re.match(r'(struct|enum|event|error|using)\b',a):
                left=re.split(r'(?<![=<>!])=(?!=|>)',a.rstrip(';'))[0];nm=CP.ID.findall(re.sub(r'mapping\s*\(.*\)','',left,flags=re.S))
                if nm: V.append((nm[-1],a,b))
    return U,line,F,V
def near(raw,c,name,fn):
    U,line,F,V=model(raw,c);sq=CP.squeeze(fn);me=next((f for f in F if CP.squeeze(f['t'])==sq),None)
    if not me: return None
    chain=[me];q=[me]
    while q:
        g=q.pop(0)
        if not re.search(r'\b(internal|private)\b',g['m'].split('{')[0]) and g is not me: continue
        for f in F:
            if f not in chain and f['k'] not in('constructor','modifier') and re.search(r'\b%s\s*\('%re.escape(g['n']),f['m'].partition('{')[2]): chain.append(f);q.append(f)
    return U,line,F,V,me,chain
SKIPTOK=lambda n:CP.TOKEN.fullmatch(n) or n in('_mint','_burn','_transfer','_beforeTokenTransfer','_afterTokenTransfer','balanceOf','ownerOf','_exists','supportsInterface')
def ext(raw,c,name,fn,p):
    N=near(raw,c,name,fn)
    if not N: return None
    U,line,F,V,me,chain=N
    wr=[v for v in V if any(CP.writes(f['m'].partition('{')[2],v[0]) for f in chain)]
    rdv=[v for v in V if any(re.search(r'\b%s\b'%re.escape(v[0]),f['m']) for f in chain)]
    std={'_balances','_owners','_tokenApprovals','_operatorApprovals','_allowances','_allowed','balances','allowed','_totalSupply','totalSupply','_status','_owner','_ownedTokens','_allTokens','_tokenOwners','_holderTokens'}
    page=CP.squeeze(p['context']+p['code']);new=lambda L:[f for f in L if CP.squeeze(f['t']) not in page]
    readers=[f for f in F if f not in chain and f['k'] not in('constructor','modifier') and not SKIPTOK(f['n']) and any(v[0] not in std and re.search(r'\b%s\b'%re.escape(v[0]),f['m']) for v in wr)]
    writers=[f for f in F if f not in chain and f['k']!='constructor' and not SKIPTOK(f['n']) and any(v[0] not in std and CP.writes(f['m'].partition('{')[2],v[0]) for v in rdv)]
    mods=[g for g in F if g['k']=='modifier' and any(re.search(r'\b%s\b'%re.escape(g['n']),f['m'].split('{')[0]) for f in chain+readers+writers)]
    txt=lambda L:'\n'.join(dict.fromkeys(CP.clean(f['t']) for f in new(L))) or '// (none beyond those shown)'
    sv='\n'.join(dict.fromkeys(CP.clean(v[2]) for v in wr+rdv if CP.squeeze(v[2]) not in page)) or '// (none beyond those shown)'
    add='// further state of the callers\n%s\n// functions that read what the function or its callers store\n%s\n// functions that write what the callers read\n%s\n// their modifiers\n%s\n'%(sv,txt(readers),txt([w for w in writers if w not in readers]),txt(mods))
    i=p['context'].rindex('\n```\nThe function to judge:');ctx=p['context'][:i]+'\n'+add.rstrip('\n')+p['context'][i:]
    return dict(p,context=ctx,readers=len(readers),wr=[v[0] for v in wr])
def guards(f,F):
    H,_,B=f['m'].partition('{');t=B+' '+' '.join(g['m'] for g in F if g['k']=='modifier' and re.search(r'\b%s\b'%re.escape(g['n']),H))
    S=r'(?:msg\.sender|_msgSender\(\))';A=r'((?:address\s*\(\s*)?[A-Za-z_][\w.]*)\s*\)?(?![\w(\[.])'
    return re.findall(S+r'\s*==\s*'+A,t)+re.findall(r'(?<![\w.\])])'+A+r'\s*==\s*'+S,t)
def gate3(raw,c,name,fn):
    N=near(raw,c,name,fn)
    if not N: return 'function not in the deployed contract'
    U,line,F,V,me,chain=N
    ent=[f for f in chain if f['k']=='function' and not re.search(r'\b(internal|private|view|pure|constant)\b',f['m'].split('{')[0])]
    if ent:
        g=[[x for x in guards(f,F) if not ROLE.search(x) and 'tx.origin' not in x] for f in ent]
        state={v[0] for v in V}
        if all(any(re.sub(r'address\s*\(\s*','',x).split('.')[0] in state for x in L) for L in g): return 'only another contract can start it'
    wr=[v[0] for v in V if CP.writes(me['m'].partition('{')[2],v[0])]
    view=re.search(r'\b(view|pure|constant)\b',me['m'].split('{')[0])
    if not view and wr and not any(VALUE.search(f['m'].partition('{')[2]) for f in chain):
        rd=[f for f in F if f not in chain and f['k'] not in('constructor','modifier') and any(re.search(r'\b%s\b'%re.escape(w),f['m'].partition('{')[2]) for w in wr)]
        if not any(VALUE.search(f['m']) or len(f['m'])>200 for f in rd): return 'result stored, no use in this contract'
    return ''

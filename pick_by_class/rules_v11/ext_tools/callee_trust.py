"""Root cause from reading the Reentrancy tier's FPs: the rules see the CEI STRUCTURE but have no model
of WHO CONTROLS THE CALLEE. Classify every function a Reentrancy rule fires on by the most dangerous
external call in its body, and see whether that class separates TP from FP on three benchmarks.

  untrusted   value/low-level call or arbitrary call to msg.sender, to a parameter, or to an address
              cast from a parameter - the caller chooses the code that runs
  configured  a call on a state-variable receiver (pool.lpToken, collateralCurrency, token): trusted by
              configuration; dangerous only if that token has hooks
  inert       cannot re-enter: tx.origin, .transfer / .send (2300 gas), call{gas: <= 5000}
  none        no external call in the body (the call is in a callee)
"""
import sys, os, re, json, gzip, collections
CALLER = r'(?:msg\s*\.\s*sender|_msgSender\s*\(\s*\))'
def params(body):
    m=re.search(r'\bfunction\b[^(]*\(([^)]*)\)',body)
    out=set()
    if m:
        for p in m.group(1).split(','):
            t=re.findall(r'[A-Za-z_]\w*',p)
            if t: out.add(t[-1])
    return out
INERT = re.compile(r'\btx\s*\.\s*origin\s*\.\s*(?:transfer|send|call)|\.\s*(?:transfer|send)\s*\(\s*[^,()]*\)|'
                   r'\.\s*call\s*\{[^}]*\bgas\s*:\s*(\d+)')
LOWCALL = re.compile(r'([A-Za-z_][\w\.\[\]()]*?)\s*\.\s*call(?:\s*\{[^}]*\}|\s*\.\s*value\s*\([^)]*\))*\s*\(')
TYPED = re.compile(r'\b([A-Z]\w*)\s*\(\s*([A-Za-z_]\w*)\s*\)\s*\.\s*\w+\s*\(|(?<![\w.])([a-z_]\w*(?:\.\w+)*)\s*\.\s*(?:safeTransfer\w*|transfer\w*|deposit|withdraw|swap\w*|mint|burn|call\w*|\w+)\s*\(')
def klass(body):
    ps=params(body)
    best='none'
    for m in LOWCALL.finditer(body):
        recv=m.group(1).strip()
        g=re.search(r'gas\s*:\s*(\d+)', body[m.start():m.end()+40])
        if re.match(r'tx\s*\.\s*origin',recv) or (g and int(g.group(1))<=5000):
            best = best if best in ('untrusted','configured') else 'inert'; continue
        base=re.split(r'[.\[(]',recv)[0]
        if re.fullmatch(CALLER,recv) or base in ps or re.search(r'payable\s*\(\s*(?:'+CALLER+'|'+'|'.join(map(re.escape,ps or {'__none__'}))+r')\s*\)',recv):
            return 'untrusted'
        best='configured' if best!='untrusted' else best
    for m in TYPED.finditer(body):
        cast_arg=m.group(2); recv=m.group(3) or ''
        if cast_arg and cast_arg in ps: return 'untrusted'
        if recv:
            base=recv.split('.')[0]
            if base in ps: return 'untrusted'
            if base in ('msg','tx','abi','super','this','SafeMath','Math','Address','SafeERC20'): continue
            if best=='none': best='configured'
        elif cast_arg and best=='none': best='configured'
    if best=='none' and INERT.search(body): best='inert'
    return best
CORP={'DAppSCAN':('v22_dappscan/ext_lf_spec.jsonl.gz','/home/user/inpluslab/dappscan'),
      'Salzano':('v22_salzano/ext_lf_spec.jsonl.gz','/home/user/fsalzano/salzano'),
      'SmartBugs':('v22_smartbugs/ext_lf_spec.jsonl.gz','/home/user/smartbugs/smartbugs-curated')}
print('Reentrancy rule firings, by callee class:  TP / FP  (precision)')
for name,(lf,base) in CORP.items():
    t=collections.Counter(); src={}
    for ln in gzip.open(lf,'rt'):
        r=json.loads(ln)
        if not any(f.startswith('Reentrancy/') for f in r['fired']): continue
        p=r['path']
        if p not in src:
            try: src[p]=open(os.path.join(base,p),encoding='utf-8',errors='replace').read().split('\n')
            except Exception: src[p]=None
        if not src[p]: continue
        a,b=r['span']; k=klass('\n'.join(src[p][a-1:b]))
        g='TP' if 'Reentrancy' in (r.get('gold') or []) else 'FP'
        t[(k,g)]+=1; t[g]+=1
    cells=[]
    for k in ('untrusted','configured','inert','none'):
        tp,fp=t[(k,'TP')],t[(k,'FP')]
        cells.append('%-10s %3d/%-5d (%.3f)'%(k,tp,fp,tp/max(tp+fp,1)))
    print('%-10s all %3d/%-5d (%.3f) | '%(name,t['TP'],t['FP'],t['TP']/max(t['TP']+t['FP'],1))+' | '.join(cells))

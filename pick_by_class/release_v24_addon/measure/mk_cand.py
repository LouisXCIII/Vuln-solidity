import json,glob,re,collections
J=lambda f:[json.loads(l) for l in open(f)]
P=json.load(open('/home/user/b/prot.json'))['addr']; F={tuple(x) for x in json.load(open('/home/user/b/pool.json'))['files']}
SEEN=('CONFIRMED','SEEN','SEEN_ROLE','KEPT','STALE'); O=[]; n=collections.Counter()
for r in J('/home/user/b/graded.jsonl'):
    if r['verdict'] not in('VULN','SAFE') or (r['chain'],r['path']) not in F: n['skip']+=1; continue
    e=str(r['evm']); seen=e in SEEN or e.startswith('["STALE"')
    if r['verdict']=='VULN': tier='P1' if seen and r['blind'] else 'P2'
    else: tier='N1' if r['blind'] else 'N1C'
    note=''
    if r['cls']=='TOD' and re.search(r'ZERO|SLIP',r['pid']): note='T1'
    O.append(dict(cls=r['cls'],label=int(r['verdict']=='VULN'),tier=tier,shape=r['pid'],chain=r['chain'],path=r['path'],contract=r['contract'],function=r['function'] or '',body=r.get('body'),line=r.get('line'),evidence='%s; grading: %s'%('run: '+e[:60],'two blind AI graders' if r['blind'] else 'one AI reader, not blind'),origin=r['src'],depends_on=note))
for f in sorted(glob.glob('/home/user/b/gen/*_*.jsonl')):
    for r in J(f):
        O.append(dict(cls=r['cls'],label=0,tier='N2',shape=r['pid'],chain=r['chain'],path=r['path'],contract=r['contract'],function=r['function'] or '',body=r['body'],line=None,evidence=r.get('evm') or r.get('why'),origin='gen',depends_on='T1' if r['cls']=='TOD' else ''))
SL={}; TD=[]
import os
for f in('sl_r0','sl_d2'):
    if not os.path.exists('/home/user/b/%s.jsonl'%f): continue
    for l in open('/home/user/b/%s.jsonl'%f):
        if not l.endswith('\n'): break
        r=json.loads(l)
        if 'class' not in r: continue
        c,p=r['path'][len('/home/user/b/src/'):].split('/',1); k=(c,p,r['contract'],r['function'],r['class']); SL.setdefault(k,[]).append(r['label'])
        if f=='sl_d2' and r['class']=='TOD' and r['label'] and r['function']!='approve': TD.append(k)
# Reentrancy rows of the labeller that passed its blind test (PR 18, 61afc0b). Only functions that hold the same kind of place as the
# positives: a hook or a value call. The TOD rows of the labeller failed their test and are not used.
PF=collections.defaultdict(list); HOOK=re.compile(r'_safeMint\s*\(|\.call\s*(?:\{\s*value|\.\s*value|\(\s*\{)|sendValue\s*\(|safeTransferETH\s*\(')
for l in open('/home/user/b/pf.jsonl'):
    r=json.loads(l)
    if 'class' in r: PF[r['path'],r['where'],r['function'],r['fsrc'],r['class']].append(r)
for (path,w,fn,_,cls),rs in sorted(PF.items()):
    c,p=path[len('/home/user/b/src/'):].split('/',1); r=rs[0]; code=re.sub(r'//[^\n]*|/\*[\s\S]*?\*/',' ',r['code'])
    if not fn or (c,p) not in F and c!='eth' or any(x['label']!='SAFE' for x in rs): continue
    if cls=='Reentrancy' and (not HOOK.search(code) or re.fullmatch(r'_?(?:safe)?(?:Mint|TransferFrom|TransferETH|Transfer)|sendValue|functionCall\w*|_\w*',fn)): continue
    # positives are open to anybody; owner-only withdrawals would teach that `onlyOwner` means safe from re-entry
    if cls=='Reentrancy' and (re.search(r'\b(?:only[A-Z]\w*|auth\w*|requiresAuth)\b',code.split('{')[0]) or re.search(r'(?:msg\.sender|_msgSender\(\))\s*==\s*(?:owner|\w*[wW]allet|\w*[aA]dmin|\w*[dD]ev)|(?:owner|[aA]dmin)\w*(?:\(\))?\s*==\s*(?:msg\.sender|_msgSender)|_check(?:Owner|Role)',code)): n['reentrancy: owner only']+=1; continue
    if cls=='IntegerOU': continue                             # tried: 24 short setters, size alone then told the label (AUC 0.81)
    O.append(dict(cls=cls,label=0,tier='S1',shape='PROOF_'+'+'.join(r['why']).replace(' ','_'),chain=c,path=p,contract=r['contract'],function=fn,body=r['code'],line=None,evidence='safe_labeler_v1 61afc0b, every place proven: '+', '.join(r['why']),origin='safe_labeler_v1',depends_on=''))
rule={}
for l in open('/home/user/b/ur/rule.jsonl'):
    p,r,w=json.loads(l)
    if r is not None: rule[p]={(x['contract'],x['function']) for x in r if ('CALL' in x['pid'] or 'SUCCESS' in x['pid'])},{(x['contract'],x['function']) for x in r if 'ERC20' in x['pid']},{(x['contract'],x['function']) for x in r}
for r in json.load(open('/home/user/b/ur_cand.json')):
    if r['path'] not in rule: n['ur no rule result']+=1; continue
    if not r['y']:
        z=SL.get(('eth',r['path'],r['contract'],r['function'],r['cls']))
        if not z or not all(z): n['ur neg: labeller silent']+=1; continue
    c,e,a=rule[r['path']]; k=(r['contract'],r['function'])
    if r['y'] and k not in (e if r['cls']=='UnusedReturn' else c): n['ur pos dropped by last rule']+=1; continue
    if not r['y'] and k in a: n['ur neg now alerts']+=1; continue
    O.append(dict(cls=r['cls'],label=r['y'],tier='R1' if r['y'] else 'R0',shape='UR_'+('IGNORED' if r['y'] else 'HANDLED'),chain='eth',path=r['path'],contract=r['contract'],function=r['function'],body=None,line=r['line'],evidence='run twice (call succeeds / returns false): '+('nothing changes' if r['y'] else 'the failure is acted on; safe_labeler_v1 2c0a625 says SAFE too')+('; no grader' if r['y'] else '; labeller 100/100 by two blind AI graders on other files'),origin='exec_check_v1 '+r['run'],depends_on='',fn=r['fn']))
# after the blind check: loops and narrow integers are where the z3 generator was wrong; any row that a grader contradicted leaves, on both sides
W=re.compile(r'\b(?:for|while)\b|\buint(?:8|16|24|32|40|48|64|80|96|112|128)\b')
bad=set()
for r in json.load(open('/home/user/b/kit/res.json')):
    if any(v[0]==('VULN' if r['truth'] in(None,'SAFE') else 'SAFE') for v in(r['opus'],r['sonnet'])): bad.add((r['cls'],r['file'],r['func']))
q=len(O); O=[o for o in O if not(o['shape']=='NEG_Z3_NO_WRAP' and W.search(o['body']))]; n['z3 loop or narrow integer']=q-len(O)
q=len(O); O=[o for o in O if (o['cls'],'sanctuary_%s/%s'%(o['chain'],o['path']),o['function']) not in bad]; n['contradicted by a grader']=q-len(O); print('contradicted',len(bad))
print(n,collections.Counter((o['cls'],o['tier']) for o in O),len(O))
with open('/home/user/b/candidates.jsonl','w') as f: f.writelines(json.dumps(o)+'\n' for o in O)

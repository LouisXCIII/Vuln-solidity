exec(open('/home/user/w/pchk.py').read())
exec('def guard'+open(W+'r2.py').read().split('def guard')[1].split('for i,(a,raw')[0].replace("GUARD+raw","GD()+raw"))
def GD(): return ' require(msg.sender == address(%s)%s); '%(gaddr,gmsg)
D=[json.loads(l) for l in open(OUT+'decoys.jsonl')]
DROP={'kv_05ea5336c7','kv_17b19c70bf','kv_21c8e4abf7','kv_93f5813b47','kg_6eb57d7147','kg_0b3a8c7703','kg_2a37cd1e28'}
D=[d for d in D if d['id'] not in DROP]
J=[json.loads(l) for l in open('/home/user/w/prove/new.jsonl')];PR={}
for l in open('/home/user/w/prove/n1.out'): r=json.loads(l);PR[r['id']]=r
log=collections.Counter();n=0;used=set();last=0
for q,j in enumerate(J):
    if n==11: break
    r=PR.get(j['id'])
    if not r or r['res']!='PROVEN': log[r['res'][:25] if r else 'not run yet']+=1;continue
    en=[b for u in CP.units(flat(j['src'])).values() for a,b in u['mem'] if re.match(r'function\s+%s\b'%re.escape(r['entry']),a) and '{' in a]
    if any(wr2.AUTH.search(b) or re.search(r'==\s*_?owner\b',b) for b in en+[j['orig']]): log['entry with a role check']+=1;continue
    p=pg(j['src'],j['name'],j['orig'],j['contract'])
    if p['missing']: log['incomplete']+=1;continue
    w=P(j['src'],j['contract'],j['orig'],j['name'],p)
    if w or not re.search(r'function\s+%s\b'%re.escape(r['entry']),p['code']+p['context']): log[w or 'proven entry not on page']+=1;continue
    n+=1;last=q;used.add(j['id']);D.append(dict(id=j['id'],**{'class':'BadRandomness'},code=p['code'],context=p['context'],truth='VULN',source='run: call %s by a stranger, outcome follows the block, pinned version does not'%r['entry']))
print('new vuln',n,log,'last job',last)
n=0;rnd=random.Random(20261228)
for j in J[::-1]:
    if n==3: break
    if j['id'] in used: continue
    gaddr=rnd.choice(['0x5B38Da6a701c568545dCfcB03FcB875f56beddC4','0xAb8483F64d9C6d1EcF9b849Ae677dD3315835cb2']);gmsg=rnd.choice(['',', "not operator"'])
    g=guard(j['src']);cs=[t for c,m,t in src_fn(g) if m==j['name']]
    if len(cs)!=1: continue
    p=pg(g,j['name'],cs[0],j['contract'])
    if p['missing'] or P(g,j['contract'],cs[0],j['name'],p) or 'require(msg.sender == address(0x' not in p['code']+p['context']: continue
    n+=1;used.add(j['id']);D.append(dict(id='kg_'+j['id'][3:],**{'class':'BadRandomness'},code=p['code'],context=p['context'],truth='SAFE',source='by construction: only one fixed address can call any state-changing function'))
print(collections.Counter((d['class'],d['truth']) for d in D))
os.makedirs(W+'r2b',exist_ok=True);open(W+'r2b/decoys.jsonl','w').write(''.join(json.dumps(d)+'\n' for d in D))
fs={j['id'][3:]:j['orig'] for j in J};json.dump([fs[d['id'][3:]] for d in D if d['id'][3:] in fs],open(W+'r2b/newfn.json','w'))

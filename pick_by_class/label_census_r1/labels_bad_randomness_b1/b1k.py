exec(open('/home/user/w/page3.py').read())
exec('def guard'+open(W+'r2.py').read().split('def guard')[1].split('for i,(a,raw')[0].replace("GUARD+raw","GD()+raw"))
def GD(): return ' require(msg.sender == address(%s)%s); '%(gaddr,gmsg)
D=[json.loads(l) for l in open(W+'r2c/decoys.jsonl')];used={d['id'][3:] for f in('r2','r2b','r2c') for d in map(json.loads,open(W+f+'/decoys.jsonl'))}|{'0f324b2bc7'}
J=[json.loads(l) for l in open(W+'prove/new.jsonl')];PR={}
for f in('n1.out','n2.out'):
    for l in open(W+'prove/'+f): r=json.loads(l);PR[r['id']]=r
log=collections.Counter();n=0;fns=[]
def fin(raw,j,fn,p):
    c=deployed(raw,j['contract'],fn);w=P(raw,j['contract'],fn,j['name'],p)
    if w: return w
    e=ext(raw,c,j['name'],fn,p)
    return e if e and len(e['context'])<=60000 else 'ext or too long'
for j in J:
    if n==14: break
    r=PR.get(j['id'])
    if j['id'][3:] in used or not r or r['res']!='PROVEN': continue
    en=[b for u in CP.units(flat(j['src'])).values() for a,b in u['mem'] if re.match(r'function\s+%s\b'%re.escape(r['entry']),a) and '{' in a]
    if any(wr2.AUTH.search(b) or re.search(r'==\s*_?owner\b',b) for b in en+[j['orig']]): log['role check']+=1;continue
    p=pg(j['src'],j['name'],j['orig'],j['contract'])
    if p['missing']: log['incomplete']+=1;continue
    e=fin(j['src'],j,j['orig'],p)
    if isinstance(e,str) or not re.search(r'function\s+%s\b'%re.escape(r['entry']),e['code']+e['context']): log[e if isinstance(e,str) else 'entry not on page']+=1;continue
    if gate3(j['src'],deployed(j['src'],j['contract'],j['orig']),j['name'],j['orig']).startswith('only'): log['gate']+=1;continue
    n+=1;used.add(j['id'][3:]);fns.append(j['orig']);D.append(dict(id=j['id'],**{'class':'BadRandomness'},code=e['code'],context=e['context'],truth='VULN',source='run: call %s by a stranger, outcome follows the block, pinned version does not'%r['entry']))
print('vuln',n,log);n=0;rnd=random.Random(20261231)
for j in J[::-1]:
    if n==14: break
    if j['id'][3:] in used: continue
    gaddr=rnd.choice(['0x5B38Da6a701c568545dCfcB03FcB875f56beddC4','0xAb8483F64d9C6d1EcF9b849Ae677dD3315835cb2','0x4B20993Bc481177ec7E8f571ceCaE8A9e22C02db']);gmsg=rnd.choice(['',', "not operator"',', "forbidden"'])
    g=guard(j['src']);cs=[t for c,m,t in src_fn(g) if m==j['name']]
    if len(cs)!=1: continue
    p=pg(g,j['name'],cs[0],j['contract'])
    if p['missing']: continue
    e=fin(g,j,cs[0],p)
    if isinstance(e,str) or 'require(msg.sender == address(0x' not in e['code']+e['context']: continue
    n+=1;used.add(j['id'][3:]);fns.append(j['orig']);D.append(dict(id='kg_'+j['id'][3:],**{'class':'BadRandomness'},code=e['code'],context=e['context'],truth='SAFE',source='by construction: only one fixed address can call any state-changing function'))
print(len(D),collections.Counter((d['class'],d['truth']) for d in D))
open(W+'r2d/decoys.jsonl','w').write(''.join(json.dumps(d)+'\n' for d in D));json.dump(fns,open(W+'r2d/newfn.json','w'))

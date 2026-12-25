exec(open('/home/user/w/page3.py').read().replace("    view=re.search(r'\\b(view|pure|constant)\\b',me['m'].split('{')[0])\n",'    return ""\n'))
exec('def guard'+open(W+'r2.py').read().split('def guard')[1].split('for i,(a,raw')[0].replace("GUARD+raw","GD()+raw"))
def GD(): return ' require(msg.sender == address(%s)%s); '%(gaddr,gmsg)
D=[json.loads(l) for l in open(W+'r2b/decoys.jsonl')]
J={}
for f in('old','new'):
    for l in open('/home/user/w/prove/%s.jsonl'%f): j=json.loads(l);J[j['id']]=(j['src'],j['contract'],j['orig'],j['name'])
C0=[json.loads(l) for l in gzip.open('/mnt/project-files/label_candidates_v1/ngau_nhien_yeu_ung_vien.jsonl.gz','rt')]
T,out=pickle.load(open(W+'g1.pkl','rb'));pool={r[2][:10]:r for r in pickle.load(open(W+'poolkr.pkl','rb'))}
O=[];log=[]
for d in D:
    if d['class']!='BadRandomness': O.append(d);continue
    i=d['id'];cand=[]
    if i[:2] in('kv','kx'): cand=[J[i]]
    elif i[:2]=='kr':
        r=pool.get(i[3:]);cand=[(r[5],r[4],r[7],r[6])] if r else []
    else:
        m=re.search(r'require\(msg\.sender == address\((0x\w+)\)((?:, "[^"]*")?)\)',d['context']+d['code']);gaddr,gmsg=m[1],m[2]
        for r in C0:
            if not r['file'].startswith(i[3:]): continue
            nm=wr2.nm(r['function']) or '';g=guard(wr2.load(S+r['file']));cs=[t for c,mm,t in src_fn(g) if mm==nm]
            if len(cs)==1: cand.append((g,os.path.splitext(r['file'])[0][41:],cs[0],nm))
    ok=None;why='not rebuilt'
    for raw,ct,fn,nm in cand:
        p=pg(raw,nm,fn,ct)
        if p['missing'] or CP.squeeze(p['code'])!=CP.squeeze(d['code']): continue
        c=deployed(raw,ct,fn);why=P(raw,ct,fn,nm,p) or ('' if i[:2]=='kg' else gate3(raw,c,nm,fn))
        if why: continue
        e=ext(raw,c,nm,fn,p)
        if not e: why='ext';continue
        if len(e['context'])>60000: why='too long';continue
        if i[:2]=='kr' and e['readers']: why='read elsewhere';continue
        ok=e;break
    if ok: O.append(dict(d,context=ok['context']))
    else: log.append((i,why))
print(log,collections.Counter((d['class'],d['truth']) for d in O),max(len(d['context']) for d in O),sum(len(d['context']) for d in O))
os.makedirs(W+'r2c',exist_ok=True);open(W+'r2c/decoys.jsonl','w').write(''.join(json.dumps(d)+'\n' for d in O))

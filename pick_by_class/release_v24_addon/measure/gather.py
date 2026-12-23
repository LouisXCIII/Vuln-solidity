"""All graded alerts of PRs 21, 24, 25, 26, 28 in one schema -> /home/user/b/graded.jsonl"""
import json,re,collections
W='/home/user/w/'; P='/mnt/project-files/'
J=lambda f:[json.loads(l) for l in open(f)]
out=[]
def add(**k): out.append(k)
def both(a,b): return 'VULN' if a==b=='VULN' else 'SAFE' if a==b=='SAFE' else 'SPLIT'
T=W+'aznvkz/pick_by_class/rules_v14/'; dev={(r['set'],r['id']):r['v'] for r in J(W+'nyswb3/pick_by_class/alert_filter_v1/RESULT_development.jsonl')}
bsc=set(); 
for rnd,f in (('tr_fresh_','fresh'),('tr_round2','round2'),('tr_round3','round3'),('tr_round4','round4')):
    for r in J(T+f'RESULT_{f}_2026-12-22.jsonl'):
        if 'rounds' in r:
            vs=r['rounds'][-1]['verdicts']; v=both(vs.get('opus'),vs.get('sonnet')); vals={'gain':None}
        else:
            g=r['v']; v=both(*(g.get(m,{}).get('verdict') if g.get(m) else None for m in ('opus','sonnet')))
        p=r['path']; ch='eth'
        m=re.match(r'r[34]([epb])_(..)/(.*)$',p)
        if m: ch={'e':'eth','p':'polygon','b':'bsc'}[m[1]]; p=p.split('_',1)[1]
        elif p.startswith('bsc_'): ch='bsc'; p=p[4:]
        if r['cls']=='Timestamp': evm=dev.get((rnd,r['id']))
        else: evm=(r.get('evm') or (r.get('exec') or [None])[0]) if f in('fresh','round2') else None
        if isinstance(evm,(list,dict)): evm=json.dumps(evm)
        gain=None
        if 'v' in r: gain='/'.join(str((r['v'].get(m) or {}).get('gain')) for m in('opus','sonnet'))
        add(src='PR21 '+f,id=r['id'],cls=r['cls'],pid=r['pid'],chain=ch,path=p,contract=r['contract'],function=r['function'],line=None,md5=r.get('fn_md5'),verdict=v,evm=evm,blind=True,gain=gain)
C=W+'3qqp3n/pick_by_class/rules_v14_ctu_ac/'
for n in '12':
    for i,r in enumerate(J(C+f'RESULT_sample{n}_2026-12-22.jsonl')):
        add(src='PR24 sample'+n,id=str(i),cls=('CallToUnknown' if r['pid'][:3]=='CTU' else 'AccessControl'),pid=r['pid'],chain='eth',path=r['file'],contract=r['contract'],function=r['function'],line=r['line'],verdict={'RIGHT':'VULN','WRONG':'SAFE'}.get(r['claude'],'SPLIT'),evm=r['evm'],blind=False)
FS={'sample3':'fresh3_exec.jsonl','sample4':'kit_mau4/key/fresh4_exec.jsonl','round7':'work/r7_rows.jsonl','round8':'work/r8_rows.jsonl','round9':'work/r9_rows.jsonl','round10':'work/r10_rows.jsonl'}
for n,f in FS.items():
    g=collections.defaultdict(list)
    for r in J(P+'ctu_ac_v14/'+f): g[re.search(r'/([0-9a-fA-F]{40})_',r['path'])[1].lower(),r['pid'],r['contract'],r['function']].append(r)
    R=J(C+f'RESULT_{n}_2026-12-2{"2" if n[0]=="s" else "3"}.jsonl')
    for i,r in enumerate(R):
        a=(r.get('address') or re.search(r'/([0-9a-fA-F]{40})_',r['file'])[1]).lower(); c=g[a,r['pid'],r['contract'],r['function']]
        c=[x for x in c if x['line']==r['line']] or c
        m=re.match(r'/tmp/w/src/(\w+)/contracts/mainnet/(.*)$',c[0]['path'])
        add(src='PR24 '+n,id=str(i),cls=('CallToUnknown' if r['pid'][:3]=='CTU' else 'AccessControl'),pid=r['pid'],chain=m[1],path=m[2],contract=r['contract'],function=r['function'],line=c[0]['fn_line'],body=c[0]['src'],verdict=both(r['opus'],r['sonnet']),claude=r.get('mine'),evm=r.get('exec') or r.get('evm'),blind=True)
for r in J(W+'c63p3w/pick_by_class/rules_v15_tod/RESULT_alerts.jsonl'):
    v=both(r['v']['opus']['verdict'],r['v']['sonnet']['verdict'])
    add(src='PR25',id=r['id'],cls='TOD',pid='TOD_V15_'+r['shape'],chain='eth',path=r['path'],contract=r['contract'],function=r['function'],entry=r['entry'],line=r['line'],verdict=v,evm=dev.get(('tod',r['id'])),blind=True)
for n,s in(('1','id1'),('2','id2')):
    for r in J(W+f'ebu8y4/pick_by_class/rules_v14_int_dos/RESULT_round{n}.jsonl'):
        add(src='PR26 round'+n,id=r['id'],cls=r['cls'],pid=r['pid'],chain='eth',path=r['path'],contract=r['contract'],function=r['function'],line=r['line'],verdict=both(r['opus'][0],r['sonnet'][0]),evm=r['evm'] or dev.get((s,r['id'])),blind=True)
F={}
for r in J(P+'alert_filter_v1/filt.jsonl'): F.setdefault((re.sub('.*/mainnet/','',r['p']),r['pid'],r['contract'],r['function'],r['line']),r)
for i,r in enumerate(J(W+'nyswb3/pick_by_class/alert_filter_v1/RESULT_fresh_2026-12-23.jsonl')):
    x=F.get((r['path'],r['pid'],r['contract'],r['function'],r['line']))
    cls={'ACC':'AccessControl','CTU':'CallToUnknown','TIM':'Timestamp'}.get(r['pid'][:3],'TOD')
    add(src='PR28 fresh',id=str(r['order']),cls=cls,pid=r['pid'] if cls!='TOD' or r['pid'].startswith('TOD') else 'TOD_V15_'+r['pid'],chain='polygon',path=r['path'],contract=r['contract'],function=r['function'],line=r['line'],body=x and x['src'],verdict=both(r['opus'][0],r['sonnet'][0]) if r.get('opus') else 'UNGRADED',evm='KEPT' if r['keep'] else 'DROPPED '+str(r['why'])[:40],blind=True)
open('/home/user/b/graded.jsonl','w').write(''.join(json.dumps(x)+'\n' for x in out))
print(len(out)); c=collections.Counter((x['cls'],x['verdict']) for x in out)
for k in sorted(c): print(k,c[k])
print(collections.Counter((x['cls'],str(x['evm'])[:16]) for x in out if x['verdict']=='VULN').most_common(60))
print(collections.Counter(x['src'] for x in out if x['cls']=='TOD' and x['chain']=='polygon' and not x.get('body')))

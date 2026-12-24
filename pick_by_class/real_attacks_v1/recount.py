"""Join the labels of both batches with the alerts of rerun.py -> dev_recount.jsonl + counts.
A hit = alert of the labelled class whose entry function or sink function is a labelled function. `silent` shapes exist in analyze() but not in detect()."""
import json,collections,os
H=os.path.dirname(os.path.abspath(__file__))+'/'
CLS=lambda p:{'ACC':'AccessControl','CTU':'CallToUnknown','REE':'Reentrancy','TIM':'Timestamp','TOD':'TOD','INT':'IntegerOU','DOS':'DoS'}[p[:3]]
SILENT={'ACC_V15_OPEN_FIXED_MINT','ACC_V15_CALLBACK_START'}; NARROW={'ACC_V15_OPEN_SETTER','ACC_V15_LONE_SETTER','ACC_V14_BURN_OTHERS','ACC_V14_SPEND_APPROVAL','ACC_V16_ETH_OUT','CTU_V14_ARB_CALL'}
# The alert sits in a helper that the attacked function calls, but names another entry function (one alert per call site). Read by hand.
SAME={'dhl:20221105:bdex':('TOD_V15_SWAP_ZERO','_vswapSwapToken'),'dhl:20231115:ehx':('TOD_V15_FEE_SWAP','swapETHForTokens')}
CAUSE={k:c for c,v in {
 'shape exists but is silenced for low precision':'eflevervault annexfinance affinedefi prismafi uerii-token',
 'trusts a contract the caller supplies (class not decided)':'visor-finance olympusdao onyxdao templedao exactlyprotocol',
 'open use of tokens held by the contract or approved to it, shape too narrow':'ulme leetswap pledge lqdx myai bancor-protocol',
 'a condition that anybody can meet is judged a guard':'brahtopg ddc creat-future bazaar',
 'flawed signature check':'bego azukidao tch',
 'receiver hook without a check of the sender':'particletrade tsuru',
 'open function, no shape for its effect':'adc bbt sandbox-land shezmu carrot yiedl',
 'the check itself computes the wrong thing':'snood xbridge metadragon pln',
 'token with a hook (ERC777), SAFE under A23':'lendfme bistroo n00d-token',
 'assets leave before the own books are final':'nblgame paribus sumermoney mrp earningfram revest-finance',
 're-entry through another contract or function':'raricapital nfttrader ruggedart',
 'minimum hidden from the walk':'newfi laeeb','solver limit':'lw'}.items() for k in v.split()}
A=collections.defaultdict(list)
for t in('ca','tr','tod','int'):
    for x in json.load(open('/home/user/src/ra/now_%s.json'%t)):
        k=x['key'].split('/')[-1].split('_')[0].lower() if ':' not in x['key'] else x['key'].split(':')[1].lower()[2:]
        for a in x['alerts'] or []: A[k].append((a['pid'],{str(a.get(q)) for q in('function','entry','sink_fn','fn') if a.get(q)}))
S=collections.defaultdict(list)
for f in('split.jsonl','split_sourcify.jsonl'):
    for l in open(H+f):
        r=json.loads(l)
        if r['split']=='dev': S[r['id']].append(r['address'].lower()[2:])
out=[]; C=collections.defaultdict(collections.Counter)
for f in('dev_labels.jsonl','dev_labels_sourcify.jsonl'):
    for l in open(H+f):
        r=json.loads(l); al=[a for ad in S[r['id']] for a in A[ad]]
        fns=set(r['functions'])
        hit=sorted({p for p,fn in al if CLS(p)==r['cls'] and fn&fns}) if r['cls']!='OutOfScope' else []
        if r['id'] in SAME and any(p==SAME[r['id']][0] and SAME[r['id']][1] in fn for p,fn in al): hit=[SAME[r['id']][0]]
        r2=dict(id=r['id'],name=r['name'],cls=r['cls'],status=r['status'],functions=r['functions'],hits=hit,
                in_detect=bool(set(hit)-SILENT),narrow=bool(set(hit)&NARROW),
                cause=CAUSE[r['id'].split(':')[-1]] if r['status']=='ok' and r['cls']!='OutOfScope' and not set(hit)-SILENT else None,before=r.get('hits',r.get('v14_hits')),other=sorted({(p,'/'.join(sorted(fn))) for p,fn in al if not(p in hit and fn&fns)}),loss=r['loss'],why=r['root_cause'])
        out.append(r2)
        if r['status']=='ok' and r['cls']!='OutOfScope':
            c=C[r['cls']]; c['n']+=1; c['before']+=bool(r2['before']); c['any']+=bool(hit); c['detect']+=r2['in_detect']; c['narrow']+=r2['narrow']
open(H+'dev_recount.jsonl','w').write(''.join(json.dumps(o,ensure_ascii=False)+'\n' for o in out))
if __name__=='__main__':
    T=collections.Counter()
    for k,c in sorted(C.items(),key=lambda x:-x[1]['n']): print(k,dict(c)); T+=c
    print('all',dict(T)); print(collections.Counter(o['cause'] for o in out if o['cause']))
    for o in sorted(out,key=lambda o:str(o['cls'])):
        if o['status']=='ok' and o['cls']!='OutOfScope': print('HIT ' if o['in_detect'] else 'hit~' if o['hits'] else '-   ',o['cls'][:8],o['id'][4:],o['functions'],o['hits'],'was',o['before'],'| other',o['other'][:4] if not o['hits'] else '','|',o['why'][:110] if not o['hits'] else '')
    print(collections.Counter(p for o in out if o['cls']=='OutOfScope' or o['status']!='ok' for p,_ in o['other']))

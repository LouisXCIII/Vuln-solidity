import json,collections,sys
sys.path.insert(0,'/home/user/s'); from norm import lb
O={(x['set'],x['id']):x for x in map(json.loads,open('/home/user/Vuln-solidity/pick_by_class/alert_filter_v1/RESULT_development.jsonl'))}
SL={'SWAP_ZERO','SWAP_ROLE','FEE_SWAP','LIQ_ZERO','SWAP_QUOTE'}; T=collections.defaultdict(lambda:[0]*6)
def add(g,ok,o,n):
    t=T[g]; i=0 if ok else 3; t[i]+=1; t[i+1]+=o; t[i+2]+=n
for f in ('/tmp/G/F_tod.jsonl','/tmp/G/F_ts.jsonl','/tmp/G/F_ac.jsonl'):
    for x in map(json.loads,open(f)):
        if 'CALLBACK_START' in x['pid']: continue                  # silent in the rules, no alert to filter
        n=x['v'] in('SEEN','SEEN_ROLE','CONFIRMED')
        if f.endswith('ac.jsonl'): g='CTU' if x['pid'][:3]=='CTU' else 'AC'; o=x['old']=='CONFIRMED'
        else:
            y=O.get((x['set'],x['id'])); g='TOD slippage' if x['pid'] in SL else 'TOD prize' if x['pid']=='HASH_PRIZE' else 'Timestamp'
            if y is None: g+='(no old)'; o=0
            else: o=y['v'] in('SEEN','SEEN_ROLE')
        for q in (g,'all')+(() if g=='TOD slippage' else ('all without slippage',)): add(q,x['ok'],o,n)
for k,(r,ro,rn,w,wo,wn) in T.items(): print(f'{k:22} right {r}: kept {ro} -> {rn} ({rn/max(r,1):.0%}) | wrong {w}: kept {wo} -> {wn} | precision {ro}/{ro+wo} -> {rn}/{rn+wn} = {rn/max(1,rn+wn):.1%} | lost {1-ro/max(r,1):.0%} -> {1-rn/max(r,1):.0%}')

import json,re,csv,collections,pickle,sys
P={}
for l in open('/home/user/sanc/eth.txt'):
    if l.startswith('contracts/mainnet/'):
        p=l.strip(); a=p.split('/')[-1][:40].lower()
        if re.fullmatch('[0-9a-f]{40}',a): P[a]=p
held=set()
for f in ('split.jsonl','split_sourcify.jsonl'):
    for l in open('/home/user/pr22/pick_by_class/real_attacks_v1/'+f):
        r=json.loads(l)
        if 'held' in json.dumps(r).lower() or r.get('split') not in('dev',):
            held|=set(x.lower() for x in re.findall('0x([0-9a-fA-F]{40})',l))
print('eth',len(P),'held',len(held))
pickle.dump((P,held),open('/home/user/w/idx.pkl','wb'))
X='/home/user/ext/'
ho=[k[2:].lower() for k in json.load(open(X+'christoftorres_Horus/experiments/results/integer_overflow.json'))]
print('Horus int',len(ho),'in sanctuary',sum(a in P for a in ho),'held',sum(a in held for a in ho))
D=collections.defaultdict(lambda:[0,0.0,[]])
for l in open('/home/user/x/disp/displacement_results.json'):
    try:r=json.loads(l)
    except Exception: 
        print(l[:80]);break
    v=r['victim_transaction']; to=(v['to'] or '0x')[2:].lower(); k=(to,v['input'][:10]); D[k][0]+=1; D[k][2].append((v['hash'],r['attacker_transaction']['hash']))
print('disp pairs',len(D),'contracts',len({k[0] for k in D}),'with src',len({k[0] for k in D if k[0] in P}),'pairs w src',sum(k[0] in P for k in D),'held',len({k[0] for k in D if k[0] in held}))
json.dump([[k[0],k[1],v[0],v[2][:3]] for k,v in D.items()],open('/home/user/w/disp.json','w'))
for k,v in sorted(D.items(),key=lambda x:-x[1][0])[:25]: print(k,v[0],P.get(k[0]))
W=collections.Counter()
for r in csv.DictReader(open(X+'christoftorres_Frontrunner-Jones/data/insertion_attacks.csv')): W[r['Whale'][2:].lower()]+=1
w=[(a,n) for a,n in W.items() if a in P]
print('whales',len(W),'contracts with src',len(w))
for a,n in sorted(w,key=lambda x:-x[1])[:60]: print(n,P[a])
json.dump(w,open('/home/user/w/whale.json','w'))
sp=re.findall(r'\}\{0x([0-9a-fA-F]{40})',open(X+'christoftorres_Frontrunner-Jones/data/suppression_victim_stats.tex').read())
print('suppr',len(sp),[P.get(a.lower()) for a in sp])

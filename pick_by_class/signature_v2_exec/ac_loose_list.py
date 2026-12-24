import sys,pickle; from bank import *
rows=prepare('ac',['learnf.jsonl','learn2f.jsonl']); pickle.dump(rows,open('ac_rows.pkl','wb'))
T=Table(rows); hit=np.zeros(len(rows),bool)
for k in cover(T,5,3,.4,40):
    a=T.X[:,k].all(1); hit|=a
    print([T.atoms[i][2:] for i in k],'%.1f/%.1f'%(T.w[a&T.y].sum(),T.w[a].sum()),'open',int(sum(rows[i]['res']=='OPEN' for i in np.where(a)[0])),'guarded',int(sum(rows[i]['res']=='GUARDED' for i in np.where(a)[0])))
H=[rows[i] for i in np.where(hit)[0]]; print('hit',len(H),'pos',sum(r['y'] for r in H),'of',sum(r['y'] for r in rows))
O=[r for r in H if r['res']=='OPEN']; fam=set()
print('open to read',len(O),'families',len({r['family'] for r in O}))
for n,r in enumerate(O):
    if r['family'] in fam: continue
    fam.add(r['family']); print('#',r['key'][:8],r['path'].split('mainnet/')[1][:9],r['contract'],'|',' '.join(re.sub(r'//[^\n]*|/\*[\s\S]*?\*/','',r['code']).split())[:380])
for r in H:
    if r['res']=='GUARDED': print('GUARDED',r['path'].split('mainnet/')[1][:9],r['contract'],'|',' '.join(r['code'].split())[:300])

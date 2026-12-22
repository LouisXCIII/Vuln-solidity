"""AccessControl bank, second round. Works on LEARNING folders only.
Round one (bank.py, OPEN = weak 0) lost most shapes because many OPEN rows are really open: the run only sees
no gain. Here a loose cover (min_prec .4) lists the OPEN rows that look like positives, one row per family was
read by Claude (ac_judged_learn.py: V = real, U = unclear and dropped, the rest = safe), and the bank is trained again.
Files whose address is held in PR 22 are removed (held.json, addresses only). Expects ac_rows.pkl (bank.prepare),
loose.txt (the list that was read) and held.json in the working directory."""
import pickle,sys; from bank import *; from ac_judged_learn import V,U
HELD=set(json.load(open('held.json'))); rows=[r for r in pickle.load(open('ac_rows.pkl','rb')) if re.search(r'/([0-9a-fA-F]{40})_',r['path'])[1].lower() not in HELD]; txt=open('loose.txt').read(); read=re.findall(r'^# (\w{8}) ',txt,re.M)
by={r['key'][:8]:r for r in rows}; assert all(k in by for k in V+U); fam={by[k]['family']:(1 if k in V else None if k in U else 0) for k in read}
print('read',len(read),'real',len(V),'unclear',len(U),'safe',len(read)-len(V)-len(U))
for r in rows:
    if r['res']=='OPEN' and r['family'] in fam: r['y']=fam[r['family']]; r['judged']=1
rows=[r for r in rows if r['y'] is not None]
pos=[r for r in rows if r['y'] or r.get('judged')]; families(pos)
c=collections.Counter(str(r['family']) for r in rows)
for r in rows: r['family']=str(r['family']); r['w']=(1 if r['res']!='OPEN' or r.get('judged') else OPEN_WEIGHT)/c[r['family']]
A=[r for r in rows if fold(r['family'])<6];B=[r for r in rows if fold(r['family'])>=6]; T=Table(A);V2=Table(B,T.atoms); bank=[]; o=dict(P['ac'],min_prec=.7)
print('positive families',len({r['family'] for r in rows if r['y']}))
al=np.zeros(len(B),bool)
for k in cover(T,o['max_atoms'],o['min_fam'],o['min_prec'],o['max_rules']):
    a,b=T.X[:,k].all(1),V2.X[:,k].all(1); g=lambda t,m:(float(t.w[m&t.y].sum()),float(t.w[m].sum())); d,c2=g(T,a),g(V2,b); keep=c2[0]>=2 and c2[0]/c2[1]>=o['cal']; al|=b&keep
    print('keep' if keep else 'drop',[T.atoms[i][2:] for i in k],'%.1f/%.1f'%d,'calib %.1f/%.1f'%c2); bank.append(dict(id='ac_%02d'%len(bank),all=[T.atoms[i] for i in k],discover=d,calibrate=c2,keep=keep))
print('calibration union',V2.w[al&V2.y].sum(),V2.w[al].sum(),'of',V2.w[V2.y].sum())
for i in np.where(al&~V2.y)[0]: print(' FP',B[i]['key'][:8],B[i]['res'],B[i].get('judged'),' '.join(B[i]['code'].split())[:300])
from learned_signature_v1 import trainer as M, schema as S; import tempfile,pathlib
reg=pathlib.Path(tempfile.mkdtemp())/'r.json'; reg.write_text(json.dumps(dict(version=S.REGISTRY_VERSION,registry_id='public-experiment',identities=dict(content_sha256=['0'*64]))))
rr=[dict(id=r['key'],class_id='AccessControl',label=int(r['y']),split='train',fold=0 if fold(r['family'])<3 else 1 if fold(r['family'])<6 else 2,family=r['family'],features=r['features'],content_sha256=r['key']) for r in rows]
b,rep=M.train_bank(rr,'a'*64,S.ProtectedRegistry.load(reg)); m=[dict(id=s.signature_id,all=list(s.all_atoms),calibrate=[s.calibration_tp,s.calibration_fp],lcb=s.calibration_lcb) for s in b.signatures]; print('main trainer',len(m))
json.dump(dict(cls='AccessControl',parameters=o,open_weight=OPEN_WEIGHT,learned_from=len(rows),judged=len(read),cover=bank,main=m),open('bank_ac.json','w'),indent=1); pickle.dump(rows,open('ac_rows2.pkl','wb'))

"""Join labels and rule alerts of the Sourcify dev half -> dev_labels_sourcify.jsonl + counts. A hit = same class AND a labelled function."""
import json,collections,os,sys
sys.path.insert(0,os.path.dirname(os.path.abspath(__file__)))
from show_sourcify import L as INC,by
from labels_sourcify import L
CLS=lambda p:'AccessControl' if p.startswith('ACC') else 'CallToUnknown' if p.startswith('CTU') else 'Reentrancy' if p.startswith('REE') else 'Timestamp' if p.startswith('TIME') else 'UnusedReturn'
R=collections.defaultdict(list)
for x in json.load(open('ra/dev2_run.json')):
    for a in x['alerts'] or []: R[x['chain_id'],x['address']].append((x['tool'],a.get('pid') or a.get('rule') or a.get('shape') or 'UR',a.get('function') or a.get('fn'),a.get('line')))
C=collections.defaultdict(lambda:[0,0]); out=[]; other=[]
for k,(i,rs) in enumerate(INC):
    c,f,st,why=L[k]; f=[x for x in f.split(',') if x]; al=[a for r in rs for a in R[r['chain_id'],r['address']]]
    hit=sorted({a[1] for a in al if CLS(a[1] if a[0]!='ur' else 'UR')==c and a[2] in f})
    oth=sorted({(a[1],str(a[2])) for a in al if a[0]!='ur' and not (CLS(a[1])==c and a[2] in f)})
    ur=sorted({str(a[2]) for a in al if a[0]=='ur'})
    out.append(dict(id=i,family=rs[0]['family'],name=by[i]['project_name'],date=by[i]['incident_date'],loss=by[i]['loss_text'],cls=c,status=st,functions=f,root_cause=why,split_why=rs[0]['split_why'],hits=hit,other_alerts=oth,ur_v13=len(ur),ur_v13_in_attacked_function=sorted(set(ur)&set(f)),labeller='Claude (AI), one reader; not human-checked'))
    if st=='ok' and c!='OutOfScope':
        C[c][0]+=1; C[c][1]+=bool(hit); print(k,c,i[4:],f,'HIT' if hit else '-',hit,oth[:4])
    elif oth: other.append((k,i,c,st,oth[:6]))
print(dict(C)); print('incidents with UR alerts',sum(o['ur_v13']>0 for o in out),'in attacked fn',sum(bool(o['ur_v13_in_attacked_function']) for o in out))
print('--- v14 alerts elsewhere'); [print(o) for o in other]
open(os.path.dirname(os.path.abspath(__file__))+'/dev_labels_sourcify.jsonl','w').write(''.join(json.dumps(o)+'\n' for o in out))

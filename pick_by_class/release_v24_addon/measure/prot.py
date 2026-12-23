import json,re
W='/home/user/w/iu9deh/pick_by_class/real_attacks_v1/'
R=[json.loads(l) for f in('split','split_sourcify') for l in open(W+f+'.jsonl')]
inc={r['address'].lower()[2:]:r['split'] for r in R}
for r in R:
    if r['split']=='held': inc[r['address'].lower()[2:]]='held'
sha={r['sha']:r['split'] for r in R if r.get('sha')}
json.dump(dict(addr=inc,sha=sha),open('/home/user/b/prot.json','w'))
S=json.load(open('/mnt/project-files/rules_v14_incidents/incident_split.json')); print({k:len(v) for k,v in S.items()})
key=lambda s:re.sub(r'\W','',s.lower())
names={key(r['name']):r['split'] for r in R}
hk=[k for k in S if 'held' in k or k not in('dev','shape_only')]
for k in hk:
    if isinstance(S[k],list): print(k,[n for n in S[k] if key(n.split(' - ')[0]) not in names])
print(len(inc),sum(v=='held' for v in inc.values()))

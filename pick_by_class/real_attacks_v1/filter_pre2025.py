import json,re,collections,sys
D='x/vuln-dataset-v3.3/data/'
def rd(f):
    # protected rule: records dated >= 2025 are dropped on the raw line, before parsing
    for l in open(D+f):
        m=re.search(r'"incident_date": ?"(\d{4})',l)
        if m and int(m[1])<2025: yield json.loads(l)
inc=list(rd('incidents.jsonl')); vc=list(rd('victim_contracts.jsonl'))
C=collections.Counter
print('inc<2025',len(inc)); print(C(i['vuln_class'] for i in inc).most_common())
print('agree',sum(bool(i['label_rule_agrees']) for i in inc))
print('vc',len(vc),C(v['source_status'] for v in vc),C(v['chain'] for v in vc))
f=[v for v in vc if v['source_status']=='found_in_mirror']
print('src rows',len(f),'incidents',len({v['incident_id'] for v in f}),'proxy',sum(bool(v['is_proxy_source']) for v in f),C(v['mirror_repo'] for v in f),C(v['license_category'] for v in f))
print(C(v['vuln_class'] for v in f).most_common())
json.dump(dict(inc=inc,vc=vc),open('/home/user/src/pre2025.json','w'))

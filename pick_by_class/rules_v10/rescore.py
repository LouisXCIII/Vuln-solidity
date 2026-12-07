"""rescore.py <tag> <class> <pid_regex> - recompute function-level P/R of one class from an existing findings.jsonl.gz, counting only
findings whose pattern_id matches pid_regex (no analyzer re-run). Same rows, exclusions and dev/hold split as measure_rules.py."""
import os, sys, re, json, gzip, hashlib, collections
D = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset'; os.chdir(D)
tag, cls, rx = sys.argv[1], sys.argv[2], re.compile(sys.argv[3])
X = set()
for p in ('pick_by_class/formal_check_v1/trainset_MUST_EXCLUDE_v1.tsv', 'pick_by_class/exclusions_v1_1.tsv', 'pick_by_class/expand_v1/exclusions_evalfamily_v1.tsv', 'pick_by_class/expand_v1/exclusions_tokid_v1.tsv'):
    X |= {l.split('\t')[0] for l in open(p) if l.strip()}
rows = [r for r in map(json.loads, gzip.open('pick_by_class/expand_v1/trainset_v1.jsonl.gz', 'rt')) if r['id'] not in X]
U2R = collections.defaultdict(set)
for l in gzip.open('pick_by_class/expand_v1/slices/units.jsonl.gz', 'rt'):
    u = json.loads(l)
    for lb in (u.get('labels') or []) + (u.get('context_of') or []): U2R[u['file_sha']].add(lb['row_id'])
R2F = {rid: f for f, rs in U2R.items() for rid in rs}
F = {o['sha']: o for o in map(json.loads, gzip.open('pick_by_class/rules_v10/%s/findings.jsonl.gz' % tag, 'rt'))}
split = lambda r: 'dev' if int(hashlib.md5(str(r.get('family')).encode()).hexdigest(), 16) % 5 < 3 else 'hold'
k = {s: collections.Counter() for s in ('dev', 'hold')}
for r in rows:
    o = F.get(R2F.get(r['id']))
    if not o or o['fail'] or not r.get('ls'): continue
    c = 'UnusedReturn' if r['cls'] == 'UncheckedCall' else r['cls']; ls, le = int(r['ls']), int(r['le'])
    hit = any(x['cls'] == cls and rx.search(str(x['pid'])) and ls <= x['line'] <= le for x in o['findings'])
    if r['role'] == 'pos' and c == cls: k[split(r)]['TP' if hit else 'FN'] += 1
    if r['cls'] == 'OtherLogic' or (c == cls and r['role'] in ('neg_after_fix', 'neg_verified')): k[split(r)]['FP' if hit else 'TN'] += 1
for s, v in k.items():
    print('%-4s %s %-30s TP %3d FN %3d FP %4d TN %5d  recall %.3f  precision %s' % (s, cls, sys.argv[3], v['TP'], v['FN'], v['FP'], v['TN'], v['TP'] / max(1, v['TP'] + v['FN']), round(v['TP'] / (v['TP'] + v['FP']), 3) if v['TP'] + v['FP'] else '-'))

"""compare_tools.py - same rows, same files: v10 rules vs Slither vs their union (and + Semgrep security), function level, per class.
Files restricted to those every compared tool analysed (Slither compiles only part of them)."""
import json, gzip, hashlib, collections, sys
TAGS = {'v10': 'v10_pc1', 'slither': 'slither_v1', 'semgrep': 'semgrep_sec_v1'}
X = set()
for p in ('pick_by_class/formal_check_v1/trainset_MUST_EXCLUDE_v1.tsv', 'pick_by_class/exclusions_v1_1.tsv', 'pick_by_class/expand_v1/exclusions_evalfamily_v1.tsv', 'pick_by_class/expand_v1/exclusions_tokid_v1.tsv'):
    X |= {l.split('\t')[0] for l in open(p) if l.strip()}
rows = [r for r in map(json.loads, gzip.open('pick_by_class/expand_v1/trainset_v1.jsonl.gz', 'rt')) if r['id'] not in X]
U2R = collections.defaultdict(set)
for l in gzip.open('pick_by_class/expand_v1/slices/units.jsonl.gz', 'rt'):
    u = json.loads(l)
    for lb in (u.get('labels') or []) + (u.get('context_of') or []): U2R[u['file_sha']].add(lb['row_id'])
R2F = {rid: f for f, rs in U2R.items() for rid in rs}
F = {k: {o['sha']: o for o in map(json.loads, gzip.open('pick_by_class/rules_v10/%s/findings.jsonl.gz' % t, 'rt'))} for k, t in TAGS.items()}
ok = {f for f, o in F['slither'].items() if not o['fail']} & {f for f, o in F['v10'].items() if not o['fail']}
sp = lambda r: 'dev' if int(hashlib.md5(str(r.get('family')).encode()).hexdigest(), 16) % 5 < 3 else 'hold'
CLS = ['Reentrancy', 'TOD', 'DoS', 'AccessControl', 'IntegerOU', 'Timestamp', 'UnusedReturn', 'CallToUnknown']
SETS = {'v10': ['v10'], 'slither': ['slither'], 'v10+slither': ['v10', 'slither'], 'v10+slither+semgrep': ['v10', 'slither', 'semgrep']}
k = collections.Counter()
for r in rows:
    f = R2F.get(r['id'])
    if f not in ok or not r.get('ls'): continue
    ls, le = int(r['ls']), int(r['le']); c = 'UnusedReturn' if r['cls'] == 'UncheckedCall' else r['cls']
    for t in CLS:
        pos = r['role'] == 'pos' and c == t
        neg = r['cls'] == 'OtherLogic' or (c == t and r['role'] in ('neg_after_fix', 'neg_verified'))
        if not (pos or neg): continue
        for name, tools in SETS.items():
            hit = any(x['cls'] == t and ls <= x['line'] <= le for tool in tools for x in F[tool].get(f, {}).get('findings', []))
            k[(sp(r), t, name, 'P' if pos else 'N', hit)] += 1
print('files analysed by all tools:', len(ok))
for s in ('dev', 'hold'):
    print('== %s  (recall / precision)' % s)
    print('%-14s' % 'class' + ''.join('%22s' % n for n in SETS))
    for t in CLS:
        cells = []
        for n in SETS:
            tp, fn, fp = k[(s, t, n, 'P', True)], k[(s, t, n, 'P', False)], k[(s, t, n, 'N', True)]
            cells.append('%5.2f / %4s (n=%d)' % (tp / max(1, tp + fn), '%.2f' % (tp / (tp + fp)) if tp + fp else '-', tp + fn))
        print('%-14s' % t + ''.join('%22s' % c for c in cells))

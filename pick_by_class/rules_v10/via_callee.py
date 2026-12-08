"""via_callee.py <tag> - upper bound of 'entry propagation': a positive row also counts as detected when a function it calls directly
(name( in its span, same file) contains a finding of the row's class. Negatives get the same treatment (precision impact)."""
import json, gzip, re, sys, hashlib, collections
tag = sys.argv[1]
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
sp = lambda r: 'dev' if int(hashlib.md5(str(r.get('family')).encode()).hexdigest(), 16) % 5 < 3 else 'hold'
CLS = ['Reentrancy', 'TOD', 'DoS', 'AccessControl', 'IntegerOU', 'Timestamp', 'UnusedReturn']
k = collections.Counter()
for r in rows:
    o = F.get(R2F.get(r['id']))
    if not o or o['fail'] or not r.get('ls'): continue
    ls, le = int(r['ls']), int(r['le']); c = 'UnusedReturn' if r['cls'] == 'UncheckedCall' else r['cls']
    byfn = collections.defaultdict(set)
    for x in o['findings']: byfn[x['fn']].add(x['cls'])
    called = set(re.findall(r'(?<![\w\.])([A-Za-z_]\w*)\s*\(', r.get('code', ''))) - {r.get('func')}
    for t in CLS:
        direct = any(x['cls'] == t and ls <= x['line'] <= le for x in o['findings'])
        via = direct or any(t in byfn.get(g, ()) for g in called)
        if r['role'] == 'pos' and c == t: k[(sp(r), t, 'P', direct, via)] += 1
        elif r['cls'] == 'OtherLogic' or (c == t and r['role'] in ('neg_after_fix', 'neg_verified')): k[(sp(r), t, 'N', direct, via)] += 1
for t in CLS:
    line = []
    for s in ('dev', 'hold'):
        P = lambda d: sum(v for kk, v in k.items() if kk[0] == s and kk[1] == t and kk[2] == 'P' and (kk[3] if d else kk[4]))
        N = lambda d: sum(v for kk, v in k.items() if kk[0] == s and kk[1] == t and kk[2] == 'N' and (kk[3] if d else kk[4]))
        tot = sum(v for kk, v in k.items() if kk[0] == s and kk[1] == t and kk[2] == 'P')
        line.append('%s recall %.2f->%.2f prec %.2f->%.2f' % (s, P(1) / max(1, tot), P(0) / max(1, tot), P(1) / max(1, P(1) + N(1)), P(0) / max(1, P(0) + N(0))))
    print('%-13s %s' % (t, ' | '.join(line)))

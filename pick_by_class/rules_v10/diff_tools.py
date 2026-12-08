"""diff_tools.py <class> - positives (all splits) that Slither detects and v10 misses, and the reverse, on files both analysed;
prints the function code head, the Slither detector and v10's findings inside, to learn WHY one tool catches what the other misses."""
import json, gzip, collections, sys
cls = sys.argv[1]; show = int(sys.argv[2]) if len(sys.argv) > 2 else 8
X = set()
for p in ('pick_by_class/formal_check_v1/trainset_MUST_EXCLUDE_v1.tsv', 'pick_by_class/exclusions_v1_1.tsv', 'pick_by_class/expand_v1/exclusions_evalfamily_v1.tsv', 'pick_by_class/expand_v1/exclusions_tokid_v1.tsv'):
    X |= {l.split('\t')[0] for l in open(p) if l.strip()}
rows = [r for r in map(json.loads, gzip.open('pick_by_class/expand_v1/trainset_v1.jsonl.gz', 'rt')) if r['id'] not in X]
U2R = collections.defaultdict(set)
for l in gzip.open('pick_by_class/expand_v1/slices/units.jsonl.gz', 'rt'):
    u = json.loads(l)
    for lb in (u.get('labels') or []) + (u.get('context_of') or []): U2R[u['file_sha']].add(lb['row_id'])
R2F = {rid: f for f, rs in U2R.items() for rid in rs}
S = {o['sha']: o for o in map(json.loads, gzip.open('pick_by_class/rules_v10/slither_v1/findings.jsonl.gz', 'rt'))}
V = {o['sha']: o for o in map(json.loads, gzip.open('pick_by_class/rules_v10/v10_pc1/findings.jsonl.gz', 'rt'))}
only_s, only_v = [], []
for r in rows:
    c = 'UnusedReturn' if r['cls'] == 'UncheckedCall' else r['cls']
    if r['role'] != 'pos' or c != cls: continue
    f = R2F.get(r['id']); s, v = S.get(f), V.get(f)
    if not s or s['fail'] or not v or v['fail']: continue
    ls, le = int(r['ls']), int(r['le'])
    sh = [x for x in s['findings'] if x['cls'] == cls and ls <= x['line'] <= le]; vh = [x for x in v['findings'] if x['cls'] == cls and ls <= x['line'] <= le]
    if sh and not vh: only_s.append((r, sh, [x['pid'] for x in v['findings'] if ls <= x['line'] <= le]))
    if vh and not sh: only_v.append((r, vh, [x['pid'] for x in s['findings'] if ls <= x['line'] <= le]))
print('%s: Slither-only %d, v10-only %d' % (cls, len(only_s), len(only_v)))
for tag, L in (('SLITHER CATCHES, v10 MISSES', only_s), ('v10 CATCHES, SLITHER MISSES', only_v)):
    print('######', tag)
    for r, hit, other in L[:show]:
        body = [l for l in r['code'].split('\n') if l.strip() and not l.strip().startswith('//')]
        print('=====', r['source'], r['func'], '| hit:', sorted({x['pid'] for x in hit}), [x['line'] for x in hit], '| other tool in span:', sorted(set(other))[:5])
        print('\n'.join('%4d %s' % (int(r['ls']) + i, l[:115]) for i, l in enumerate(body[:16])))

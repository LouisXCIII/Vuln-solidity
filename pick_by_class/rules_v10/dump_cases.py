"""dump_cases.py <tag> <class> [split] - write every FN (positive row, no finding of the class inside) and FP (negative row with a finding)
of a class to pick_by_class/rules_v10/<tag>/cases_<class>_<split>.md with the function code, the row's source/title and the findings inside."""
import os, sys, json, gzip, hashlib, collections
D = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset'; os.chdir(D)
tag, cls = sys.argv[1], sys.argv[2]; sp = sys.argv[3] if len(sys.argv) > 3 else 'dev'; OUT = 'pick_by_class/rules_v10/' + tag
X = set()
for p in ('pick_by_class/formal_check_v1/trainset_MUST_EXCLUDE_v1.tsv', 'pick_by_class/exclusions_v1_1.tsv', 'pick_by_class/expand_v1/exclusions_evalfamily_v1.tsv', 'pick_by_class/expand_v1/exclusions_tokid_v1.tsv'):
    X |= {l.split('\t')[0] for l in open(p) if l.strip()}
rows = [r for r in map(json.loads, gzip.open('pick_by_class/expand_v1/trainset_v1.jsonl.gz', 'rt')) if r['id'] not in X]
U2R = collections.defaultdict(set)
for l in gzip.open('pick_by_class/expand_v1/slices/units.jsonl.gz', 'rt'):
    u = json.loads(l)
    for lb in (u.get('labels') or []) + (u.get('context_of') or []): U2R[u['file_sha']].add(lb['row_id'])
R2F = {rid: f for f, rs in U2R.items() for rid in rs}
F = {}
for l in gzip.open(OUT + '/findings.jsonl.gz', 'rt'): o = json.loads(l); F[o['sha']] = o
split = lambda r: 'dev' if int(hashlib.md5(str(r.get('family')).encode()).hexdigest(), 16) % 5 < 3 else 'hold'
fn_, fp_ = [], []
for r in rows:
    o = F.get(R2F.get(r['id']))
    if not o or o['fail'] or not r.get('ls') or split(r) != sp: continue
    c = 'UnusedReturn' if r['cls'] == 'UncheckedCall' else r['cls']; ls, le = int(r['ls']), int(r['le'])
    inside = [x for x in o['findings'] if ls <= x['line'] <= le]; hit = [x for x in inside if x['cls'] == cls]
    if r['role'] == 'pos' and c == cls and not hit: fn_.append((r, inside))
    if (r['cls'] == 'OtherLogic' or (c == cls and r['role'] in ('neg_after_fix', 'neg_verified'))) and hit: fp_.append((r, hit))
def blk(r, xs):
    meta = {k: r.get(k) for k in ('id', 'source', 'tier', 'family', 'contest', 'ref', 'func', 'role', 'cls', 'ge08')}
    return '### %s\n`%s`\n\nfindings in span: %s\n\n```solidity\n%s\n```\n' % (r['id'], json.dumps(meta, ensure_ascii=False), json.dumps([(x['line'], x['type'], x['pid']) for x in xs]), r.get('code', '')[:6000])
with open('%s/cases_%s_%s.md' % (OUT, cls, sp), 'w') as fo:
    fo.write('# %s %s: %d FN, %d FP\n\n## FN (positive, missed)\n\n' % (cls, sp, len(fn_), len(fp_)))
    for r, xs in fn_: fo.write(blk(r, xs))
    fo.write('\n## FP (negative, fired)\n\n')
    for r, xs in fp_: fo.write(blk(r, xs))
print(cls, sp, 'FN', len(fn_), 'FP', len(fp_), '->', '%s/cases_%s_%s.md' % (OUT, cls, sp))

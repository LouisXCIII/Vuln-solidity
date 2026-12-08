"""preflight.py [tag] - check every input the rules_v11 scripts need, and validate the schema assumptions they make.

Run this first. It takes seconds and turns a wrong DATASET_ROOT, a missing exclusion list or a changed field name into an
immediate, named error instead of a table of quietly wrong numbers an hour later.

It also measures one thing that is a result in its own right: how many near-duplicate groups straddle dev and hold when the
split is taken on `family`, which is what rules_v10/measure_rules.py:83 does. Every such group is a contract whose
near-duplicate the rules were tuned on, scored in the hold column of RULES_*.md.
"""
import sys, os, json, gzip, argparse, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _common_v11 as C

ap = argparse.ArgumentParser()
ap.add_argument('tag', nargs='?', default='baseline_v9')
a = ap.parse_args()
C.chdir_root()
print('DATASET_ROOT = %s\n' % C.D)

ok = True
print('--- inputs')
need = [(C.TRAINSET, True), (C.UNITS, True), ('pick_by_class/rules_v10/%s/findings.jsonl.gz' % a.tag, True)] + \
       [(p, False) for p in C.EXCLUSIONS]
for p, req in need:
    e = os.path.exists(p)
    sz = ('%.1f MB' % (os.path.getsize(p) / 1e6)) if e else '-'
    print('  %-9s %-62s %s' % ('PRESENT' if e else ('MISSING' if req else 'missing'), p, sz))
    if req and not e:
        ok = False
if not ok:
    sys.exit('\nFATAL: a required input is missing. Set DATASET_ROOT to the dataset directory, or build the tag first with\n'
             '       python3 -I pick_by_class/rules_v10/measure_rules.py --tag %s' % a.tag)

print('\n--- trainset rows')
X = C.excluded_ids()
allrows = [json.loads(l) for l in gzip.open(C.TRAINSET, 'rt')]
rows = [r for r in allrows if r['id'] not in X]
print('  %d rows, %d excluded by the four lists, %d kept' % (len(allrows), len(allrows) - len(rows), len(rows)))
FIELDS = ('id', 'cls', 'role', 'tier', 'source', 'family', 'group', 'ls', 'le', 'ge08', 'code', 'callee_code')
miss = {f: sum(1 for r in rows if r.get(f) in (None, '')) for f in FIELDS}
print('  fields absent/empty: ' + ', '.join('%s=%d' % (f, n) for f, n in miss.items() if n) or '  all fields present')
for f in ('id', 'cls', 'role', 'ls', 'le'):
    if miss[f] == len(rows):
        print('  FATAL field %r is never set - the schema changed, scripts will be wrong' % f); ok = False
print('  role   : ' + ', '.join('%s=%d' % kv for kv in collections.Counter(r['role'] for r in rows).most_common()))
print('  cls    : ' + ', '.join('%s=%d' % kv for kv in collections.Counter(r['cls'] for r in rows).most_common()))
pos = [r for r in rows if r['role'] == 'pos' and C.norm_cls(r['cls']) in C.CLS]
print('  positives in CL10: %d, of which %d have no ls/le span (invisible to every measurement)'
      % (len(pos), sum(1 for r in pos if not r.get('ls'))))
print('  rows with code for review: %d of %d' % (sum(1 for r in rows if r.get('code')), len(rows)))

print('\n--- units')
vias, modes, nlab, nctx, nu = collections.Counter(), collections.Counter(), 0, 0, 0
R2F = collections.defaultdict(set)
for l in gzip.open(C.UNITS, 'rt'):
    u = json.loads(l); nu += 1
    modes[u.get('anchor_mode') or '<no anchor_mode>'] += 1
    for lb in (u.get('labels') or []):
        vias[lb.get('via') or '<no via>'] += 1; nlab += 1; R2F[lb['row_id']].add(u['file_sha'])
    for lb in (u.get('context_of') or []):
        vias['ctx:' + (lb.get('via') or '?')] += 1; nctx += 1; R2F[lb['row_id']].add(u['file_sha'])
print('  %d units, %d labels, %d context_of' % (nu, nlab, nctx))
print('  anchor_mode: ' + ', '.join('%s=%d' % kv for kv in modes.most_common()))
print('  via        : ' + ', '.join('%s=%d' % kv for kv in vias.most_common()))
if '<no anchor_mode>' in modes:
    print('  FATAL units have no anchor_mode field - the L3-by-mode breakdown will be empty'); ok = False
if not {'own_fn_entry', 'anchored_inside'} & set(vias):
    print('  FATAL no label carries via own_fn_entry/anchored_inside - L3 cannot be computed'); ok = False

print('\n--- findings (%s)' % a.tag)
F = C.load_findings(a.tag)
fails = collections.Counter(str(o['fail']).split(':')[0] for o in F.values() if o['fail'])
nf = sum(len(o['findings']) for o in F.values())
pids = {x['pid'] for o in F.values() for x in o['findings']}
clss = collections.Counter(str(x['cls']) for o in F.values() for x in o['findings'])
line0 = sum(1 for o in F.values() for x in o['findings'] if x['line'] == 0)
print('  %d files, %d with fail (%s), %d findings, %d distinct pattern_ids' % (
    len(F), sum(fails.values()), dict(fails) or 'none', nf, len(pids)))
print('  finding cls: ' + ', '.join('%s=%d' % kv for kv in clss.most_common(12)))
print('  findings on line 0 (line recovery failed, invisible to span matching): %d (%.1f%%)'
      % (line0, 100 * line0 / max(1, nf)))

print('\n--- row -> file resolution')
res = sum(1 for r in rows if r['id'] in R2F and any(h in F for h in R2F[r['id']]))
resp = sum(1 for r in pos if r['id'] in R2F and any(h in F for h in R2F[r['id']]))
print('  %d of %d rows resolve to a scored file; %d of %d CL10 positives do' % (res, len(rows), resp, len(pos)))
if resp < 0.9 * len(pos):
    print('  WARNING %d CL10 positives (%.0f%%) have no scored file. They are counted as neither TP nor FN by'
          % (len(pos) - resp, 100 * (1 - resp / max(1, len(pos)))))
    print('          measure_rules.py, so the recall columns in RULES_*.md are over a smaller denominator than the label count.')

print('\n--- split comparison: family (what measure_rules.py uses) vs group (the project rule)')
fam, grp = collections.Counter(), collections.Counter()
gsplit = collections.defaultdict(set)
for r in rows:
    fam[C.split_of(r, 'family')] += 1
    grp[C.split_of(r, 'group')] += 1
    gsplit[C.group_key(r)].add(C.split_of(r, 'family'))
straddle = [g for g, s in gsplit.items() if len(s) > 1]
nstr = sum(1 for r in rows if C.group_key(r) in set(straddle))
print('  by family: dev=%d hold=%d      by group: dev=%d hold=%d' % (fam['dev'], fam['hold'], grp['dev'], grp['hold']))
print('  groups straddling dev and hold under the family split: %d of %d (%d rows, %.1f%% of the trainset)'
      % (len(straddle), len(gsplit), nstr, 100 * nstr / max(1, len(rows))))
if straddle:
    print('  -> every hold number in rules_v10/RULES_*.md is measured with those rows present. Re-run rule_lift.py')
    print('     with --split-by both and treat the GROUP block as the real hold result.')

print('\n%s' % ('PREFLIGHT OK - safe to run rule_lift.py and anchor_recall.py' if ok else 'PREFLIGHT FAILED - fix the FATAL lines above first'))
sys.exit(0 if ok else 2)

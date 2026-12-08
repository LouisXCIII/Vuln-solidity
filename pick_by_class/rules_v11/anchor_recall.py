"""anchor_recall.py <tag> - anchor and slice-unit recall on the human-labelled positives, per class.

This is step 2 of pick_by_class/research_pipeline_2026-12-07/HANDOFF_PIPELINE_RESEARCH.md section 10, which is still unmeasured. It is a
different question from rule precision, and it is the one the pipeline's design rests on: the anchor is a slicing criterion, not a
detector, so what matters is whether a training unit covering the vulnerable lines exists at all. A positive with no covering unit is not
a false negative of a rule - it is a sample that never reaches the model, in train or in test, and no model change can recover it.

Four nested levels per positive row (span ls..le from the human label):

  L1 class anchor   >=1 finding whose mapped class == the row's class lands inside the span.
                    This is what measure_rules.py / RULES_*.md call "recall".
  L2 any anchor     >=1 finding of ANY class lands inside the span. The region was found, the class was wrong - which under the project's
                    own design is the model's job, not the rule's. L2 - L1 is the headroom a label model can use with no new rules.
  L3 own unit       the row is the label of some slice unit with via in {own_fn_entry, anchored_inside}: a unit exists that the row's
                    label legitimately attaches to. THIS is the number that has to reach >= 99%.
  L4 context only   the row only appears in some unit's context (includes_lines / context_of), i.e. its lines are inside another
                    function's interprocedural slice. Counting such a unit as a positive is the label-propagation noise the research
                    handoff warns about; it is reported separately and never added to L3.

L3 is reported with and without the structural-noise / boilerplate filter effect, since PIPELINE_CODE_STUDY.md section 5 records that the
boilerplate filter also drops FN_ENTRY units for short ERC20-style functions, which would silently remove positives.

Breakdowns: by class, by label source, by tier, by compiler era (ge08 / lt08), and dev/hold. Target from the research handoff: L1 >= 95%,
and L3 >= 99% before any headline metric is computed on this trainset.
"""
import sys, os, json, gzip, argparse, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _common_v11 as C

ap = argparse.ArgumentParser()
ap.add_argument('tag')
ap.add_argument('--by', default='class', choices=['class', 'source', 'tier', 'era'], help='breakdown axis (class is always shown)')
ap.add_argument('--split-by', default='group', choices=['family', 'group'],
                help="group (default) = the project's own leak-free rule; family = matches rules_v10/measure_rules.py")
a = ap.parse_args()

C.chdir_root()
rows = C.load_rows()
F = C.load_findings(a.tag)

# ---- unit coverage straight from the slice builder's own units, by via kind
own, ctx = collections.defaultdict(set), collections.defaultdict(set)
R2F = collections.defaultdict(set)
for l in gzip.open(C.UNITS, 'rt'):
    u = json.loads(l)
    for lb in (u.get('labels') or []):
        via = lb.get('via')
        # the unit writer's field is anchor_mode (fn_entry | analyzer | decl), not kind
        (own if via in ('own_fn_entry', 'anchored_inside') else ctx)[lb['row_id']].add(u.get('anchor_mode') or via or '?')
        R2F[lb['row_id']].add(u['file_sha'])
    for lb in (u.get('context_of') or []):
        ctx[lb['row_id']].add('context')
        R2F[lb['row_id']].add(u['file_sha'])

def axis(r):
    return {'class': C.norm_cls(r['cls']), 'source': r.get('source'), 'tier': r.get('tier'), 'era': C.era(r)}[a.by]

agg = collections.defaultdict(collections.Counter)      # (split, class, axis) -> Counter
for r in rows:
    if r['role'] != 'pos':
        continue
    c = C.norm_cls(r['cls'])
    if c not in C.CLS:
        continue
    s = C.split_of(r, a.split_by)
    key = (s, c, axis(r))
    k = agg[key]
    k['pos'] += 1

    shas = R2F.get(r['id']) or set()
    o = next((F[h] for h in shas if h in F), None)
    if o is None or o.get('fail'):
        k['no_file' if o is None else 'compile_fail'] += 1
    elif r.get('ls'):
        ls, le = int(r['ls']), int(r['le'])
        inside = [x for x in o['findings'] if ls <= x['line'] <= le]
        if any(x['cls'] == c for x in inside):
            k['L1'] += 1
        if inside:
            k['L2'] += 1
        # anchors that landed on line 0 = line recovery failed (ASI FIX_V3 returns 0 on a blanked line)
        if any(x['line'] == 0 for x in o['findings']) and not inside:
            k['line0'] += 1
    else:
        k['no_span'] += 1

    if r['id'] in own:
        k['L3'] += 1
        for kind in own[r['id']]:
            k['L3_' + str(kind)] += 1
    elif r['id'] in ctx:
        k['L4_context_only'] += 1
    else:
        k['L0_no_unit'] += 1

HDR = '%-6s %-14s %-22s %6s %7s %7s %7s %8s %8s %8s %8s' % (
    'split', 'class', a.by, 'npos', 'L1', 'L2', 'L3', 'L4ctx', 'L0none', 'cfail', 'nofile')
rep = []
for s in ('dev', 'hold'):
    print('\n' + HDR)
    print('-' * len(HDR))
    tot = collections.Counter()
    for (ss, c, ax), k in sorted(agg.items()):
        if ss != s:
            continue
        tot.update(k)
        p = k['pos']
        print('%-6s %-14s %-22s %6d %7s %7s %7s %8d %8d %8d %8d' % (
            s, c, str(ax)[:22], p, C.fmt(k['L1'] / p), C.fmt(k['L2'] / p), C.fmt(k['L3'] / p),
            k['L4_context_only'], k['L0_no_unit'], k['compile_fail'], k['no_file']))
        rep.append(dict(split=s, cls=c, axis=str(ax), **k))
    p = tot['pos'] or 1
    print('%-6s %-14s %-22s %6d %7s %7s %7s %8d %8d %8d %8d' % (
        s, 'ALL', '', tot['pos'], C.fmt(tot['L1'] / p), C.fmt(tot['L2'] / p), C.fmt(tot['L3'] / p),
        tot['L4_context_only'], tot['L0_no_unit'], tot['compile_fail'], tot['no_file']))
    lo, hi = C.wilson(tot['L3'], tot['pos'])
    print('       L3 overall Wilson95 = [%.3f, %.3f]   gate: L1 >= 0.95, L3 >= 0.99' % (lo, hi))
    print('       L3 by anchor_mode:   ' + ', '.join(
        '%s=%d' % (m, tot['L3_' + m]) for m in ('analyzer', 'fn_entry', 'decl') if tot['L3_' + m]))
    if tot['L3_fn_entry'] == 0 and tot['L3_analyzer']:
        print('       WARNING no positive is covered by an fn_entry unit. PIPELINE_CODE_STUDY section 5 records that the')
        print('               boilerplate filter also drops FN_ENTRY units for short ERC20-style functions, which would')
        print('               silently remove exactly the positives that have no analyzer anchor.')

OUT = 'pick_by_class/rules_v11/%s' % a.tag
os.makedirs(OUT, exist_ok=True)
json.dump(dict(split_by=a.split_by, axis=a.by, rows=rep), open(OUT + '/anchor_recall_%s_%s.json' % (a.by, a.split_by), 'w'), indent=1)
print('\nwrote %s/anchor_recall_%s.json' % (OUT, a.by))

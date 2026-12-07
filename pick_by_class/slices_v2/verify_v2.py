#!/usr/bin/env python3
"""verify_v2.py - checks for slices_v2 (trainset_v1) and u1/slice_pairs_v2. Read-only except VERIFY_v2.json.
- U1: primary train pair fix coverage (analyzer / fn_entry / both, any / full; strict and insertion rule) from u1/slice_pairs_v2/SUMMARY.json.
- trainset_v1: per-class POS rows / groups / units; analyzer anchor recall on POS rows, class-mapped with
  external_benchmarks/_runs/v9_all/redteam_labels/class_map_v9_proposal.py ANCHOR (UncheckedCall counted under UnusedReturn;
  BadRandomness -> Timestamp when the anchor line reads now / block.timestamp); failures by cause."""
import os, sys, re, json, gzip, collections, importlib.util
D = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset'
PB = D + '/pick_by_class'; OUT = PB + '/slices_v2'; U1 = D + '/u1/slice_pairs_v2'
spec = importlib.util.spec_from_file_location('cmap', D + '/external_benchmarks/_runs/v9_all/redteam_labels/class_map_v9_proposal.py')
CM = importlib.util.module_from_spec(spec); spec.loader.exec_module(CM); ANCHOR = CM.ANCHOR
CL10 = ['Reentrancy', 'UncheckedCall', 'UnusedReturn', 'IntegerOU', 'Timestamp', 'TOD', 'AccessControl', 'CallToUnknown', 'DoS', 'DoSGas']
TS = re.compile(r'\bnow\b|block\s*\.\s*timestamp')

def amap(t, line_text):
    c = ANCHOR.get(t)
    if c == 'Timestamp_if_time_source_else_None': return 'Timestamp' if TS.search(line_text or '') else None
    return c

def okc(cls, c): return c == cls or (cls == 'UnusedReturn' and c == 'UncheckedCall')

S = json.load(open(OUT + '/SUMMARY.json'))
rows = [json.loads(l) for l in gzip.open(S['trainset'], 'rt')]
excl = {l.split('\t')[0] for l in open(PB + '/formal_check_v1/trainset_MUST_EXCLUDE_v1.tsv') if l.strip()}
rows = [r for r in rows if r['id'] not in excl]
resv = {x['id']: x for x in map(json.loads, gzip.open(PB + '/slices_v1/_work/resolved.jsonl.gz', 'rt'))}
need = {resv[r['id']]['sha'] for r in rows if r['role'] == 'pos'}
texts = {}
for l in gzip.open(PB + '/slices_v1/_work/files.jsonl.gz', 'rt'):
    z = json.loads(l)
    if z['sha'] in need: texts[z['sha']] = z['text'].split('\n')
raw = {}
for l in open(OUT + '/_work/raw_cache.jsonl'):
    z = json.loads(l); raw[(z['sha'], z['mode'])] = z['res']
units_by_row = collections.defaultdict(list)
for l in gzip.open(OUT + '/units.jsonl.gz', 'rt'):
    u = json.loads(l)
    for lb in u['labels']: units_by_row[lb['row_id']].append((u['anchor_mode'], u['anchor_type'], u['anchor_line'], u['file_sha']))
rec = {}
for c in CL10:
    P = [r for r in rows if r['cls'] == c and r['role'] == 'pos']
    if not P: continue
    a_any = a_cls = u_any = u_cls = 0
    for r in P:
        s = resv[r['id']]['sha']; L = texts.get(s, [])
        an = [(t, ln) for _, ln, t in (raw.get((s, 'analyzer'), {}).get('anchors') or []) if r['ls'] <= ln <= r['le']]
        a_any += bool(an); a_cls += any(okc(c, amap(t, L[ln - 1] if 0 < ln <= len(L) else '')) for t, ln in an)
        us = [(t, ln) for m, t, ln, _ in units_by_row[r['id']] if m == 'analyzer']
        u_any += bool(us); u_cls += any(okc(c, amap(t, L[ln - 1] if 0 < ln <= len(L) else '')) for t, ln in us)
    n = len(P)
    rec[c] = dict(pos_rows=n, anchor_any=round(a_any / n, 3), anchor_class=round(a_cls / n, 3), unit_any=round(u_any / n, 3), unit_class=round(u_cls / n, 3))
per = {c: dict(pos_rows=v['rows_pos'], groups_rows_pos=v['groups_rows_pos'], groups_with_pos_unit=v['groups_with_pos_unit'], pos_units=v['pos_units'],
               rows_without_any_unit=v['rows_without_any_unit'], by_cause=v['rows_without_any_unit_by_cause']) for c, v in S['per_class'].items()}
causes = collections.Counter()
for v in S['per_class'].values():
    for k, n in v['rows_without_any_unit_by_cause'].items(): causes[k] += n
fails = collections.Counter()
for k, n in S['file_failures_by_mode_reason_source'].items(): fails['/'.join(k.split('/')[:2])] += n
U = json.load(open(U1 + '/SUMMARY.json'))
V = dict(u1_cover_strict=U['primary_train_pair_cover'], u1_cover_insertion=U['primary_train_pair_cover_with_insertion_rule'],
         u1_cover_with_decl=U.get('primary_train_pair_cover_with_decl'), u1_failures=U['failures_files'], u1_compile_fix=U.get('compile_fix_replay'),
         trainset_units=S['units'], trainset_units_per_mode=S['units_per_mode'], trainset_per_class=per, anchor_recall_class_map_v9=rec,
         trainset_rows_without_unit_by_cause=dict(causes), trainset_file_failures_by_mode_reason=dict(fails),
         exclusions_v1_1=S['exclusions_v1_1'], compile_fix=S['compile_fix_replay'], map_warn_files=S['map_warn_files'])
json.dump(V, open(OUT + '/VERIFY_v2.json', 'w'), indent=1)
print(json.dumps(V, indent=1))

"""measure_rules.py - baseline for the rule rewrite (user 2026-12-07: "viết lại bộ rule bắt chính xác cho các lớp từ các nguồn và tài liệu đã có").
Runs UltimateVulnerabilityAnalyzer with a flag set (default = the v9 flags used by the slice builders) on every source file behind the
expanded trainset (pick_by_class/expand_v1/trainset_v1.jsonl.gz minus MUST / exclusions_v1_1 / evalfamily / tokid), keeps every finding with its
pattern_id, maps it to a class (class_map_v9_proposal.ANCHOR; BadRandomness -> Timestamp iff now/block.timestamp on the line), and scores at
FUNCTION level against the human-sourced rows:
  positive row of class c  = detected if a finding of class c lies inside the row's span (ls..le)
  negatives for class c    = rows of class c with role neg_after_fix / neg_verified + OtherLogic hard negatives
Split by family hash: dev (folds 0-2, rules may be tuned on it) / hold (folds 3-4, report only).
Outputs pick_by_class/rules_v10/<tag>/findings.jsonl.gz, per_class.json, per_rule.tsv."""
import os, sys, re, json, gzip, time, signal, hashlib, argparse, collections, multiprocessing as mp
D = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset'; os.chdir(D); sys.path.insert(0, D)
sys.path.insert(0, D + '/external_benchmarks/_runs/v9_all/redteam_labels')
from class_map_v9_proposal import ANCHOR
FLAGS_V9 = dict(ANALYZER_RULES_V4='1', RULES_REEN_V2='1', RULES_REEN_V2_BTIER='none', RULES_TOD_V2='1', RULES_ACC_V2='1', EMIT_SAFE_ANCHORS='0',
                REEN_P4_FIX='1', TOD_T401='1', TOD_G4_COLS='1', AST_OK_COL='1', RULES_DOS_V2='1',
                SOLC_BIN_DIR='/home/deployer/Desktop/projectAI/tools/solc_env/solc_bin', CUDA_VISIBLE_DEVICES='')
CLS = ['IntegerOU', 'Timestamp', 'TOD', 'UnusedReturn', 'DoS', 'AccessControl', 'Reentrancy', 'DoSGas', 'CallToUnknown']
WORK = None
class TO(Exception): pass
def _alarm(*a): raise TO()
_S = None
def _init(extra, work):
    global _S, WORK
    WORK = work; os.environ.update(FLAGS_V9); os.environ.update(extra)
    sys.path.insert(0, '/home/deployer/Desktop/projectAI/tools/solc_env/shim')
    import logging; logging.disable(logging.CRITICAL)
    import v11_repro as V
    from anchor_slicing_integration import AnchorBasedSlicingIntegration
    _S = (V, AnchorBasedSlicingIntegration(window_tokens=800, enable_structural_filter=True))
    os.makedirs(WORK, exist_ok=True); signal.signal(signal.SIGALRM, _alarm)
def cls_of(t, line_text):
    c = ANCHOR.get(t)
    if c == 'Timestamp_if_time_source_else_None': c = 'Timestamp' if re.search(r'\bnow\b|block\.timestamp', line_text) else None
    return 'UnusedReturn' if c == 'UncheckedCall' else c
def job(item):
    sha, text = item; V, S = _S; out = dict(sha=sha, findings=[], fail=None); p = os.path.join(WORK, sha[:16] + '.sol')
    open(p, 'w', encoding='utf-8', errors='surrogateescape').write(text)
    try:
        from vulnerability_analyzer import UltimateVulnerabilityAnalyzer
        signal.alarm(90)
        try: vr = UltimateVulnerabilityAnalyzer(p).analyze_functions() or {}
        finally: signal.alarm(0)
    except TO: out['fail'] = 'timeout'; return out
    except Exception as e: out['fail'] = 'error:' + repr(e)[:80]; return out
    finally:
        if os.path.exists(p): os.remove(p)
    code = V.blank_comments_keep_bytes(text); cl = code.split('\n'); S._orig_to_new_line = None
    for fn, vs in vr.items():
        if not isinstance(vs, (list, tuple)): continue
        for v in vs:
            try: ln = int(S._extract_line_number_enhanced(v, fn, code, cl) or 0)
            except Exception: ln = 0
            t = S._extract_vuln_type(v); lt = cl[ln - 1] if 1 <= ln <= len(cl) else ''
            pid = getattr(v, 'pattern_id', None) if not isinstance(v, dict) else v.get('pattern_id')
            out['findings'].append(dict(fn=fn, line=ln, type=t, cls=cls_of(t, lt), pid=pid, tier=getattr(v, 'label_tier', None) if not isinstance(v, dict) else v.get('label_tier')))
    return out
if __name__ == '__main__':
    ap = argparse.ArgumentParser(); ap.add_argument('--tag', default='baseline_v9'); ap.add_argument('--extra-env', default='{}'); ap.add_argument('--workers', type=int, default=5)
    a = ap.parse_args(); OUT = 'pick_by_class/rules_v10/' + a.tag; os.makedirs(OUT + '/_work', exist_ok=True)
    X = set()
    for p in ('pick_by_class/formal_check_v1/trainset_MUST_EXCLUDE_v1.tsv', 'pick_by_class/exclusions_v1_1.tsv',
              'pick_by_class/expand_v1/exclusions_evalfamily_v1.tsv', 'pick_by_class/expand_v1/exclusions_tokid_v1.tsv'):
        X |= {l.split('\t')[0] for l in open(p) if l.strip()}
    rows = [r for r in map(json.loads, gzip.open('pick_by_class/expand_v1/trainset_v1.jsonl.gz', 'rt')) if r['id'] not in X]
    U2R = collections.defaultdict(set)      # file_sha -> row ids (from the slice builder's own row->file resolution)
    for l in gzip.open('pick_by_class/expand_v1/slices/units.jsonl.gz', 'rt'):
        u = json.loads(l)
        for lb in (u.get('labels') or []) + (u.get('context_of') or []): U2R[u['file_sha']].add(lb['row_id'])
    R2F = {rid: f for f, rs in U2R.items() for rid in rs}
    T = {}
    for l in gzip.open('pick_by_class/slices_v1/_work/files.jsonl.gz', 'rt'):
        r = json.loads(l)
        if r['sha'] in U2R: T[r['sha']] = r['text']
    print('rows', len(rows), 'rows with file', sum(1 for r in rows if r['id'] in R2F), 'files', len(T), flush=True)
    if not os.path.exists(OUT + '/findings.jsonl.gz'):
        t0 = time.time(); n = 0
        with mp.Pool(a.workers, initializer=_init, initargs=(json.loads(a.extra_env), OUT + '/_work'), maxtasksperchild=40) as pool, gzip.open(OUT + '/findings.jsonl.gz', 'wt') as fo:
            for o in pool.imap_unordered(job, sorted(T.items()), chunksize=2):
                fo.write(json.dumps(o) + '\n'); n += 1
                if n % 200 == 0: print(n, '%.1f min' % ((time.time() - t0) / 60), flush=True)
    F = {}
    for l in gzip.open(OUT + '/findings.jsonl.gz', 'rt'): o = json.loads(l); F[o['sha']] = o
    split = lambda r: 'dev' if int(hashlib.md5(str(r.get('family')).encode()).hexdigest(), 16) % 5 < 3 else 'hold'
    res = {s: {c: collections.Counter() for c in CLS} for s in ('dev', 'hold')}
    rule = collections.defaultdict(collections.Counter)
    for r in rows:
        f = R2F.get(r['id']); o = F.get(f)
        if not o or o['fail'] or not r.get('ls'): continue
        ls, le = int(r['ls']), int(r['le']); inside = [x for x in o['findings'] if ls <= x['line'] <= le]
        c = 'UnusedReturn' if r['cls'] == 'UncheckedCall' else r['cls']; s = split(r)
        if r['role'] == 'pos' and c in CLS:
            hit = any(x['cls'] == c for x in inside); res[s][c]['TP' if hit else 'FN'] += 1
            for pid in {x['pid'] for x in inside if x['cls'] == c}: rule[(s, c, pid)]['TP'] += 1
        targets = CLS if r['cls'] == 'OtherLogic' else ([c] if r['role'] in ('neg_after_fix', 'neg_verified') and c in CLS else [])
        for t in targets:
            hit = [x for x in inside if x['cls'] == t]; res[s][t]['FP' if hit else 'TN'] += 1
            for pid in {x['pid'] for x in hit}: rule[(s, t, pid)]['FP'] += 1
    per = {}
    for s in res:
        for c, k in res[s].items():
            per['%s|%s' % (s, c)] = dict(k, recall=round(k['TP'] / max(1, k['TP'] + k['FN']), 3), precision=round(k['TP'] / (k['TP'] + k['FP']), 3) if k['TP'] + k['FP'] else None)
    json.dump(per, open(OUT + '/per_class.json', 'w'), indent=1)
    with open(OUT + '/per_rule.tsv', 'w') as fo:
        fo.write('split\tclass\tpattern_id\tTP\tFP\tprecision\n')
        for (s, c, pid), k in sorted(rule.items(), key=lambda x: (x[0][0], x[0][1], -x[1]['TP'])):
            fo.write('%s\t%s\t%s\t%d\t%d\t%s\n' % (s, c, pid, k['TP'], k['FP'], round(k['TP'] / max(1, k['TP'] + k['FP']), 3)))
    print('split|class            TP   FN   FP    TN  recall precision')
    for k, v in per.items(): print('%-22s %4d %4d %4d %5d  %5s  %s' % (k, v.get('TP', 0), v.get('FN', 0), v.get('FP', 0), v.get('TN', 0), v['recall'], v['precision']))

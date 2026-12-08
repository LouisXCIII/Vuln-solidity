"""ext_measure.py - anchor recall and per-rule lift on an EXTERNAL benchmark with line-level ground truth.

Why this exists. rules_v10/measure_rules.py can only run where the private trainset lives, and its negative pool is the
OtherLogic rows, whose status as negatives is asserted rather than checked (see rules_v11/README.md section 1). A public
benchmark annotated at line level gives an independent read of the one number the pipeline's design depends on - does an
anchor of the right class land in the vulnerable function - with ground truth nobody in this project produced.

SmartBugs-curated is used because the project's own protocol already names it a check set for numbers
(rules_v10/RULES_Reentrancy.md section 6.2) while forbidding it as training data (pick_by_class/HANDOFF.md section 5).
This script only reads it.

What is measured, per annotated (function, class):
  L1  an anchor of the SAME class lands inside the function span            <- RULES_*.md "recall"
  L2  an anchor of ANY class lands inside the span (region found, class wrong)
  L1_line / L2_line  the same, but the anchor must be within --tol lines of the annotated line itself
Per rule, over functions carrying no annotation of that class:
  fpr = share of those functions the rule fires in;  lift = recall / fpr

Caveat stated up front: the unannotated functions of a curated benchmark are not verified clean either. They are the
standard denominator for this benchmark, and the same contamination that inflates fpr deflates lift, so lift stays a lower
bound. The point of this run is L1/L2, which do not depend on the negative pool at all.

Usage (from the dataset root, with the analyzer's production flags set - see run_ext_smartbugs.sh):
  python3 -I pick_by_class/rules_v11/ext_measure.py --bench /path/to/smartbugs-curated --out-tag sbcurated
"""
import os, sys, re, json, gzip, time, signal, argparse, collections, multiprocessing as mp

for _k, _v in dict(PIPELINE_FIX_V3='1', PIPELINE_FIX_V3_PARSEONLY='1', PIPELINE_SLICE_TRIM='1',
                   PIPELINE_INTERPROC_BUDGET='160').items():
    os.environ.setdefault(_k, _v)                      # same pinning as v11_repro, without pulling in the tokenizer

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import _common_v11 as C

# dataset category -> CL10, as in the project's own mapping notes (DATASET_RESEARCH section 6).
# unchecked_low_level_calls lands on UncheckedCall, which norm_cls merges into UnusedReturn, matching measure_rules.py.
CAT2CLS = {'access_control': 'AccessControl', 'arithmetic': 'IntegerOU', 'denial_of_service': 'DoS',
           'front_running': 'TOD', 'reentrancy': 'Reentrancy', 'time_manipulation': 'Timestamp',
           'bad_randomness': 'Timestamp', 'unchecked_low_level_calls': 'UnusedReturn',
           # Salzano 2025 spells two of them differently
           'denial_service': 'DoS', 'unchecked_low_calls': 'UnusedReturn'}
SKIP_CAT = {'short_addresses', 'other'}


def load_gt(bench, kind):
    """-> [{'path': relative .sol path, 'vulnerabilities': [{'lines': [...], 'category': str}]}]

    smartbugs: vulnerabilities.json as shipped.
    salzano:   csvs/sample_of_interest.csv, where `tag` is the line-level ground truth, written as
               '<line>: <category>; <line>: <category>;' and 'no' / 'no;' for a contract with no finding in the
               taxonomy. A 'no' contract is kept with an empty vulnerability list: it contributes only to the
               negative pool, which is the point of the zeus_safe partition. The paper's own caveat applies - 'no'
               means no finding in this taxonomy, not proven safe.
    """
    if kind == 'smartbugs':
        return json.load(open(os.path.join(bench, 'vulnerabilities.json')))
    import csv as _csv
    DIRS = {'smartbugs_results': 'sb_results_contracts', 'zeus_vulnerable': 'zeus_vulnerable_contracts',
            'zeus_safe': 'zeus_safe_contracts', 'smartbugs_curated': 'smartbugs_curated'}
    out = []
    with open(os.path.join(bench, 'csvs', 'sample_of_interest.csv')) as fh:
        for r in _csv.DictReader(fh):
            d = DIRS.get(r['label'])
            if not d:
                continue
            rel = os.path.join('contracts', d, r['contract'] + '.sol')
            byc = collections.defaultdict(list)
            for m in re.finditer(r'(\d+)\s*:\s*([a-z_]+)', r['tag'] or ''):
                byc[m.group(2)].append(int(m.group(1)))
            out.append(dict(path=rel, partition=r['label'],
                            vulnerabilities=[dict(lines=sorted(set(v)), category=k) for k, v in byc.items()]))
    return out


class TO(Exception):
    pass


def _alarm(*a):
    raise TO()


_S = None


def _init(root):
    global _S
    sys.path.insert(0, root)
    os.chdir(root)
    import logging
    logging.disable(logging.CRITICAL)
    import secondAnalyzer as SA
    from label_unified_v9 import blank_comments_keep_bytes
    from anchor_slicing_integration import AnchorBasedSlicingIntegration
    sys.path.insert(0, root + '/external_benchmarks/_runs/v9_all/redteam_labels')
    from class_map_v9_proposal import ANCHOR
    _S = (SA, blank_comments_keep_bytes, AnchorBasedSlicingIntegration(window_tokens=800, enable_structural_filter=True),
          ANCHOR)
    signal.signal(signal.SIGALRM, _alarm)


def line_index(text):
    """byte offset -> 1-based line. solc `src` offsets are byte offsets into the UTF-8 source."""
    b = text.encode('utf-8', 'surrogateescape')
    starts = [0]
    for i, ch in enumerate(b):
        if ch == 0x0A:
            starts.append(i + 1)
    return b, starts


def off2line(starts, off):
    lo, hi = 0, len(starts) - 1
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if starts[mid] <= off:
            lo = mid
        else:
            hi = mid - 1
    return lo + 1


def walk(node):
    """Yield every dict node of a solc AST, compact or legacy."""
    if isinstance(node, dict):
        yield node
        for k in ('nodes', 'children', 'body', 'statements', 'declarations', 'parameters', 'returnParameters'):
            v = node.get(k)
            if isinstance(v, list):
                for x in v:
                    yield from walk(x)
            elif isinstance(v, dict):
                yield from walk(v)
        for v in node.values():
            if isinstance(v, list):
                for x in v:
                    if isinstance(x, dict) and ('nodeType' in x or 'name' in x):
                        yield from walk(x)
    elif isinstance(node, list):
        for x in node:
            yield from walk(x)


def func_spans(ast, starts):
    """-> [(name, first_line, last_line)] for every FunctionDefinition / ModifierDefinition in the AST."""
    out, seen = [], set()
    for n in walk(ast):
        t = n.get('nodeType') or n.get('name')
        if t not in ('FunctionDefinition', 'ModifierDefinition', 'ConstructorDefinition'):
            continue
        src = n.get('src')
        if not src:
            continue
        try:
            o, ln, _f = (int(x) for x in str(src).split(':'))
        except Exception:
            continue
        if (o, ln) in seen:
            continue
        seen.add((o, ln))
        nm = n.get('name') or (n.get('attributes') or {}).get('name') or '?'
        out.append((nm, off2line(starts, o), off2line(starts, max(o, o + ln - 1))))
    return out


def job(item):
    path, text = item
    SA, blankfn, S, ANCHOR = _S
    out = dict(path=path, fail=None, spans=[], findings=[], solc=None, parse_only=None)
    try:
        signal.alarm(120)
        try:
            comp, ver = SA.compile_with_correct_solidity_version(text)
        finally:
            signal.alarm(0)
        first = next(iter(comp.values())) if comp else None
        ast = first.get('ast') if first else None
        out['solc'] = str(ver)
        out['parse_only'] = bool(first.get('parse_only')) if first else None
    except TO:
        out['fail'] = 'compile_timeout'
        return out
    except Exception as e:
        out['fail'] = 'compile_error:' + repr(e)[:80]
        return out
    _b, starts = line_index(text)
    if ast:
        try:
            out['spans'] = func_spans(ast, starts)
        except Exception as e:
            out['fail'] = 'span_error:' + repr(e)[:60]
    else:
        out['fail'] = 'no_ast'
    import tempfile
    f = tempfile.NamedTemporaryFile('w', suffix='.sol', delete=False, encoding='utf-8', errors='surrogateescape')
    f.write(text)
    f.close()
    try:
        from vulnerability_analyzer import UltimateVulnerabilityAnalyzer
        signal.alarm(150)
        try:
            vr = UltimateVulnerabilityAnalyzer(f.name).analyze_functions() or {}
        finally:
            signal.alarm(0)
    except TO:
        out['fail'] = (out['fail'] or '') + '|analyzer_timeout'
        return out
    except Exception as e:
        out['fail'] = (out['fail'] or '') + '|analyzer_error:' + repr(e)[:80]
        return out
    finally:
        os.unlink(f.name)
    code = blankfn(text)
    cl = code.split('\n')
    S._orig_to_new_line = None
    for fn, vs in vr.items():
        if not isinstance(vs, (list, tuple)):
            continue
        for v in vs:
            try:
                ln = int(S._extract_line_number_enhanced(v, fn, code, cl) or 0)
            except Exception:
                ln = 0
            t = S._extract_vuln_type(v)
            lt = cl[ln - 1] if 1 <= ln <= len(cl) else ''
            c = ANCHOR.get(t)
            if c == 'Timestamp_if_time_source_else_None':
                c = 'Timestamp' if re.search(r'\bnow\b|block\.timestamp', lt) else None
            pid = getattr(v, 'pattern_id', None) if not isinstance(v, dict) else v.get('pattern_id')
            out['findings'].append(dict(fn=fn, line=ln, type=t, cls=C.norm_cls(c) if c else None, pid=pid,
                                        tier=getattr(v, 'label_tier', None) if not isinstance(v, dict) else v.get('label_tier')))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--bench', required=True, help='benchmark checkout')
    ap.add_argument('--bench-kind', default='smartbugs', choices=['smartbugs', 'salzano'])
    ap.add_argument('--partition', default=None, help='salzano only: restrict to one label, e.g. zeus_vulnerable')
    ap.add_argument('--out-tag', default='sbcurated')
    ap.add_argument('--workers', type=int, default=4)
    ap.add_argument('--tol', type=int, default=2, help='line tolerance for the line-level variant')
    ap.add_argument('--root', default=os.environ.get('DATASET_ROOT', C.D))
    ap.add_argument('--map-variant', default='v9', choices=['v9', 'spec'],
                    help="v9 = class_map_v9_proposal.ANCHOR as it stands. spec = that map corrected to match the project's "
                         "own rule spec: BadRandomness maps to Timestamp on ANY block-metadata source, not only now/"
                         "block.timestamp (RULES_WEAK_LABELS_99_PLAN section 4.9 TS_RANDOMNESS = 'block metadata -> hash/"
                         "modulo -> winner/amount'), and DoSGas counts for a DoS annotation on benchmarks whose taxonomy "
                         "does not split the two (SmartBugs-curated has one denial_of_service category).")
    a = ap.parse_args()
    BLOCKMETA = re.compile(r'\bnow\b|block\.(timestamp|number|difficulty|coinbase|prevrandao|blockhash)|\bblockhash\s*\(')
    POOL = {'DoS': {'DoS', 'DoSGas'}} if a.map_variant == 'spec' else {}

    GT = load_gt(a.bench, a.bench_kind)
    if a.partition:
        GT = [e for e in GT if e.get('partition') == a.partition]
    items = []
    for e in GT:
        p = os.path.join(a.bench, e['path'])
        if os.path.exists(p):
            items.append((e['path'], open(p, encoding='utf-8', errors='surrogateescape').read()))
    GT = [e for e in GT if os.path.exists(os.path.join(a.bench, e['path']))]
    print('benchmark %s: %d contracts in ground truth, %d readable' % (a.bench_kind, len(GT), len(items)), flush=True)
    if a.bench_kind == 'salzano':
        print('  partitions: ' + ', '.join('%s=%d' % kv for kv in
              collections.Counter(e.get('partition') for e in GT).most_common()), flush=True)
        print('  contracts with no annotation (negative pool): %d'
              % sum(1 for e in GT if not e['vulnerabilities']), flush=True)

    OUT = os.path.join(a.root, 'pick_by_class/rules_v11', a.out_tag)
    os.makedirs(OUT, exist_ok=True)
    cache = os.path.join(OUT, 'ext_findings.jsonl.gz')
    if os.path.exists(cache):
        R = {o['path']: o for o in map(json.loads, gzip.open(cache, 'rt'))}
        print('reusing %s (%d files)' % (cache, len(R)), flush=True)
    else:
        R, t0 = {}, time.time()
        with mp.Pool(a.workers, initializer=_init, initargs=(a.root,), maxtasksperchild=20) as pool, \
                gzip.open(cache, 'wt') as fo:
            for i, o in enumerate(pool.imap_unordered(job, items, chunksize=1), 1):
                R[o['path']] = o
                fo.write(json.dumps(o) + '\n')
                if i % 20 == 0:
                    print('  %d/%d  %.1f min' % (i, len(items), (time.time() - t0) / 60), flush=True)
        print('analysed %d files in %.1f min' % (len(R), (time.time() - t0) / 60), flush=True)

    # ---------------------------------------------------------------- scoring
    cls_count = collections.Counter()
    res = collections.defaultdict(collections.Counter)          # cls -> Counter
    rule = collections.defaultdict(collections.Counter)         # (cls,pid) -> TP/FP
    negfn = collections.Counter()                               # cls -> number of unannotated functions
    fails = collections.Counter()
    solcs, pos_rows, miss_rows, lf_rows = collections.Counter(), [], [], []

    for e in GT:
        o = R.get(e['path'])
        if o is None:
            continue
        if o['fail']:
            fails[str(o['fail']).split(':')[0].split('|')[0]] += 1
        solcs[str(o['solc']) + ('/parse_only' if o['parse_only'] else '')] += 1
        spans = o['spans']
        F = o['findings']
        if a.map_variant == 'spec':
            F = [dict(x) for x in F]
            lines = open(os.path.join(a.bench, e['path']), encoding='utf-8', errors='surrogateescape').read().split('\n')
            for x in F:
                if x['cls'] is None and x['type'] == 'BadRandomness':
                    lt = lines[x['line'] - 1] if 1 <= x['line'] <= len(lines) else ''
                    if BLOCKMETA.search(lt):
                        x['cls'] = 'Timestamp'
        # ground truth -> (function span, class)
        ann = collections.defaultdict(set)                      # (fs,fe) -> {cls}
        outside = collections.Counter()
        for v in e['vulnerabilities']:
            c = CAT2CLS.get(v['category'])
            if not c:
                if v['category'] not in SKIP_CAT:
                    outside['unmapped_' + v['category']] += 1
                continue
            for ln in v['lines']:
                hit = [(s, t) for _n, s, t in spans if s <= ln <= t]
                if not hit:
                    res[c]['ann_outside_function'] += 1
                    continue
                s, t = min(hit, key=lambda st: st[1] - st[0])   # tightest enclosing span
                ann[(s, t)].add(c)
                res[c]['_lines'] += 1
                ann.setdefault((s, t), set()).add(c)
                res[c].setdefault
        # annotated functions
        for (s, t), cs in ann.items():
            inside = [x for x in F if s <= x['line'] <= t]
            for c in cs:
                cls_count[c] += 1
                k = res[c]
                k['pos'] += 1
                acc = POOL.get(c, {c})
                same = [x for x in inside if x['cls'] in acc]
                if same:
                    k['L1'] += 1
                    for pid in {x['pid'] for x in same}:
                        rule[(c, pid)]['TP'] += 1
                else:
                    miss_rows.append(dict(path=e['path'], span=[s, t], cls=c,
                                          other=sorted({str(x['cls']) for x in inside if x['cls']})))
                if inside:
                    k['L2'] += 1
                lns = [ln for v in e['vulnerabilities'] if CAT2CLS.get(v['category']) == c
                       for ln in v['lines'] if s <= ln <= t]
                if any(any(abs(x['line'] - ln) <= a.tol for ln in lns) for x in same):
                    k['L1_line'] += 1
                if any(any(abs(x['line'] - ln) <= a.tol for ln in lns) for x in inside):
                    k['L2_line'] += 1
                pos_rows.append(dict(path=e['path'], span=[s, t], cls=c, L1=bool(same), L2=bool(inside),
                                     pids=sorted({str(x['pid']) for x in same})))
        # one LF row per function: what every rule said, and what the ground truth says. This is the
        # labelling-function matrix a Dawid-Skene / Snorkel label model consumes (RULES_WEAK_LABELS_99_PLAN section 5).
        for _n, s, t in spans:
            inside = [x for x in F if s <= x['line'] <= t]
            lf_rows.append(dict(path=e['path'], partition=e.get('partition'), span=[s, t], fn=_n,
                                gold=sorted(ann.get((s, t), set())),
                                fired=sorted({'%s/%s' % (x['cls'], x['pid']) for x in inside if x['cls']}),
                                fired_nocls=sorted({'%s/%s' % (x['type'], x['pid']) for x in inside if not x['cls']})))
        # negatives: every function with no annotation of class c
        for _n, s, t in spans:
            inside = [x for x in F if s <= x['line'] <= t]
            for c in set(CAT2CLS.values()):
                if c in ann.get((s, t), set()):
                    continue
                negfn[c] += 1
                for pid in {x['pid'] for x in inside if x['cls'] in POOL.get(c, {c})}:
                    rule[(c, pid)]['FP'] += 1

    print('\nsolc versions chosen: ' + ', '.join('%s=%d' % kv for kv in solcs.most_common()))
    print('failures: %s' % (dict(fails) or 'none'))
    print('\n--- anchor recall on annotated functions (SmartBugs-curated, line-level ground truth)')
    H = '%-14s %5s %7s %7s %12s %12s %s' % ('class', 'npos', 'L1', 'L2', 'L1_line', 'L2_line', 'Wilson95(L1)')
    print(H); print('-' * len(H))
    tot = collections.Counter()
    for c in sorted(res, key=lambda x: -res[x]['pos']):
        k = res[c]
        if not k['pos']:
            continue
        tot.update(k)
        lo, hi = C.wilson(k['L1'], k['pos'])
        print('%-14s %5d %7s %7s %12s %12s [%.2f, %.2f]' % (
            c, k['pos'], C.fmt(k['L1'] / k['pos']), C.fmt(k['L2'] / k['pos']),
            C.fmt(k['L1_line'] / k['pos']), C.fmt(k['L2_line'] / k['pos']), lo, hi))
    if tot['pos']:
        lo, hi = C.wilson(tot['L1'], tot['pos'])
        print('%-14s %5d %7s %7s %12s %12s [%.2f, %.2f]' % (
            'ALL', tot['pos'], C.fmt(tot['L1'] / tot['pos']), C.fmt(tot['L2'] / tot['pos']),
            C.fmt(tot['L1_line'] / tot['pos']), C.fmt(tot['L2_line'] / tot['pos']), lo, hi))
    if tot['ann_outside_function']:
        print('annotated lines outside any function span: %d' % tot['ann_outside_function'])

    print('\n--- per rule (TP over annotated functions of the class, FP over functions with no annotation of it)')
    H2 = '%-14s %-24s %5s %6s %7s %8s %7s %7s %10s' % ('class', 'pattern_id', 'TP', 'FP', 'recall', 'fpr', 'lift', 'prec', 'prec_lcb95')
    print(H2); print('-' * len(H2))
    rl = []
    for (c, pid), k in sorted(rule.items(), key=lambda x: (x[0][0], -x[1]['TP'])):
        if not k['TP'] and k['FP'] < 5:
            continue
        npos, nneg = res[c]['pos'], negfn[c]
        rec = k['TP'] / npos if npos else None
        fpr = k['FP'] / nneg if nneg else None
        lift = (rec / fpr) if (rec and fpr) else (float('inf') if rec and fpr == 0 else None)
        prec = k['TP'] / (k['TP'] + k['FP']) if k['TP'] + k['FP'] else None
        lcb = C.cp_lower(k['TP'], k['TP'] + k['FP']) if k['TP'] + k['FP'] else None
        rl.append(dict(cls=c, pid=pid, TP=k['TP'], FP=k['FP'], n_pos=npos, n_neg=nneg, recall=rec, fpr=fpr,
                       lift=None if lift == float('inf') else lift, lift_inf=lift == float('inf'),
                       prec=prec, prec_lcb95=lcb))
        print('%-14s %-24s %5d %6d %7s %8s %7s %7s %10s' % (
            c, str(pid)[:24], k['TP'], k['FP'], C.fmt(rec), C.fmt(fpr, 4),
            'inf' if lift == float('inf') else C.fmt(lift, 1), C.fmt(prec), C.fmt(lcb)))
    print('\nunannotated-function pool per class: ' + ', '.join('%s=%d' % (c, negfn[c]) for c in sorted(negfn)))

    json.dump(dict(per_class={c: dict(res[c]) for c in res}, per_rule=rl, neg_pool=dict(negfn),
                   solc=dict(solcs), fails=dict(fails), tol=a.tol, bench=a.bench, bench_kind=a.bench_kind,
                   partition=a.partition, map_variant=a.map_variant,
                   rules_v10=os.environ.get('RULES_V10', '0')),
              open(os.path.join(OUT, 'ext_report_%s.json' % a.map_variant), 'w'), indent=1)
    json.dump(pos_rows, open(os.path.join(OUT, 'ext_positives_%s.json' % a.map_variant), 'w'), indent=1)
    json.dump(miss_rows, open(os.path.join(OUT, 'ext_misses_%s.json' % a.map_variant), 'w'), indent=1)
    with gzip.open(os.path.join(OUT, 'ext_lf_%s.jsonl.gz' % a.map_variant), 'wt') as fo:
        for r in lf_rows:
            fo.write(json.dumps(r) + '\n')
    print('LF matrix: %d functions, %d with a gold class' % (len(lf_rows), sum(1 for r in lf_rows if r['gold'])))
    print('\nmap variant: %s' % a.map_variant)
    print('wrote %s/{ext_report,ext_positives,ext_misses}_%s.json' % (OUT, a.map_variant))


if __name__ == '__main__':
    main()

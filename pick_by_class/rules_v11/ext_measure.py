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
                   ERA_DOWNCONV='1',
                   PIPELINE_INTERPROC_BUDGET='160').items():
    os.environ.setdefault(_k, _v)                      # same pinning as v11_repro, without pulling in the tokenizer

# (2026-12-09) The governing rule flags, recorded in the report and printed at startup.
# This guard exists because the SAME error was made twice: a run launched without sourcing
# env_prod.sh silently uses the v1 rule families instead of v10/v11/v12, and the only symptom is a
# quiet regression. v14 lost TOD (0.315 -> 0.022); v17 Salzano lost 72 rules and read ALL 0.911
# instead of 0.946. The second time the cause was shell precedence: in
#     cd X && source env.sh && nohup A &
#     nohup B &
# the `&` backgrounds the whole first chain, so B runs in a parent shell that never sourced env.sh.
# A mis-flagged run must be detectable from its own output, not by diffing rule tables afterwards.
PROD_FLAGS = ('RULES_V10', 'RULES_V11', 'RULES_ACC_V2', 'RULES_DOS_V2', 'RULES_REEN_V2',
              'RULES_TOD_V2', 'PIPELINE_FIX_V3', 'PIPELINE_FIX_V4', 'ANALYZER_RULES_V4')


def flag_state():
    return {k: os.environ.get(k, '0') for k in PROD_FLAGS}


def warn_if_not_production():
    st = flag_state()
    off = [k for k, v in st.items() if v != '1']
    print('rule flags: ' + ' '.join('%s=%s' % kv for kv in sorted(st.items())), flush=True)
    if off:
        print('*** WARNING: %d production rule flag(s) are NOT set: %s' % (len(off), ', '.join(off)),
              flush=True)
        print('*** The v1 rule families will run instead of v10/v11/v12 and the numbers will NOT be '
              'comparable. Source pick_by_class/rules_v11/env_prod.sh in the SAME shell.', flush=True)
    return st


HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import _common_v11 as C

# dataset category -> CL10, as in the project's own mapping notes (DATASET_RESEARCH section 6).
# unchecked_low_level_calls lands on UncheckedCall, which norm_cls merges into UnusedReturn, matching measure_rules.py.
CAT2CLS = {'access_control': 'AccessControl', 'arithmetic': 'IntegerOU', 'denial_of_service': 'DoS',
           'front_running': 'TOD', 'reentrancy': 'Reentrancy', 'time_manipulation': 'Timestamp',
           'bad_randomness': 'Timestamp', 'unchecked_low_level_calls': 'UnusedReturn',
           # Salzano 2025 spells two of them differently
           'denial_service': 'DoS', 'unchecked_low_calls': 'UnusedReturn',
           # DAppSCAN is SWC-typed, so its categories are the SWC ids themselves. The mapping follows the SWC
           # registry's own definitions; the ones that fall outside CL10 are listed in SKIP_CAT below rather than
           # dropped silently, so the unmapped_* counters stay meaningful.
           'SWC-101': 'IntegerOU',            # Integer Overflow and Underflow
           'SWC-107': 'Reentrancy',           # Reentrancy
           'SWC-104': 'UnusedReturn',         # Unchecked Call Return Value
           'SWC-114': 'TOD',                  # Transaction Order Dependence
           'SWC-116': 'Timestamp',            # Block values as a proxy for time
           'SWC-120': 'Timestamp',            # Weak Sources of Randomness from Chain Attributes
           'SWC-128': 'DoSGas',               # DoS With Block Gas Limit
           'SWC-126': 'DoSGas',               # Insufficient Gas Griefing
           'SWC-134': 'DoSGas',               # Message call with hardcoded gas amount
           'SWC-113': 'DoS',                  # DoS with Failed Call
           'SWC-105': 'AccessControl',        # Unprotected Ether Withdrawal
           'SWC-106': 'AccessControl',        # Unprotected SELFDESTRUCT Instruction
           'SWC-115': 'AccessControl',        # Authorization through tx.origin
           'SWC-124': 'AccessControl',        # Write to Arbitrary Storage Location
           'SWC-112': 'CallToUnknown'}        # Delegatecall to Untrusted Callee
# Outside CL10 on purpose. The first group is code quality or compiler hygiene (not a vulnerability in our taxonomy);
# the second is a real weakness class our heads do not cover, so counting it would depress recall for no reason.
SKIP_CAT = {'short_addresses', 'other',
            'SWC-135', 'SWC-102', 'SWC-103', 'SWC-100', 'SWC-131', 'SWC-108', 'SWC-119', 'SWC-129', 'SWC-111',
            'SWC-125', 'SWC-118', 'SWC-109',
            'SWC-123', 'SWC-110', 'SWC-122', 'SWC-117', 'SWC-133', 'SWC-121', 'SWC-132'}


def load_gt(bench, kind):
    """-> [{'path': relative .sol path, 'vulnerabilities': [{'lines': [...], 'category': str}]}]

    smartbugs: vulnerabilities.json as shipped.
    salzano:   csvs/sample_of_interest.csv, where `tag` is the line-level ground truth, written as
               '<line>: <category>; <line>: <category>;' and 'no' / 'no;' for a contract with no finding in the
               taxonomy. A 'no' contract is kept with an empty vulnerability list: it contributes only to the
               negative pool, which is the point of the zeus_safe partition. The paper's own caveat applies - 'no'
               means no finding in this taxonomy, not proven safe.
    dappscan:  DAppSCAN-source/SWCsource/**/<Contract>.json, one file per annotated .sol, shaped
               {"filePath": "DAppSCAN-source/contracts/<audit>/<repo>/.../X.sol",
                "SWCs": [{"category": "SWC-107-Reentrancy", "function": "withdraw", "lineNumber": "L120 - L135"}]}
               filePath is relative to the repository root, so `bench` must be the clone root.
               partition = the audit directory name (<firm>-<project>), which is the right grouping unit here:
               files inside one audited DApp are near-duplicates of each other, so a dev/hold split must cut
               between audits, not between files (HANDOFF.md section 2).
    """
    if kind == 'smartbugs':
        return json.load(open(os.path.join(bench, 'vulnerabilities.json')))
    if kind == 'dappscan':
        return _load_gt_dappscan(bench)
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


# DAppSCAN's lineNumber is free text written by annotators, so it has to be parsed defensively. The formats actually
# present in the 948 files (counted, not guessed): 'L12' (895), 'L12 - L30' (299), 'L12-30' (213), 'L12-L30' (148),
# '12' (10), 'L12,13' / 'L12、13、14' / 'L12, L30' (~25), 'L12-30,40-50' (3), 'all contract' and 'L12,all contract' (9),
# plus a few with trailing spaces. 'all contract' is file-level and carries no line, so it is reported separately
# instead of being turned into a line range.
_DS_SEP = re.compile(r'[,;，、]')
_DS_RANGE = re.compile(r'^L?\s*(\d+)\s*-\s*L?\s*(\d+)$')
_DS_NUM = re.compile(r'L?\s*(\d+)')
_DS_SWCTOK = re.compile(r'SWC[-\s]*\d+', re.I)


def _dappscan_lines(raw, max_range):
    """-> (sorted line numbers, n_file_level, n_range_too_wide, per-piece line groups)

    A range longer than max_range lines is dropped, not expanded: the paper says lineNumber 'may include multiple
    lines of codes or even the whole Solidity file', and expanding a whole-file range would mark every function in
    the file as annotated, which would silently inflate L1. Those are counted so the loss is visible.
    """
    lines, filelvl, wide, groups = set(), 0, 0, []
    for piece in _DS_SEP.split(str(raw or '')):
        p = piece.strip()
        if not p:
            continue
        if 'contract' in p.lower() or 'file' in p.lower():
            filelvl += 1
            continue
        # G39. Four entries give the marker comment itself as the location, e.g.
        # '// SWC-114-Transaction Order Dependence'. The SWC number is not a line number, and reading
        # it as one placed an annotation at line 104 of the file (inside `allowance`) instead of the
        # `transfer` its own function field names. Drop the taxonomy token before looking for digits.
        p = _DS_SWCTOK.sub(' ', p).strip(' \t:;.-/')
        if not p:
            filelvl += 1
            continue
        m = _DS_RANGE.match(p)
        if m:
            a, b = int(m.group(1)), int(m.group(2))
            # 'L120-35' means L120 to L135: a short second number is a suffix of the first, not a line before it.
            if b < a:
                s = str(a)
                b = int(s[:len(s) - len(m.group(2))] + m.group(2)) if len(m.group(2)) < len(s) else b
            if b < a:
                a, b = b, a
            if b - a + 1 > max_range:
                wide += 1
                continue
            lines.update(range(a, b + 1))
            groups.append(sorted(set(range(a, b + 1))))
            continue
        got = _DS_NUM.findall(p)
        if got:
            lines.update(int(x) for x in got)
            groups.append(sorted({int(x) for x in got}))
        else:
            filelvl += 1
    return sorted(lines), filelvl, wide, groups


def _load_gt_dappscan(bench, max_range=50):
    import glob
    out, stats = [], collections.Counter()
    for jp in sorted(glob.glob(os.path.join(bench, 'DAppSCAN-source', 'SWCsource', '**', '*.json'), recursive=True)):
        try:
            d = json.load(open(jp, encoding='utf-8', errors='replace'))
        except Exception:
            stats['json_unreadable'] += 1
            continue
        fp = (d.get('filePath') or '').lstrip('./')
        if not fp.endswith('.sol'):
            stats['no_sol_path'] += 1
            continue
        parts = fp.split('/')
        # DAppSCAN-source/contracts/<firm>-<project>/... -> partition is the audit directory
        audit = parts[2] if len(parts) > 2 else '?'
        byc = collections.defaultdict(lambda: (set(), set(), []))
        for s in d.get('SWCs') or []:
            cat = str(s.get('category') or '')
            m = re.match(r'(SWC-\d+)', cat)
            if not m:
                stats['category_unparsed'] += 1
                continue
            lines, filelvl, wide, groups = _dappscan_lines(s.get('lineNumber'), max_range)
            stats['ann_total'] += 1
            stats['ann_file_level'] += bool(filelvl)
            stats['ann_range_too_wide'] += bool(wide)
            fn = s.get('function')
            fn = None if fn in (None, '', 'N/A', 'n/a') else str(fn).strip()
            ls, fns, grp = byc[m.group(1)]
            ls.update(lines)
            # One `lineNumber` piece = one place the auditor pointed at, kept with the name THAT entry
            # gives, so the matcher can tell a region ('L39-L57', one finding) from a list of places
            # ('L61, 68, 76', three findings). G38: merging them into one line set per class made a
            # region that straddles several functions look like several annotations.
            grp.extend(dict(lines=g, fn=fn) for g in groups)
            if fn:
                fns.add(fn)
            if not lines and not fn:
                stats['ann_no_location'] += 1
        out.append(dict(path=fp, partition=audit, swc_json=os.path.relpath(jp, bench),
                        vulnerabilities=[dict(lines=sorted(ls), category=k, fns=sorted(fns), groups=grp)
                                         for k, (ls, fns, grp) in byc.items()]))
    print('  dappscan ground truth: ' + ', '.join('%s=%d' % kv for kv in sorted(stats.items())), flush=True)
    return out


def run_pool(items, workers, root, fo, hard_timeout, batch, clean=False):
    """Analyse `items` with a HARD per-batch deadline, writing each result to `fo` as it arrives.

    Why not pool.imap_unordered. job() guards itself with signal.alarm, but a Python signal handler only runs
    between bytecodes, so an alarm cannot interrupt a single long-running `re` call - and the analyzer is built out
    of large regexes. On the Salzano run two workers backtracked inside one regex for 24 minutes of CPU each; the
    alarm never fired, maxtasksperchild never recycled them, and imap_unordered waits for every task, so the whole
    run could not finish with 22 of 2182 files outstanding.

    So the deadline is enforced from the parent, where it cannot be blocked: each batch gets its own pool, and
    whatever has not returned by the deadline is recorded as a hard_timeout failure before the pool is terminated.
    A wedged file therefore costs one batch's deadline and is visible in the fails table, instead of hanging the run.
    """
    R, t0, done = {}, time.time(), 0
    batch = batch or max(workers * 4, 16)
    for i in range(0, len(items), batch):
        chunk = items[i:i + batch]
        pool = mp.Pool(workers, initializer=_init, initargs=(root, clean), maxtasksperchild=20)
        try:
            futs = [(it[0], pool.apply_async(job, (it,))) for it in chunk]
            deadline = time.time() + hard_timeout
            for path, fut in futs:
                try:
                    o = fut.get(timeout=max(1.0, deadline - time.time()))
                except Exception as exc:
                    o = dict(path=path, fail='hard_timeout:' + type(exc).__name__,
                             spans=[], findings=[], solc=None, parse_only=None)
                R[o['path']] = o
                fo.write(json.dumps(o) + '\n')
                done += 1
                if done % 20 == 0:
                    fo.flush()
                    print('  %d/%d  %.1f min' % (done, len(items), (time.time() - t0) / 60), flush=True)
        finally:
            pool.terminate()
            pool.join()
        fo.flush()
    return R


class TO(Exception):
    pass


def _alarm(*a):
    raise TO()


_S = None


def _init(root, clean=False):
    global _S, _CLEAN
    _CLEAN = bool(clean)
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


_WALK_KEYS = ('nodes', 'children', 'body', 'statements', 'declarations', 'parameters', 'returnParameters')


def walk(node):
    """Yield every dict node of a solc AST, compact or legacy.

    G24. The generic `node.values()` sweep below used to re-enter the keys the named loop had
    already descended - `children` is both in _WALK_KEYS and in node.values() - so every node was
    visited twice per level and a node at depth d was visited 2**d times. func_spans dedupes by
    `src`, so the result was correct and the cost was exponential in AST depth: one deeply nested
    contract in the sec-bit examined-clean corpus burned 65 min of CPU in here without finishing,
    and func_spans is the one step job() runs outside any signal.alarm window, so nothing stopped
    it. Skipping the named keys in the generic sweep keeps the same reachable set at linear cost.
    """
    if isinstance(node, dict):
        yield node
        for k in _WALK_KEYS:
            v = node.get(k)
            if isinstance(v, list):
                for x in v:
                    yield from walk(x)
            elif isinstance(v, dict):
                yield from walk(v)
        for k, v in node.items():
            if k in _WALK_KEYS:
                continue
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
        # In a legacyAST (solc < 0.8, and the 0.4.x parse-only fallback) node['name'] holds the NODE
        # TYPE and the function's name lives in attributes.name. The old `n.get('name') or ...`
        # short-circuited on 'FunctionDefinition' and never read attributes, so every legacy-AST file
        # got span names like 'FunctionDefinition' - which silently disabled ext_measure's own
        # ann_placed_by_function_name fallback for those files, and made the dfhl_v1 entry-point
        # matching locate 0 of 2.
        raw = n.get('name')
        nm = (n.get('attributes') or {}).get('name') if (not raw or raw == t) else raw
        nm = nm or '?'
        out.append((nm, off2line(starts, o), off2line(starts, max(o, o + ln - 1))))
    return out


_CLEAN = False


def job(item):
    path, text = item
    SA, blankfn, S, ANCHOR = _S
    if _CLEAN:
        # The pipeline's own cleaning stage (sol -> clean -> compiler -> ...). blank_comments_keep_bytes replaces
        # every comment byte with a space and keeps newlines, so byte offsets and line numbers are unchanged and
        # solc `src` offsets stay valid. Needed on DAppSCAN, whose .sol files carry injected
        # '// SWC-xxx-<Name>: Lnnn' comments that name the vulnerability and its line - the answer, in the input.
        text = blankfn(text)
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
        if not ast and os.environ.get('ERA_DOWNCONV') == '1':
            # (2026-12-08) Last resort, and only where every other path already returned no AST, so
            # a file that compiles cannot be affected. 81 of DAppSCAN's 948 files reach here and
            # strand 57 CL10 annotations - 12% of the benchmark's locatable annotations never reach a
            # rule at all. See era_downconv.py for why both halves of the existing fallback fail.
            import era_downconv as _ED
            signal.alarm(150)
            try:
                comp2, ver2 = _ED.ast_for(text)
            except Exception:
                comp2, ver2 = None, None
            finally:
                signal.alarm(0)
            if comp2:
                comp, ver = comp2, ver2
                first = next(iter(comp.values()))
                ast = first.get('ast')
                out['solc'] = str(ver) + '/downconv'
                out['parse_only'] = True
                out['downconv'] = True
    except TO:
        out['fail'] = 'compile_timeout'
        return out
    except Exception as e:
        out['fail'] = 'compile_error:' + repr(e)[:80]
        return out
    _b, starts = line_index(text)
    if ast:
        signal.alarm(60)                       # G24: the one step that used to run unguarded
        try:
            out['spans'] = func_spans(ast, starts)
        except TO:
            out['fail'] = 'span_timeout'
        except Exception as e:
            out['fail'] = 'span_error:' + repr(e)[:60]
        finally:
            signal.alarm(0)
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
            _an = UltimateVulnerabilityAnalyzer(f.name)
            _org = os.path.join(os.environ.get('ANCHOR_ORIGIN_ROOT', ''), path)
            if os.environ.get('ANCHOR_ORIGIN_ROOT') and os.path.isfile(_org):
                _an.origin_path = _org      # G85: the temp copy has no neighbours; imports resolve from the real file
            vr = _an.analyze_functions() or {}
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
    ap.add_argument('--bench-kind', default='smartbugs', choices=['smartbugs', 'salzano', 'dappscan'])
    ap.add_argument('--partition', default=None,
                    help='restrict to one partition: a salzano label (e.g. zeus_vulnerable) or a dappscan audit dir')
    ap.add_argument('--dappscan-max-range', type=int, default=50,
                    help='dappscan only: drop a lineNumber range longer than this many lines instead of expanding it, '
                         'since a whole-file range would mark every function as annotated and inflate L1')
    ap.add_argument('--out-tag', default='sbcurated')
    ap.add_argument('--workers', type=int, default=4)
    ap.add_argument('--hard-timeout', type=float, default=600.0,
                    help='seconds a batch may take before the unreturned files are recorded as hard_timeout and the '
                         'pool is replaced; this is the only timeout that works against a wedged regex (see run_pool)')
    ap.add_argument('--batch', type=int, default=0, help='files per pool; 0 = workers * 4')
    ap.add_argument('--clean-input', action='store_true',
                    help="run the pipeline's cleaning stage (label_unified_v9.blank_comments_keep_bytes) on the "
                         "source before compiling and analysing it. Byte-preserving, so line numbers are unchanged. "
                         "Required on DAppSCAN, whose files carry injected SWC comments naming the answer.")
    ap.add_argument('--tol', type=int, default=2, help='line tolerance for the line-level variant')
    ap.add_argument('--root', default=os.environ.get('DATASET_ROOT', C.D))
    ap.add_argument('--map-variant', default='v9', choices=['v9', 'spec'],
                    help="v9 = class_map_v9_proposal.ANCHOR as it stands. spec = that map corrected to match the project's "
                         "own rule spec: BadRandomness maps to Timestamp on ANY block-metadata source, not only now/"
                         "block.timestamp (RULES_WEAK_LABELS_99_PLAN section 4.9 TS_RANDOMNESS = 'block metadata -> hash/"
                         "modulo -> winner/amount'), and DoSGas counts for a DoS annotation on benchmarks whose taxonomy "
                         "does not split the two (SmartBugs-curated has one denial_of_service category).")
    ap.add_argument('--resume', action='store_true',
                    help='analyse the files the cache does not already hold and append them to it. '
                         'Without it an existing cache is reused as-is, as before. Added because the '
                         '2 h background limit kills the Salzano run twice out of twice at ~1900/2182 '
                         'files, and the partial cache then had to be repaired by hand.')
    a = ap.parse_args()
    _flags = warn_if_not_production()
    BLOCKMETA = re.compile(r'\bnow\b|block\.(timestamp|number|difficulty|coinbase|prevrandao|blockhash)|\bblockhash\s*\(')
    POOL = {'DoS': {'DoS', 'DoSGas'}} if a.map_variant == 'spec' else {}

    GT = (_load_gt_dappscan(a.bench, a.dappscan_max_range) if a.bench_kind == 'dappscan'
          else load_gt(a.bench, a.bench_kind))
    if a.partition:
        GT = [e for e in GT if e.get('partition') == a.partition]
    items = []
    for e in GT:
        p = os.path.join(a.bench, e['path'])
        if os.path.exists(p):
            items.append((e['path'], open(p, encoding='utf-8', errors='surrogateescape').read()))
    GT = [e for e in GT if os.path.exists(os.path.join(a.bench, e['path']))]
    print('benchmark %s: %d contracts in ground truth, %d readable' % (a.bench_kind, len(GT), len(items)), flush=True)
    if a.bench_kind in ('salzano', 'dappscan'):
        pc = collections.Counter(e.get('partition') for e in GT)
        print('  partitions: %d; largest: %s' % (len(pc), ', '.join('%s=%d' % kv for kv in pc.most_common(6))),
              flush=True)
        print('  contracts with no annotation (negative pool): %d'
              % sum(1 for e in GT if not e['vulnerabilities']), flush=True)

    OUT = os.path.join(a.root, 'pick_by_class/rules_v11', a.out_tag)
    os.makedirs(OUT, exist_ok=True)
    cache = os.path.join(OUT, 'ext_findings.jsonl.gz')
    R = {}
    if os.path.exists(cache):
        # A gzip truncated by a killed run still yields every complete record before the cut, so read
        # defensively rather than discarding the whole cache.
        try:
            for ln in gzip.open(cache, 'rt'):
                try:
                    o = json.loads(ln)
                except Exception:
                    break
                R[o['path']] = o
        except (EOFError, OSError) as e:
            print('  cache was truncated (%s); kept the %d complete records' % (type(e).__name__, len(R)),
                  flush=True)
        print('reusing %s (%d files)' % (cache, len(R)), flush=True)
    todo = [it for it in items if it[0] not in R]
    if todo and (a.resume or not R):
        if R:
            print('resuming: %d of %d files still to analyse' % (len(todo), len(items)), flush=True)
        t0 = time.time()
        # rewrite the cache from the records already held, then append the rest, so a truncated gzip is
        # repaired by the same pass that continues it
        tmp = cache + '.part'
        with gzip.open(tmp, 'wt') as fo:
            for o in R.values():
                fo.write(json.dumps(o) + '\n')
            R.update(run_pool(todo, a.workers, a.root, fo, a.hard_timeout, a.batch, a.clean_input))
        os.replace(tmp, cache)
        print('analysed %d files in %.1f min (%d in cache)'
              % (len(todo), (time.time() - t0) / 60, len(R)), flush=True)
    elif todo:
        print('  %d files are NOT in the cache and --resume was not given: scoring the %d that are'
              % (len(todo), len(R)), flush=True)
    if True:
        nto = sum(1 for o in R.values() if str(o.get('fail') or '').startswith('hard_timeout'))
        if nto:
            print('  %d file(s) hit the hard timeout and are recorded as failures, not dropped' % nto, flush=True)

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
            # DAppSCAN also records the function name. When the annotated line sits outside every function span -
            # it points at a state-variable declaration, a pragma, or a line the auditor gave approximately - the
            # name recovers the span that the finding is actually about. Benchmarks without the field are unaffected.
            byname = {}
            bynames = collections.defaultdict(set)
            for _n, s, t in spans:
                byname.setdefault(str(_n), (s, t))
                bynames[str(_n)].add((s, t))
            placed = False
            # G38. One `lineNumber` piece is one place the auditor pointed at. A piece written as a
            # contiguous range can straddle several functions ('L39-L57' over three short functions);
            # counting it once per function turns ONE finding into several annotations, and every
            # function in the region but the vulnerable one is then recorded as a miss no rule can fix.
            # When such a piece also NAMES a function of the region, that name is the auditor's own
            # placement, so the piece is attributed to it alone. A piece that covers one function, and a
            # list of pieces, are untouched: 'L61, 68, 76' stays three findings in three functions.
            for g in (v.get('groups') or [dict(lines=v['lines'], fn=None)]):
                got = set()
                for ln in g['lines']:
                    hit = [(s, t) for _n, s, t in spans if s <= ln <= t]
                    if not hit:
                        res[c]['ann_outside_function'] += 1
                        continue
                    got.add(min(hit, key=lambda st: st[1] - st[0]))   # tightest enclosing span
                if len(got) > 1 and g.get('fn'):
                    inter = got & bynames.get(g['fn'], set())
                    if len(inter) == 1:
                        res[c]['ann_narrowed_by_name'] += len(got) - 1
                        got = inter
                for st in got:
                    ann[st].add(c)
                    res[c]['_lines'] += 1
                    placed = True
            if not placed:
                for fn in v.get('fns') or []:
                    st = byname.get(fn)
                    if st:
                        ann[st].add(c)
                        res[c]['_lines'] += 1
                        res[c]['ann_placed_by_function_name'] += 1
                        placed = True
                if not placed:
                    res[c]['ann_unplaceable'] += 1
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
    print('\n--- anchor recall on annotated functions (%s, line-level ground truth)' % a.bench_kind)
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
                   rules_v10=os.environ.get('RULES_V10', '0'), rule_flags=flag_state()),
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

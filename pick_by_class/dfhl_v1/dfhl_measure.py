r"""dfhl_measure.py - run the rule set against contracts that were actually exploited.

WHY THIS CORPUS IS DIFFERENT
----------------------------
DAppSCAN and Salzano labels are opinions: an auditor wrote that a function looked wrong. These are
**confirmed exploits with an on-chain transaction**. A rule that fires here is not
arguably-a-false-positive, and a function listed as an entry point is one an attacker actually
called to drain the contract.

G16 put the bottleneck at label provenance: DAppSCAN is the only corpus this project may fit on, and
G14 showed its annotations are largely about contract-level and cross-function properties, so a model
trained there does not describe single-function bugs. This corpus is the only available source of
labels that are both certain and function-local.

WHAT IS MEASURED HERE, AND WHAT IS NOT
--------------------------------------
No CL10 class is claimed per exploit. The PoC files give the victim contract and the functions the
attacker called; turning the DeFiHackLabs write-up titles into CL10 classes is a separate job and
would re-introduce exactly the opinion-based labelling this corpus is valuable for avoiding.

So the first measurement is class-free and answers two questions that need no class:

  1. **Does the rule set even look at the function that was attacked?** Of the located entry-point
     functions, how many carry ANY anchor. This is an L2-style number with certain labels.
  2. **What does it cost on real production code?** The fraction of all other functions in these
     same contracts that also carry an anchor. On exploited production contracts that is the honest
     false-positive pressure.

A caveat stated up front, as in the README: the function an attacker CALLS is the entry point, which
is not always the function containing the flaw - an exploit may call `deposit()` whose callee
mis-accounts. These are sound for "did any anchor fire in the attacked function" and weaker for
anything class-level.
"""
import os
import re
import sys
import json
import glob
import argparse
import collections
import multiprocessing as mp

# A stuck contract is invisible at a stride of 25, and ext_measure's signal.alarm
# cannot interrupt a regex running inside the C engine, so a pathological pattern
# hangs with no output and no timeout. PROGRESS_EVERY=1 names each contract as it
# starts being reported, which is what identifies the offender.
_EVERY = max(1, int(os.environ.get('PROGRESS_EVERY', '25')))

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
POOL = None
sys.path.insert(0, os.path.join(ROOT, 'pick_by_class', 'rules_v11'))
sys.path.insert(0, ROOT)



def _analyse_files(args):
    """Analyse one victim's .sol files. Runs in a POOL CHILD so a contract that hangs costs a
    timeout instead of the whole measurement.

    G47. This script had no per-contract limit, and its own comment says why one is hard: a regex
    running inside the C engine ignores signal.alarm. ext_measure solved it by putting each unit of
    work in a child with a hard deadline; this does the same. A victim that exceeds the deadline is
    counted as `victim_timeout` and contributes nothing - visibly, in the printed stats, instead of
    hanging with no output.
    """
    import ext_measure as _X
    root, rel_root, files = args
    spans, finds, fails = [], [], 0
    for p in files:
        try:
            text = open(p, encoding='utf-8', errors='replace').read()
        except Exception:
            continue
        o = _X.job((os.path.relpath(p, rel_root), text))
        if o.get('fail') and not o.get('spans'):
            fails += 1
            continue
        for sp in o.get('spans') or []:
            spans.append((p,) + tuple(sp))
        for f in o.get('findings') or []:
            finds.append((p, f))
    return spans, finds, fails


def _init_child(root):
    import ext_measure as _X
    _X._init(root)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--labels', default=os.path.join(HERE, 'labels_pre2025.json'))
    ap.add_argument('--sources', required=True, help='directory written by fetch_sources.py')
    ap.add_argument('--victim-timeout', type=int, default=180,
                    help='G47: seconds a single victim may take before it is abandoned and counted '
                         'as victim_timeout. 0 disables the child process entirely (old behaviour).')
    ap.add_argument('--out', default=None)
    ap.add_argument('--out-contracts', default=None,
                    help='per-contract dump: which classes fire anywhere in each contract. The row '
                         'dump written by --out carries one row per gold pair or located entry point, '
                         'so a negative corpus - no pairs, no entry points - writes an empty list and '
                         'leaves only the printed aggregate. This keeps the contract detail.')
    ap.add_argument('--limit', type=int, default=0)
    a = ap.parse_args()

    import ext_measure as X
    X._init(ROOT, clean=False)
    # G47. One child, re-created after a timeout. A pool rather than a bare Process because the
    # analyzer's module-level state is expensive to build and is reused across victims.
    global POOL
    POOL = mp.Pool(1, initializer=_init_child, initargs=(ROOT,))

    index = json.load(open(os.path.join(a.sources, 'index.json')))
    have = {r['victim']: r for r in index if r.get('status') == 'ok'}
    labels = [r for r in json.load(open(a.labels)) if r['victim'] in have]
    if a.limit:
        labels = labels[:a.limit]
    print('victims with source: %d of %d   (with entry points: %d)'
          % (len(labels), len(index), sum(1 for r in labels if r.get('entry_points'))))

    st = collections.Counter()
    cls_on_entry = collections.Counter()
    cls_all = collections.Counter()
    # G35: per-NAME anchor coverage of annotated entry points, so the ratio printed below has
    # the same unit top and bottom. ep_bare is kept to show the two are disjoint.
    ep_anchored, ep_bare, pairs_mode = set(), set(), None
    # Contract-level accounting. G20: cve_v1's function-level labels are scraped from
    # write-up prose and are unreliable; resolving them from the code would restate the
    # rule's own predicate and score 1.0 by construction. What these corpora DO label
    # reliably is the contract: sec-bit says this address carries bug type X. So the
    # measure this corpus supports is per class the share of contracts where the class
    # fires anywhere - comparable between the vulnerable and the examined-clean corpus.
    cls_contract = collections.Counter()
    contracts_scored = 0
    seen_victims = set()
    l1 = collections.defaultdict(collections.Counter)
    pid_on_entry = collections.Counter()
    rows = []
    crows = []
    for i, r in enumerate(labels, 1):
        d = os.path.join(a.sources, have[r['victim']]['dir'])
        files = sorted(glob.glob(os.path.join(d, '**', '*.sol'), recursive=True))
        if not files:
            st['no_sol_file'] += 1
            continue
        # spans and findings over every file of the verified bundle, in a child with a deadline
        try:
            spans, finds, nfail = POOL.apply_async(
                _analyse_files, ((ROOT, a.sources, files),)).get(a.victim_timeout)
            st['file_fail'] += nfail
        except mp.TimeoutError:
            st['victim_timeout'] += 1
            print('  TIMEOUT after %ds: %s (%d files)' % (a.victim_timeout, r['victim'], len(files)),
                  flush=True)
            POOL.terminate()
            POOL.join()
            POOL = mp.Pool(1, initializer=_init_child, initargs=(ROOT,))
            continue
        if not spans:
            st['victim_no_spans'] += 1
            continue
        st['victim_analysed'] += 1
        st['functions_total'] += len(spans)

        byname = collections.defaultdict(list)
        for p, n, lo, hi in spans:
            byname[str(n)].append((p, lo, hi))
        # G47. This was a double loop over every finding x every span of the whole bundle. With one
        # file per victim that is small; with the implementation bundles G45 adds (1620 files over 13
        # proxies) it is quadratic, and it hung this script for 28 minutes of CPU on one victim with
        # no output. Grouping spans by file first changes no result - the match is still the FIRST
        # span of that file, in span order, whose range contains the line - and removes the product.
        spans_by_file = collections.defaultdict(list)
        for sp in spans:
            spans_by_file[sp[0]].append(sp)
        hit_any = collections.defaultdict(set)
        for p, f in finds:
            for q, n, lo, hi in spans_by_file.get(p, ()):
                if lo <= f['line'] <= hi:
                    hit_any[(q, lo, hi)].add(f.get('cls') or '?')
                    break
        st['functions_with_any_anchor'] += len(hit_any)
        # Per-class accounting. The aggregate lift is driven by the broad rules - CTU_002 fires with
        # precision 0.006 on DAppSCAN, ACC_V11_PRIV_FUNDS with 0.027 - so an any-class number mostly
        # measures breadth. Per class, recall on attacked functions against the firing rate on all
        # functions of the same contracts is the number that says whether a class carries signal.
        here = set()
        for cs in hit_any.values():
            for c in cs:
                cls_all[c] += 1
                here.add(c)
        if r['victim'] not in seen_victims:
            seen_victims.add(r['victim'])
            contracts_scored += 1
            for c in here:
                cls_contract[c] += 1
            crows.append(dict(victim=r['victim'], classes=sorted(here), functions=len(spans),
                              functions_with_anchor=len(hit_any)))

        eps = r.get('entry_points') or []
        located = [e for e in eps if e in byname]
        if pairs_mode is None:
            pairs_mode = r.get('gold_pairs') is not None
        st['entry_points_listed'] += len(eps)
        st['entry_points_located'] += len(located)
        if i % _EVERY == 0:
            print('  %d/%d  %s  last=%s' % (i, len(labels), dict(st), r['victim'][:12]), flush=True)

        gold = set(r.get('cl10s') or [])          # cve_v1 rows carry a class; dfhl_v1 rows do not

        # G21: score explicit (class, function) pairs when the labels carry them. The old
        # path below took the cross product of every gold class with every located entry
        # point, so an address listed under four bug types demanded that each of its three
        # classes fire in each of its two annotated functions. Pairs tie each class to the
        # function its own bug type named.
        pairs = r.get('gold_pairs')
        if pairs is not None:
            for g, e in pairs:
                if e not in byname:
                    l1[g]['no_span'] += 1
                    st['pair_fn_not_located'] += 1
                    continue
                # G27. byname[e][0] used to be scored, and solc emits a FunctionDefinition node for
                # an INTERFACE DECLARATION too - a 1-line src range with no body. In an ERC20 file the
                # declaration almost always precedes the definition, so the first span for
                # transferFrom / transfer / approve is often `('transferFrom', 26, 26)`, which no
                # finding can ever fall inside. A correct detection was recorded as no_anchor. The
                # label names a FUNCTION of this contract, so every span of that name is scored and the
                # pair counts as L1 if any of them carries the gold class.
                spans_e = byname[e]
                if len(spans_e) > 1:
                    st['pair_fn_multi_span'] += 1
                cs = set()
                for _p, _lo, _hi in spans_e:
                    cs |= hit_any.get((_p, _lo, _hi), set())
                if cs and not hit_any.get(tuple(spans_e[0]), set()):
                    st['pair_rescued_by_later_span'] += 1
                # G35. This used to feed entry_points_with_anchor, whose denominator
                # entry_points_located counts DISTINCT NAMES, while this branch runs once per
                # gold PAIR - so an address naming one function under two classes made the
                # numerator larger than the denominator and the ratio printed 1.003. The
                # per-name fact is kept per name; the per-pair fact is the L1 table below.
                (ep_anchored if cs else ep_bare).add((r['victim'], e))
                l1[g]['pos'] += 1
                st['pairs_scored'] += 1
                if g in cs:
                    l1[g]['L1'] += 1
                    st['pairs_L1'] += 1
                elif cs:
                    l1[g]['wrong_class'] += 1
                else:
                    l1[g]['no_anchor'] += 1
                for c in cs:
                    cls_on_entry[c] += 1
                for _p, _lo, _hi in spans_e:
                    for q, f in finds:
                        if q == _p and _lo <= f['line'] <= _hi:
                            pid_on_entry[f.get('pid') or '?'] += 1
                rows.append(dict(victim=r['victim'], chain=r.get('chain'), date=r.get('date'),
                                 fn=e, gold=g, hit=(g in cs), classes=sorted(cs)))
            continue

        for e in located:
            spans_e = byname[e]                      # G27: every span of that name, declarations included
            cs = set()
            for _p, _lo, _hi in spans_e:
                cs |= hit_any.get((_p, _lo, _hi), set())
            p, lo, hi = spans_e[0]
            st['entry_points_with_anchor' if cs else 'entry_points_without_anchor'] += 1
            if gold:
                # L1 on a corpus that HAS classes: did a rule of the RIGHT class fire in the
                # attacked function? This is the one measure dfhl_v1 cannot give.
                st['labelled_entry_points'] += 1
                for g in gold:
                    l1[g]['pos'] += 1
                    if g in cs:
                        l1[g]['L1'] += 1
                        st['entry_points_L1'] += 1
                    elif cs:
                        l1[g]['wrong_class'] += 1
                    else:
                        l1[g]['no_anchor'] += 1
            for c in cs:
                cls_on_entry[c] += 1
            for q, f in finds:
                if q == p and lo <= f['line'] <= hi:
                    pid_on_entry[f.get('pid') or '?'] += 1
            rows.append(dict(victim=r['victim'], chain=r['chain'], date=r['date'], fn=e,
                             classes=sorted(cs)))

    print('\n' + json.dumps(dict(sorted(st.items())), indent=1))
    el, ea = st['entry_points_located'], st['entry_points_with_anchor']
    if pairs_mode:
        # per (victim, function name), which is what 'located' counts
        el, ea = len(ep_anchored | ep_bare), len(ep_anchored)
    if el:
        print('\nanchor on the ATTACKED function: %d of %d annotated functions = %.3f'
              % (ea, el, ea / el))
    ft, fa = st['functions_total'], st['functions_with_any_anchor']
    if ft:
        print('anchor on ANY function of these contracts: %d of %d = %.3f  <- false-positive pressure'
              % (fa, ft, fa / ft))
    if el and ft and fa:
        print('lift of the rule set on attacked vs all functions: %.2f'
              % ((ea / el) / (fa / ft)))
    print('\n%-14s %9s %9s %9s %9s %7s' % ('class', 'attacked', 'recall', 'all_fns', 'rate', 'lift'))
    for c, n in cls_on_entry.most_common():
        r = n / el if el else 0
        q = cls_all[c] / ft if ft else 0
        print('%-14s %9d %9.3f %9d %9.3f %7.2f' % (c, n, r, cls_all[c], q, (r / q) if q else 0))
    if l1:
        print('\n--- L1 on the ANNOTATED function, per (class, function) gold pair ---')
        print('%-14s %6s %6s %7s %12s %10s %8s'
              % ('class', 'npos', 'L1', 'L1 rate', 'wrong_class', 'no_anchor', 'no_span'))
        tp = tl = 0
        for c in sorted(l1, key=lambda k: -l1[k]['pos']):
            d = l1[c]; tp += d['pos']; tl += d['L1']
            print('%-14s %6d %6d %7.3f %12d %10d %8d'
                  % (c, d['pos'], d['L1'], d['L1'] / d['pos'] if d['pos'] else 0,
                     d['wrong_class'], d['no_anchor'], d['no_span']))
        print('%-14s %6d %6d %7.3f' % ('ALL', tp, tl, tl / tp if tp else 0))
    print('\n--- CONTRACT level: share of contracts where the class fires anywhere ---')
    print('%-14s %10s %10s' % ('class', 'contracts', 'share'))
    for c, n in sorted(cls_contract.items(), key=lambda kv: -kv[1]):
        print('%-14s %10d %10.3f' % (c, n, n / contracts_scored if contracts_scored else 0))
    print('%-14s %10d %10s' % ('(scored)', contracts_scored, '-'))

    print('\nclasses that fired on attacked functions:', dict(cls_on_entry.most_common()))
    print('top rules on attacked functions:', dict(pid_on_entry.most_common(12)))
    if a.out:
        json.dump(rows, open(a.out, 'w'), indent=1)
        print('\nwrote %s' % a.out)
    if getattr(a, 'out_contracts', None):
        json.dump(crows, open(a.out_contracts, 'w'), indent=1)
        print('wrote %s  (%d contracts)' % (a.out_contracts, len(crows)))


if __name__ == '__main__':
    main()

"""Rebuild cve_v1 function-level labels from sec-bit's own problematic-implementation block.

Replaces the prose-scraped entry points that G20 showed to be unreliable. For every row it
resolves sec-bit's named function against the functions the contract actually declares, and
records WHY a row ends up with no function-level label, so the measurement can separate
"the rule missed it" from "there was never a usable label here".

Writes a labels file with the same shape dfhl_measure.py reads, plus two provenance fields:
  fn_src     - 'secbit_problem_block' | 'secbit_constructor' | 'abstain'
  fn_note    - the abstain reason, when there is one
"""

import argparse
import collections
import glob
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import secbit_gold as G
import human_gold as H

_FUNC = re.compile(r'\bfunction\s+(\w+)\s*\(')
_CONTRACT = re.compile(r'\b(?:contract|library|interface)\s+(\w+)')
# byte-preserving comment blanking is overkill here: these names are only used as a
# membership test, so a name that appears solely inside a comment can at worst keep a row
# that a later span lookup then fails to locate, which the measurement already counts.
_BLOCK = re.compile(r'/\*.*?\*/', re.S)
_LINE = re.compile(r'//[^\n]*')


def declared(d):
    """-> (function names, exact constructors, failed constructors).

    G26. The third set is the one the constructor bug types are about. Before solc 0.4.22 the
    constructor was the function whose name matched the contract's EXACTLY, so a function named
    `owned` inside `contract Owned` is not a constructor at all - it is an ordinary public function,
    and in every one of these contracts its body is `owner = msg.sender`. The second set, the exact
    matches, is what a correct constructor looks like and is NOT the bug.
    """
    names, contracts = set(), set()
    for p in sorted(glob.glob(os.path.join(d, '**', '*.sol'), recursive=True)):
        try:
            with open(p, encoding='utf-8', errors='replace') as fh:
                s = fh.read()
        except OSError:
            continue
        s = _LINE.sub('', _BLOCK.sub('', s))
        names |= set(_FUNC.findall(s))
        contracts |= set(_CONTRACT.findall(s))
    lower = {c.lower(): c for c in contracts}
    failed = {f for f in names if f.lower() in lower and f != lower[f.lower()]}
    # `function constructor(...)` in pre-0.4.22 source: `constructor` was not a keyword then, so
    # this declares an ordinary function and the contract has no constructor at all.
    if 'constructor' in names:
        failed.add('constructor')
    return names, (names & contracts), failed


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--labels', required=True, help='existing labels file (victim, bug_type, cl10)')
    ap.add_argument('--sources', required=True, help='directory written by fetch_sources.py')
    ap.add_argument('--repo', default='/home/user/sec-bit/awesome-buggy-erc20-tokens')
    ap.add_argument('--out', required=True)
    ap.add_argument('--human', action='store_true',
                    help='prefer the per-address human label (VeriSmart + ADLab) where it exists')
    ap.add_argument('--out-victim', default=None,
                    help='one row per address, carrying explicit (class, function) gold pairs')
    a = ap.parse_args()

    gold = G.parse_issue_list(a.repo)
    vs = H.load_verismart() if a.human else {}
    ad = H.load_adlab() if a.human else {}
    slugs_of = collections.defaultdict(set)
    for _r in json.load(open(a.labels)):
        if _r.get('bug_type'):
            slugs_of[_r['victim']].add(_r['bug_type'])
    index = json.load(open(os.path.join(a.sources, 'index.json')))
    have = {r['victim']: r for r in index if r.get('status') == 'ok'}
    rows_in = json.load(open(a.labels))

    cache = {}
    out, st = [], collections.Counter()
    per_class = collections.defaultdict(collections.Counter)
    for r in rows_in:
        v = r['victim']
        cls = r.get('cl10') or (r.get('cl10s') or [None])[0]
        slug = r.get('bug_type')
        if v not in have:
            st['no_source'] += 1
            continue
        d = os.path.join(a.sources, have[v]['dir'])
        if d not in cache:
            cache[d] = declared(d)
        names, ctors, failed_ctors = cache[d]
        fns, why = G.resolve(gold.get(slug), names, ctors, failed_ctors)
        if fns:
            src = 'secbit_constructor' if (gold.get(slug) or {}).get('constructor') else 'secbit_problem_block'
        else:
            src = 'abstain'

        # A per-address human label, where one exists, overrides the per-bug-type one: it was
        # written about THIS contract, so it can say which of several candidate functions
        # carries the bug, and it covers the rows sec-bit's generic name could not reach.
        hpairs = []
        if a.human:
            hp, hnotes = H.gold_for(v, slugs_of.get(v, ()), gold, vs, ad, names)
            hpairs = [(c, f) for c, f, _s, _w in hp if c == cls or c in (cls,)]
            if hp:
                st['human_pairs_available'] += 1
            if hpairs:
                # UNION, not override. Checked: in all 30 addresses where sec-bit's generic
                # name said mintToken and the human advisory said sell, the contract declares
                # BOTH, each with unguarded arithmetic - sec-bit lists them under A2/A6 for the
                # mint overflow while ADLab filed a sell overflow. Two real bugs in one
                # contract, so replacing one gold site with the other discards a valid label.
                extra = sorted({f for _c, f in hpairs} - set(fns))
                if extra:
                    st['human_added_sites'] += len(extra)
                fns = sorted(set(fns) | {f for _c, f in hpairs})
                src = ('secbit+human' if src != 'abstain' else 'human') + '_' + (
                    '+'.join(sorted({x[2].split(':')[0] for x in hp})))
                why = None
            elif hnotes:
                for n in hnotes:
                    st['human_note'] += 1
        st[src] += 1
        if cls:
            per_class[cls][src] += 1
        q = dict(r)
        q['entry_points'] = fns
        q['cl10s'] = [cls] if cls else []
        q['fn_src'] = src
        q['fn_note'] = why
        q.setdefault('chain', 'etherscan.io')
        q.setdefault('date', 'cve')
        out.append(q)

    json.dump(out, open(a.out, 'w'), indent=1)
    print('rows written: %d  -> %s' % (len(out), a.out))
    print('\nfunction-level label provenance: %s' % json.dumps(dict(sorted(st.items())), indent=1))
    print('\n%-16s %22s %22s %9s' % ('class', 'secbit_problem_block', 'secbit_constructor', 'abstain'))
    for c in sorted(per_class):
        s = per_class[c]
        print('%-16s %22d %22d %9d'
              % (c, s['secbit_problem_block'], s['secbit_constructor'], s['abstain']))

    # why rows abstain, so the gaps are nameable rather than lumped together
    notes = collections.Counter(q['fn_note'] for q in out if q['fn_src'] == 'abstain' and q['fn_note'])
    print('\nabstain reasons:')
    for k, n in notes.most_common(12):
        print('  %5d  %s' % (n, k))
    # family count per class: distinct gold function names, the thing G20.3 said was missing
    fam = collections.defaultdict(collections.Counter)
    for q in out:
        for c in q['cl10s']:
            for f in q['entry_points']:
                fam[c][f] += 1
    print('\nfamilies (distinct gold function names) per class:')
    for c in sorted(fam):
        print('  %-16s %d distinct: %s' % (c, len(fam[c]), dict(fam[c].most_common(8))))


    # One row per address, with the gold as explicit (class, function) PAIRS.
    #
    # The previous per-victim file merged every bug type of an address into one row -
    # cl10s = [AccessControl, CallToUnknown, IntegerOU] beside entry_points =
    # [approveProxy, transferProxy] - and the measurement's L1 loop then scored every class
    # against every entry point, a cross product. That is why CallToUnknown appeared to have
    # 20 positives: 10 addresses x 2 entry points, none of them the function sec-bit's A16
    # block describes. Pairing the class to the function it came from removes the demand that
    # a class fire in a function belonging to a different bug type.
    if a.out_victim:
        by_v = {}
        for q in out:
            v = by_v.setdefault(q['victim'], dict(victim=q['victim'], chain=q.get('chain'),
                                                  chainid=q.get('chainid'), date='cve',
                                                  bug_types=[], cves=[], gold_pairs=[],
                                                  contract_classes=[], abstained=[]))
            if q.get('bug_type'):
                v['bug_types'].append(q['bug_type'])
            for c in (q.get('cves') or []):
                if c not in v['cves']:
                    v['cves'].append(c)
            for c in q['cl10s']:
                if c not in v['contract_classes']:
                    v['contract_classes'].append(c)
                for f in q['entry_points']:
                    if [c, f] not in v['gold_pairs']:
                        v['gold_pairs'].append([c, f])
                if not q['entry_points']:
                    v['abstained'].append([c, q.get('bug_type'), q.get('fn_note')])
        vrows = []
        for v in by_v.values():
            v['bug_types'] = sorted(set(v['bug_types']))
            v['entry_points'] = sorted({f for _, f in v['gold_pairs']})
            v['cl10s'] = sorted(v['contract_classes'])
            vrows.append(v)
        vrows.sort(key=lambda r: r['victim'])
        json.dump(vrows, open(a.out_victim, 'w'), indent=1)
        npair = sum(len(r['gold_pairs']) for r in vrows)
        print('\nper-address rows: %d  -> %s' % (len(vrows), a.out_victim))
        print('gold (class, function) pairs: %d   addresses with no usable pair: %d'
              % (npair, sum(1 for r in vrows if not r['gold_pairs'])))
        pc = collections.Counter(c for r in vrows for c, _ in r['gold_pairs'])
        print('pairs per class: %s' % dict(pc.most_common()))
        cc = collections.Counter(c for r in vrows for c in r['cl10s'])
        print('addresses per class (contract level): %s' % dict(cc.most_common()))


if __name__ == '__main__':
    main()

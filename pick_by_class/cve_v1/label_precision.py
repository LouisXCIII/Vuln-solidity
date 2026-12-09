r"""label_precision.py - the one measurement the exploit corpora cannot give: real precision.

THE PROBLEM THIS SOLVES
-----------------------
On dfhl_v1 and on cve_v1's positive half, precision cannot be computed. A function that is not
listed as an entry point is not a safe function - it is an unlabelled one, and treating "no finding"
as a certain negative is on this project's own NO-GO list. So the strongest numbers reported so far
(cve_v1 L1 0.893, IntegerOU 0.992) establish that the right CLASS fires in the right FUNCTION, and
say nothing about how often the same rules fire where there is no bug.

THE NEGATIVE SET, AND WHY IT IS DEFENSIBLE
------------------------------------------
sec-bit/awesome-buggy-erc20-tokens lists 4 418 token addresses. 836 carry a bug type that maps to a
CL10 class. The other **3 582 were examined by the same security team and reported only
NON-EXPLOITABLE issues** - missing return values, missing name()/symbol()/decimals(), a missing
Approval event. Those are interface non-compliance, not vulnerabilities (see cve_v1/README.md).

"Examined and not reported" is a far stronger negative than "unlabelled". It is still not proof of
absence: sec-bit's analysis is not exhaustive, so some of these tokens may carry bugs nobody
reported. That bias runs in a known direction - a rule firing on a genuinely buggy "negative" is
counted as a false positive when it is not one - so **what this computes is a LOWER BOUND on
precision.** That is the useful direction: if the lower bound is already good, the labels are good.

UNIT
----
Contract level, because the negative label is contract level. For each class C:

    TP = positive contracts labelled C where C fires anywhere in the contract
    FP = negative contracts where C fires anywhere
    precision = TP / (TP + FP)

Functions are split by brace matching, with no compiler, so this runs in about a minute per corpus
and does not compete with a measurement in flight. It therefore reflects the TEXT rules only.
"""
import os
import re
import sys
import json
import glob
import argparse
import collections

HERE = os.path.dirname(os.path.abspath(__file__))
R11 = os.path.join(os.path.dirname(HERE), 'rules_v11')
sys.path.insert(0, R11)
sys.path.insert(0, os.path.dirname(os.path.dirname(HERE)))
from candidate_lift import split_functions          # one definition of "a function body"


def load_modules():
    """The shipped v11/v12/v14 text-rule modules, each with fires_kept() and a class."""
    import acc_v11, acc_v12, ree_v11, ree_v12, ret_v12, gas_v12, tod_v14
    return [('AccessControl', acc_v11), ('AccessControl', acc_v12),
            ('Reentrancy', ree_v11), ('Reentrancy', ree_v12),
            ('UnusedReturn', ret_v12), ('DoSGas', gas_v12), ('TOD', tod_v14)]


def classes_firing(src, mods):
    out = set()
    for _name, body in split_functions(src):
        for cls, m in mods:
            try:
                if m.fires_kept(body):
                    out.add(cls)
            except Exception:
                pass
    return out


def scan(labels_path, sources, mods):
    index = {r['victim']: r for r in json.load(open(os.path.join(sources, 'index.json')))
             if r.get('status') == 'ok'}
    out = []
    for r in json.load(open(labels_path)):
        if r['victim'] not in index:
            continue
        d = os.path.join(sources, index[r['victim']]['dir'])
        fired = set()
        for p in sorted(glob.glob(os.path.join(d, '**', '*.sol'), recursive=True)):
            try:
                fired |= classes_firing(open(p, encoding='utf-8', errors='replace').read(), mods)
            except Exception:
                pass
        out.append((set(r.get('cl10s') or []), fired))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--pos-labels', required=True)
    ap.add_argument('--pos-sources', required=True)
    ap.add_argument('--neg-labels', required=True)
    ap.add_argument('--neg-sources', required=True)
    a = ap.parse_args()

    mods = load_modules()
    pos = scan(a.pos_labels, a.pos_sources, mods)
    neg = scan(a.neg_labels, a.neg_sources, mods)
    print('positive contracts: %d   negative (examined, only non-exploitable issues reported): %d'
          % (len(pos), len(neg)))

    classes = sorted({c for g, _f in pos for c in g} | {c for _g, m in mods for c in [_g]})
    print('\n%-14s %6s %6s %6s %6s %9s %8s %7s'
          % ('class', 'pos_n', 'TP', 'FN', 'FP', 'precision', 'recall', 'F1'))
    for cls in classes:
        pos_n = sum(1 for g, _f in pos if cls in g)
        if not pos_n:
            continue
        tp = sum(1 for g, f in pos if cls in g and cls in f)
        fn = pos_n - tp
        fp = sum(1 for _g, f in neg if cls in f)
        p = tp / (tp + fp) if tp + fp else 0.0
        r = tp / pos_n
        f1 = 2 * p * r / (p + r) if p + r else 0.0
        print('%-14s %6d %6d %6d %6d %9.3f %8.3f %7.3f' % (cls, pos_n, tp, fn, fp, p, r, f1))
    print('\nprecision here is a LOWER BOUND: a negative that really does carry an unreported bug is')
    print('counted as a false positive when it is not one. Text rules only, no compiler.')


if __name__ == '__main__':
    main()

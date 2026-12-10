r"""candidate_lift.py - measure a candidate predicate on the exploit and CVE corpora.

WHY A SEPARATE HARNESS
----------------------
probe_rule.py needs line-level annotations and an ext_measure cache. dfhl_v1 and cve_v1 carry
FUNCTION NAMES instead, and running the analyser over them again would compete for CPU with the
measurements already in flight. A candidate predicate only needs the function body, so this splits
functions with brace matching and never invokes solc. That is cheaper and enough for recall, firing
rate and lift; it is NOT enough for anything that depends on the AST, and it does not pretend to be.

WHAT IT REPORTS
---------------
  recall  the labelled (attacked, or CVE-reported) functions the candidate fires on
  rate    all functions of the same contracts it fires on
  lift    recall / rate

Precision is deliberately absent. In these corpora a function that is not listed as an entry point
is NOT a safe function - it is an unlabelled one, and treating "no finding" as a certain negative is
on this project's own NO-GO list. Lift is the honest measure here.

For cve_v1, rows carry a CL10 class, so the labelled set can be restricted to the class a candidate
claims - which is what makes this able to test ACC_V12_OPEN_INIT, the proxy-takeover mechanism that
Salzano (0.4-era, no proxies) structurally cannot test.
"""
import os
import re
import sys
import json
import glob
import argparse
import collections

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(os.path.dirname(HERE)))

FUNC = re.compile(r'\b(?:function\s+([A-Za-z_]\w*)|(constructor)|(fallback)\s*\(|(receive)\s*\()')


def split_functions(src):
    """-> [(name, body)] by brace matching from each header. No compiler, no AST.

    Comments are blanked first. Without that, the word "function" inside a comment ("// function
    called by owner only") starts a header, brace matching runs on into the real function below it,
    and the SAME body is counted twice under a junk name. That inflated every rate this harness has
    reported: 3 of the 44 ACC_V12_SPEND_NO_ALLOW fires on cve_v1 were this. The production analyser
    does not have the defect - it blanks comments before the rules run - so only this harness's
    numbers were affected. blank_comments_keep_bytes keeps byte offsets, so spans stay valid.
    """
    try:
        from label_unified_v9 import blank_comments_keep_bytes as _bc
        src = _bc(src)
    except Exception:
        pass
    out = []
    for m in FUNC.finditer(src):
        name = m.group(1) or m.group(2) or m.group(3) or m.group(4)
        i = src.find('{', m.start())
        if i < 0:
            continue
        semi = src.find(';', m.start())
        if 0 <= semi < i:
            continue                      # an interface declaration, no body
        depth, j = 0, i
        while j < len(src):
            c = src[j]
            if c == '"' or c == "'":
                q = c
                j += 1
                while j < len(src) and src[j] != q:
                    j += 2 if src[j] == '\\' else 1
            elif c == '{':
                depth += 1
            elif c == '}':
                depth -= 1
                if depth == 0:
                    out.append((name, src[m.start():j + 1]))
                    break
            j += 1
    return out


def load_candidates():
    import acc_v12
    import slither_v15 as S

    def open_init(body):
        d, rest = acc_v12.split_decl(body)
        return acc_v12._open_init(d, rest, body)

    def ecrecover_zero(body):
        d, rest = acc_v12.split_decl(body)
        return acc_v12._ecrecover_zero(d, rest, body)

    def spend_no_allow(body):
        d, rest = acc_v12.split_decl(body)
        return acc_v12._spend_no_allow(d, rest, body)

    def allow_unchecked_sub(body):
        d, rest = acc_v12.split_decl(body)
        return acc_v12._allow_unchecked_sub(d, rest, body)

    def free_credit(body):
        d, rest = acc_v12.split_decl(body)
        return acc_v12._free_credit(d, rest, body)

    def verify_reversed(body):
        d, rest = acc_v12.split_decl(body)
        return acc_v12._verify_reversed(d, rest, body)

    def named_constructor(body):
        d, rest = acc_v12.split_decl(body)
        return acc_v12._named_constructor(d, rest, body)

    return [('ACC_V12_OPEN_INIT', open_init, 'AccessControl'),
            ('ACC_V12_ECRECOVER_ZERO', ecrecover_zero, 'AccessControl'),
            ('ACC_V12_SPEND_NO_ALLOW', spend_no_allow, 'AccessControl'),
            ('ACC_V12_ALLOW_UNCHECKED_SUB', allow_unchecked_sub, 'AccessControl'),
            ('ACC_V12_FREE_CREDIT', free_credit, 'AccessControl'),
            ('ACC_V12_VERIFY_REVERSED', verify_reversed, 'AccessControl'),
            ('ACC_V12_NAMED_CONSTRUCTOR', named_constructor, 'AccessControl'),
            ('SLI_V15_ARB_FROM', S._arb_from, 'AccessControl'),
            ('SLI_V15_SHIFT_MIXUP', S._shift_mixup, 'IntegerOU'),
            ('SLI_V15_TAUTOLOGY_UINT', S._tautology_uint, 'IntegerOU')]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--labels', required=True)
    ap.add_argument('--sources', required=True)
    ap.add_argument('--name', default='corpus')
    a = ap.parse_args()

    index = {r['victim']: r for r in json.load(open(os.path.join(a.sources, 'index.json')))
             if r.get('status') == 'ok'}
    labels = [r for r in json.load(open(a.labels)) if r['victim'] in index]
    cands = load_candidates()

    hit_lab = collections.Counter()      # (pid) -> labelled functions it fires on
    n_lab = collections.Counter()        # (class) -> labelled functions of that class
    hit_all = collections.Counter()
    n_all = 0
    for r in labels:
        d = os.path.join(a.sources, index[r['victim']]['dir'])
        eps = set(r.get('entry_points') or [])
        gold = set(r.get('cl10s') or [])
        for p in sorted(glob.glob(os.path.join(d, '**', '*.sol'), recursive=True)):
            try:
                src = open(p, encoding='utf-8', errors='replace').read()
            except Exception:
                continue
            for name, body in split_functions(src):
                n_all += 1
                fired = [pid for pid, fn, _c in cands if _safe(fn, body)]
                for pid in fired:
                    hit_all[pid] += 1
                if name and name in eps:
                    for c in (gold or {'*'}):
                        n_lab[c] += 1
                    for pid, _fn, cls in cands:
                        if pid in fired:
                            for c in (gold or {'*'}):
                                hit_lab[(pid, c)] += 1
    print('%s: %d contracts, %d functions, labelled functions by class: %s'
          % (a.name, len(labels), n_all, dict(n_lab)))
    print('\n%-24s %-14s %6s %6s %7s %8s %7s'
          % ('candidate', 'class scored', 'lab_n', 'hit', 'recall', 'rate', 'lift'))
    for pid, _fn, cls in cands:
        rate = hit_all[pid] / n_all if n_all else 0
        for c in sorted(n_lab):
            if c != '*' and c != cls:
                continue                  # score a candidate only on the class it claims
            n = n_lab[c]
            h = hit_lab[(pid, c)]
            rec = h / n if n else 0
            print('%-24s %-14s %6d %6d %7.3f %8.4f %7.2f'
                  % (pid, c, n, h, rec, rate, (rec / rate) if rate else 0))


def _safe(fn, body):
    try:
        return bool(fn(body))
    except Exception:
        return False


if __name__ == '__main__':
    main()

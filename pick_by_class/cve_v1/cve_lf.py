r"""cve_lf.py - the per-function labelling-function matrix for cve_v1, in ext_measure's
`ext_lf_spec.jsonl.gz` shape, so the signature model can be fitted on human-labelled functions.

WHY. The signature model (rules_v11/signature_model.py) was fitted on DAppSCAN annotations. This
session measured those annotations as systematically defective in several SWC ids (G43: none of
the six SWC-124 annotations is a storage write; SWC-134 is a lint; most SWC-105 misses are the
ordinary ERC-20 body). cve_v1 carries 701 function-level gold pairs from sec-bit / ADLab /
VeriSmart, agreement-checked at 172 of 177 = 0.972 (G32), which is cleaner supervision - for the
classes it covers.

WHAT IS A NEGATIVE HERE - the decision that touches the NO-GO list
  positive  a function named by a gold pair of its contract, in cve_sources
  negative  any function of the 774 EXAMINED-CLEAN contracts (cve_neg_sources)
  EXCLUDED  every other function of a cve_sources contract. sec-bit labels a contract with a bug
            type and the function attribution comes from the label chain; an unnamed function of a
            buggy contract is UNKNOWN, and fitting on it as a negative is the NO-GO item "using 'no
            finding' as a certain negative". Those rows are written with "excluded": true so the
            choice is visible and reversible, and the loader below skips them.

THE CONFOUND THIS BUYS, stated rather than hidden: every positive comes from one corpus and every
negative from another. Both are 2017-2019 Etherscan token contracts examined by the same group, and
the features are structural with no token in them, but a model can still learn "which corpus" rather
than "which bug". The test that catches that is the external gates - DAppSCAN, Salzano, SmartBugs -
none of which is fitted on: a corpus-identity model fails them.

Rows: {path, partition, span, fn, gold, fired, fired_nocls, excluded}. `path` is relative to
/home/user so one --fit-bench serves both corpora.

Run (production flags sourced):
  python3 -I pick_by_class/cve_v1/cve_lf.py --which pos --out <dir>
  python3 -I pick_by_class/cve_v1/cve_lf.py --which neg --out <dir>
"""
import os
import sys
import json
import gzip
import glob
import argparse
import collections

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(ROOT, 'pick_by_class', 'rules_v11'))
sys.path.insert(0, ROOT)
BASE = '/home/user'


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--which', choices=['pos', 'neg'], required=True)
    ap.add_argument('--out', required=True, help='directory; ext_lf_spec_<which>.jsonl.gz is written in it')
    ap.add_argument('--progress', type=int, default=100)
    a = ap.parse_args()

    if a.which == 'pos':
        labels = json.load(open(os.path.join(HERE, 'fetch_list_v6.json')))
        src = os.path.join(BASE, 'cve_sources')
    else:
        labels = json.load(open(os.path.join(HERE, 'fetch_list_neg.json')))
        src = os.path.join(BASE, 'cve_neg_sources')
    have = {r['victim']: r for r in json.load(open(os.path.join(src, 'index.json'))) if r.get('dir')}

    import ext_measure as X
    X._init(ROOT, clean=False)          # the same setting dfhl_measure uses for these corpora

    os.makedirs(a.out, exist_ok=True)
    outp = os.path.join(a.out, 'ext_lf_spec_%s.jsonl.gz' % a.which)
    st = collections.Counter()
    with gzip.open(outp, 'wt') as fo:
        for i, r in enumerate(labels, 1):
            e = have.get(r['victim'])
            if not e:
                st['no_source'] += 1
                continue
            gold_by_fn = collections.defaultdict(set)
            for cls, fn in (r.get('gold_pairs') or []):
                gold_by_fn[str(fn)].add(cls)
            files = sorted(glob.glob(os.path.join(src, e['dir'], '**', '*.sol'), recursive=True))
            st['victims'] += 1
            for p in files:
                try:
                    text = open(p, encoding='utf-8', errors='replace').read()
                except Exception:
                    continue
                o = X.job((os.path.relpath(p, src), text))
                spans = o.get('spans') or []
                finds = o.get('findings') or []
                if not spans:
                    st['file_no_spans'] += 1
                    continue
                for n, s, t in spans:
                    inside = [x for x in finds if s <= x['line'] <= t]
                    gold = sorted(gold_by_fn.get(str(n), set())) if a.which == 'pos' else []
                    excluded = (a.which == 'pos' and not gold)
                    st['fn'] += 1
                    st['fn_gold'] += bool(gold)
                    st['fn_excluded'] += excluded
                    fo.write(json.dumps(dict(
                        path=os.path.relpath(p, BASE), partition=r['victim'], span=[s, t], fn=n,
                        gold=gold, excluded=excluded,
                        fired=sorted({'%s/%s' % (x['cls'], x['pid']) for x in inside if x.get('cls')}),
                        fired_nocls=sorted({'%s/%s' % (x.get('type'), x['pid'])
                                            for x in inside if not x.get('cls')}))) + '\n')
            if i % a.progress == 0:
                print('  %d/%d %s' % (i, len(labels), dict(st)), flush=True)
    print(json.dumps(dict(sorted(st.items())), indent=1))
    print('wrote', outp)


if __name__ == '__main__':
    main()

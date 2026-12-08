"""discriminate_v3.py - how much of the wrong_class mass is actually recoverable from content?

Why this file exists. preflight_mech.py measured the shape of the 318 DAppSCAN misses: 133 are
`no_anchor` (a rule could reach them, ceiling +0.179 L1) and 185 are `wrong_class` -- the region was
found, the class was wrong. No anchor can fix a wrong_class miss; only a classifier over the span can.
discriminate_v1 showed the fired-class SET carries almost nothing (+0.041 on hold, n=49, noise).
discriminate_v2 showed the function's CONTENT carries a lot: a plain multinomial naive Bayes reached
0.408 against a 0.163 prior on the held-out wrong_class spans. That 0.408 is a FLOOR, because NB over
raw tokens is the weakest model that could have been fitted.

This file measures how far above that floor a real model goes, under a protocol that cannot leak:

  * model selection by GroupKFold on the DEV half only, grouped by audit directory, so no estimate is
    ever chosen by looking at hold;
  * hold is scored ONCE, with the single configuration CV picked;
  * and the whole thing is then scored again on a DIFFERENT benchmark (Salzano) with the DAppSCAN-dev
    model, which is the only honest test of whether this transfers or memorises an audit house.

Metric is deliberately the same as v2 so the numbers are comparable: top-1 prediction lands inside the
span's truth set, against the majority-class prior on the same population.

Usage:
  python3 -I pick_by_class/rules_v11/discriminate_v3.py --tag <dir> --bench <path> --kind dappscan
        [--xfer-tag <dir> --xfer-bench <path> --xfer-kind salzano] [--salt disc]
"""
import os, sys, re, io, json, gzip, hashlib, argparse, collections, importlib.util as _u
import numpy as np

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import _common_v11 as C
_spec = _u.spec_from_file_location('em', os.path.join(HERE, 'ext_measure.py'))
em = _u.module_from_spec(_spec)
_spec.loader.exec_module(em)
sys.path.insert(0, C.D)
from label_unified_v9 import blank_comments_keep_bytes as CLEAN

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.pipeline import FeatureUnion, Pipeline
from sklearn.linear_model import LogisticRegression
from sklearn.svm import LinearSVC
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import GroupKFold
from sklearn.preprocessing import FunctionTransformer

TOK = re.compile(r'[A-Za-z_]\w+|\.\s*\w+|[+\-*/%<>=!&|^]{1,3}')

# ---------------------------------------------------------------- era-invariant view
# The raw-identifier view fails to transfer (macro-recall 0.430 on DAppSCAN hold, 0.180 on Salzano
# against a 0.143 floor) because the two benchmarks share almost no identifier vocabulary: DAppSCAN is
# 0.8-era DeFi (rayMul, safeTransferFrom, IPool), Salzano is 0.4-era token code (throw, suicide,
# call.value()()). So this second view keeps only what is era-stable: the language's own mechanism
# vocabulary verbatim, and every other identifier collapsed to the project tokenizer's semantic
# name-class (AUTH / BALANCE / TIME / ASSETREF / ...). vocab_v10/tokenizer_v10.py is byte-pinned, so
# name_class is imported and used read-only, never modified.
# tokenizer_v10.py is byte-pinned (sha 50614600) and must not be modified; it also imports torch
# through load_tok -> tokenizer, which this container does not have and does not need for a 30-line
# lexicon. So the three definitions are EXECUTED out of the pinned file verbatim: the name-classes
# used here are byte-identical to the ones the real tokenizer uses, with no edit and no torch.
def _load_pinned_nameclass():
    src = io.open(os.path.join(os.path.dirname(HERE.rstrip('/')), '..', 'vocab_v10', 'tokenizer_v10.py'),
                  encoding='utf-8').read() if False else None
    for cand in (os.path.join(HERE, '..', '..', 'vocab_v10', 'tokenizer_v10.py'),
                 os.path.join(C.D, 'vocab_v10', 'tokenizer_v10.py')):
        if os.path.exists(cand):
            src = io.open(cand, encoding='utf-8').read()
            break
    if src is None:
        return (lambda s: 0), ['NONE'], None
    m = re.search(r'^NAMECLASSES = .*?^def name_class\(ident\):.*?\n    return 0\n', src, re.S | re.M)
    if not m:
        return (lambda s: 0), ['NONE'], None
    ns = {'re': re}
    exec(compile(m.group(0), 'tokenizer_v10.py:NAMECLASSES', 'exec'), ns)
    return ns['name_class'], ns['NAMECLASSES'], cand


_name_class, _NC, _NC_SRC = _load_pinned_nameclass()

KEYWORDS = set(('function modifier returns return require revert assert throw if else for while do break continue '
                'mapping struct enum event emit public private internal external view pure payable constant '
                'immutable memory storage calldata new delete this super address uint int uint256 int256 uint8 '
                'bool bytes bytes32 string true false null unchecked assembly library interface contract '
                'constructor fallback receive using is as import pragma solidity override virtual indexed anonymous '
                'msg sender value data gas origin tx block timestamp number difficulty coinbase blockhash now '
                'call delegatecall staticcall callcode send transfer selfdestruct suicide balance code codehash '
                'keccak256 sha3 sha256 ripemd160 ecrecover addmod mulmod gasleft type abi encode encodePacked '
                'encodeWithSelector decode selector sub add mul div mod safeTransfer safeTransferFrom safeApprove '
                'approve transferFrom allowance totalSupply balanceOf mint burn wrap unwrap length push pop '
                'nonReentrant onlyOwner whenNotPaused initializer').split())


def abstract_tokens(body):
    out = []
    for t in TOK.findall(body):
        t = re.sub(r'\s+', '', t)
        dot = t.startswith('.')
        w = t[1:] if dot else t
        if not w or not (w[0].isalpha() or w[0] == '_'):
            out.append(t); continue
        if w in KEYWORDS:
            out.append(t)
        else:
            out.append(('.' if dot else '') + '<' + _NC[_name_class(w)] + '>')
    return ' '.join(out)


def side(salt, audit):
    return 'dev' if int(hashlib.md5((salt + '|' + audit).encode()).hexdigest(), 16) % 5 < 3 else 'hold'


def normtok(body):
    """Same tokenisation as v2, joined back into a string so the sklearn vectorisers can see it."""
    return ' '.join(re.sub(r'\s+', '', t) for t in TOK.findall(body))


def load(tag, bench, kind, salt):
    """-> list of rows: dict(side, text, raw, truth:set, fired:frozenset, audit, path, span)"""
    R = {o['path']: o for o in map(json.loads, gzip.open(os.path.join(tag, 'ext_findings.jsonl.gz'), 'rt'))}
    GT = em._load_gt_dappscan(bench, 50) if kind == 'dappscan' else em.load_gt(bench, kind)
    src, rows = {}, []
    for e in GT:
        o = R.get(e['path'])
        if o is None or not o['spans']:
            continue
        p = e['path']
        if p not in src:
            try:
                src[p] = CLEAN(open(os.path.join(bench, p), encoding='utf-8', errors='replace').read()).split('\n')
            except Exception:
                src[p] = None
        L = src[p]
        if not L:
            continue
        ann = collections.defaultdict(set)
        for v in e['vulnerabilities']:
            c = C.norm_cls(em.CAT2CLS.get(v['category']) or '')
            if not c:
                continue
            for ln in v['lines']:
                h = [(s, t) for _n, s, t in o['spans'] if s <= ln <= t]
                if h:
                    ann[min(h, key=lambda q: q[1] - q[0])].add(c)
        audit = e.get('partition') or '?'
        sp = 'xfer' if kind == 'XFER' else side(salt, audit)
        for (s, t), truth in ann.items():
            raw = '\n'.join(L[s - 1:t])
            fired = frozenset(x['cls'] for x in o['findings'] if s <= x['line'] <= t and x['cls'])
            rows.append(dict(side=sp, text=normtok(raw), abs=abstract_tokens(raw), raw=raw,
                             truth=frozenset(truth), fired=fired, audit=audit, path=p, span=(s, t)))
    return rows


def featurise(rows, fit_on=None):
    """text -> sparse features. Word n-grams over the normalised tokens plus char n-grams over the raw
    source; the char view is what catches `+=`, `.length`, `block.timestamp` shapes that the word view
    splits apart."""
    from scipy.sparse import hstack, csr_matrix
    return rows


def build(kind):
    word = TfidfVectorizer(analyzer='word', token_pattern=r'\S+', ngram_range=(1, 2),
                           min_df=2, sublinear_tf=True, max_features=60000)
    char = TfidfVectorizer(analyzer='char_wb', ngram_range=(3, 5), min_df=3,
                           sublinear_tf=True, max_features=60000)
    feats = FeatureUnion([('w', word), ('c', char)])
    if kind == 'logreg':
        clf = LogisticRegression(max_iter=4000, C=4.0, class_weight='balanced')
    elif kind == 'logreg_plain':
        clf = LogisticRegression(max_iter=4000, C=1.0)
    elif kind == 'svc':
        clf = LinearSVC(C=0.5, class_weight='balanced')
    elif kind == 'svc_plain':
        clf = LinearSVC(C=0.5)
    elif kind == 'rf':
        clf = RandomForestClassifier(n_estimators=400, min_samples_leaf=2, n_jobs=2, random_state=0,
                                     class_weight='balanced')
    else:
        raise SystemExit('unknown model ' + kind)
    return Pipeline([('f', feats), ('m', clf)])


def single_label(truth):
    """One label per span for the fit. Rarest class wins: a span annotated both IntegerOU and TOD is
    far more informative as TOD, and this keeps the rare classes from being swallowed."""
    return min(truth, key=lambda c: (RANK.get(c, 0), c))


def score(pipe, rows, prior, view='text'):
    if not rows:
        return None
    X = [r[view] for r in rows]
    yp = pipe.predict(X)
    ok = sum(p in r['truth'] for p, r in zip(yp, rows))
    base = sum(prior in r['truth'] for r in rows)
    return len(rows), ok / len(rows), base / len(rows)


def macro_recall(pipe, rows, view='text'):
    """Prior-free score. Per-class recall averaged over the classes actually present, so a model that
    only ever says the majority class scores 1/k however skewed the benchmark is. This is the number to
    read across benchmarks, because top-1 accuracy moves with the target's class prior even when the
    model's conditional P(class | content) is unchanged."""
    if not rows:
        return None
    yp = pipe.predict([r[view] for r in rows])
    hit, tot = collections.Counter(), collections.Counter()
    for p, r in zip(yp, rows):
        for c in r['truth']:
            tot[c] += 1
            hit[c] += (p == c)
    ks = [c for c in tot if tot[c] >= 5]
    if not ks:
        return None
    return (sum(hit[c] / tot[c] for c in ks) / len(ks), 1.0 / len(ks), len(ks),
            {c: '%d/%d' % (hit[c], tot[c]) for c in sorted(ks, key=lambda c: -tot[c])})


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--tag', required=True); ap.add_argument('--bench', required=True)
    ap.add_argument('--kind', default='dappscan'); ap.add_argument('--salt', default='disc')
    ap.add_argument('--xfer-tag'); ap.add_argument('--xfer-bench'); ap.add_argument('--xfer-kind', default='salzano')
    ap.add_argument('--view', default='text', choices=('text', 'abs', 'both'),
                    help="text = raw identifiers (does not transfer); abs = identifiers collapsed to the "
                         "pinned name-classes; both = the two concatenated")
    a = ap.parse_args()

    rows = load(a.tag, a.bench, a.kind, a.salt)
    dev = [r for r in rows if r['side'] == 'dev']
    hold = [r for r in rows if r['side'] == 'hold']
    print('spans: dev %d, hold %d  (audit dirs: dev %d, hold %d, overlap %d)'
          % (len(dev), len(hold), len({r['audit'] for r in dev}), len({r['audit'] for r in hold}),
             len({r['audit'] for r in dev} & {r['audit'] for r in hold})))

    global RANK
    cnt = collections.Counter(c for r in rows for c in r['truth'])
    RANK = {c: n for c, n in cnt.items()}
    prior = cnt.most_common(1)[0][0]
    print('prior class = %s (%d/%d spans carry it)' % (prior, cnt[prior], len(rows)))

    VIEW = a.view
    if VIEW == 'both':
        for r in rows:
            r['both'] = r['text'] + ' ' + r['abs']
    print('feature view: %s' % VIEW)
    ydev = [single_label(r['truth']) for r in dev]
    gdev = [r['audit'] for r in dev]
    Xdev = [r[VIEW] for r in dev]

    # ---- model selection: GroupKFold on dev only, grouped by audit directory
    print('\n--- model selection, GroupKFold(4) on DEV only, grouped by audit dir ---')
    print('%-14s %9s %9s' % ('model', 'cv_top1', 'cv_prior'))
    best, bestsc = None, -1
    for name in ('logreg', 'logreg_plain', 'svc', 'svc_plain', 'rf'):
        gkf = GroupKFold(n_splits=4)
        ok = bs = n = 0
        for tr, te in gkf.split(Xdev, ydev, gdev):
            if len({ydev[i] for i in tr}) < 2:
                continue
            pipe = build(name)
            pipe.fit([Xdev[i] for i in tr], [ydev[i] for i in tr])
            yp = pipe.predict([Xdev[i] for i in te])
            ok += sum(p in dev[i]['truth'] for p, i in zip(yp, te))
            bs += sum(prior in dev[i]['truth'] for i in te)
            n += len(te)
        print('%-14s %9.3f %9.3f' % (name, ok / n, bs / n))
        if ok / n > bestsc:
            best, bestsc = name, ok / n
    print('\nCV picks: %s (%.3f)' % (best, bestsc))

    # ---- fit once on all of dev, score hold ONCE
    pipe = build(best)
    pipe.fit(Xdev, ydev)
    print('\n--- hold, scored once with the CV-picked model (%s) ---' % best)
    print('%-18s %6s %9s %9s %9s %9s' % ('population', 'n', 'model', 'prior', 'gain', 'NB_v2'))
    NB = {'hold: all': 0.435, 'hold: wrong_class': 0.408, 'hold: no_anchor': 0.492}
    for nm, pop in (('hold: all', hold),
                    ('hold: wrong_class', [r for r in hold if r['fired'] and not (r['fired'] & r['truth'])]),
                    ('hold: no_anchor', [r for r in hold if not r['fired']]),
                    ('hold: anchor_ok', [r for r in hold if r['fired'] & r['truth']])):
        s = score(pipe, pop, prior, VIEW)
        if s:
            n, acc, base = s
            print('%-18s %6d %9.3f %9.3f %+9.3f %9s'
                  % (nm, n, acc, base, acc - base, ('%.3f' % NB[nm]) if nm in NB else '-'))

    # ---- cross-benchmark transfer: same model, a benchmark it has never seen
    if a.xfer_tag:
        xr = load(a.xfer_tag, a.xfer_bench, a.xfer_kind, a.salt)
        for r in xr:
            r['side'] = 'xfer'
            if VIEW == 'both':
                r['both'] = r['text'] + ' ' + r['abs']
        print('\n--- transfer: DAppSCAN-dev model on %s (%d spans), never fitted on ---'
              % (a.xfer_kind, len(xr)))
        xc = collections.Counter(c for r in xr for c in r['truth'])
        xprior = xc.most_common(1)[0][0]
        print('%-18s %6s %9s %9s %9s' % ('population', 'n', 'model', 'prior', 'gain'))
        for nm, pop in (('all', xr),
                        ('wrong_class', [r for r in xr if r['fired'] and not (r['fired'] & r['truth'])]),
                        ('no_anchor', [r for r in xr if not r['fired']])):
            s = score(pipe, pop, xprior, VIEW)
            if s:
                n, acc, base = s
                print('%-18s %6d %9.3f %9.3f %+9.3f' % (nm, n, acc, base, acc - base))
        print('\nprior-free view (macro-recall over classes with >=5 cases; a majority-only model scores 1/k):')
        for nm, pop in (('hold (dappscan)', hold), ('%s (transfer)' % a.xfer_kind, xr)):
            m = macro_recall(pipe, pop, VIEW)
            if m:
                print('  %-20s macro-recall %.3f   floor 1/%d = %.3f   per class %s'
                      % (nm, m[0], m[2], m[1], m[3]))

    # ---- what the gain is worth in L1, the metric the project reports
    wc = [r for r in hold if r['fired'] and not (r['fired'] & r['truth'])]
    na = [r for r in hold if not r['fired']]
    if wc:
        s = score(pipe, wc, prior, VIEW)
        print('\nL1 arithmetic on hold: %d wrong_class spans, model gets %d of them right.'
              % (s[0], round(s[1] * s[0])))
        print('Those are spans no anchor can ever reach, so they are additive to any rule work.')

    # ---- confusion, to see WHICH classes the content separates
    print('\nconfusion on hold (row = truth, col = predicted), classes with >=4 cases:')
    cm = collections.Counter()
    yp = pipe.predict([r[VIEW] for r in hold])
    for p, r in zip(yp, hold):
        for c in r['truth']:
            cm[(c, p)] += 1
    rws = [c for c in sorted({k[0] for k in cm}, key=lambda c: -sum(v for k, v in cm.items() if k[0] == c))
           if sum(v for k, v in cm.items() if k[0] == c) >= 4]
    cols = sorted({k[1] for k in cm})
    print('  %-14s %s' % ('', ' '.join('%6s' % c[:6] for c in cols)))
    for r in rws:
        print('  %-14s %s' % (r, ' '.join('%6d' % cm[(r, c)] for c in cols)))


if __name__ == '__main__':
    main()

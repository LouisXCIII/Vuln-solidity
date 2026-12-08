"""discriminate_v2.py - does the function's CONTENT carry signal about the true class, where anchors do not?

discriminate_v1 showed the fired-class set is useless for this: +0.041 on the held-out half against the prior,
with n=49, i.e. noise. So the question moves to content. This fits a plain multinomial naive Bayes over source
tokens of the annotated function, fits on the dev half of the audit split and evaluates on the hold half.

The point is NOT to ship this classifier. It is to measure whether content-based discrimination is learnable at
all, and to leave a contamination-free target with a measured baseline for the pipeline's own model: the 185
wrong_class cases are the mass that no anchor can reach (preflight_mech.py), so this is where the remaining
headroom lives.

Reported against the class prior, and over two populations:
  wrong_class   the spans anchors get wrong - the mass at stake
  all           every annotated span, which is what the model on the slice actually sees

Usage: python3 -I pick_by_class/rules_v11/discriminate_v2.py <out-tag> <bench> <kind> [--salt disc]
"""
import os, sys, re, json, gzip, math, hashlib, argparse, collections, importlib.util as _u

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import _common_v11 as C
_spec = _u.spec_from_file_location('em', os.path.join(HERE, 'ext_measure.py'))
em = _u.module_from_spec(_spec)
_spec.loader.exec_module(em)
sys.path.insert(0, C.D)
from label_unified_v9 import blank_comments_keep_bytes as CLEAN

TOK = re.compile(r'[A-Za-z_]\w+|\.\s*\w+|[+\-*/%<>=!&|^]{1,3}')


def side(salt, audit):
    return 'dev' if int(hashlib.md5((salt + '|' + audit).encode()).hexdigest(), 16) % 5 < 3 else 'hold'


def tokens(body):
    out = []
    for t in TOK.findall(body):
        t = re.sub(r'\s+', '', t)
        out.append(t)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('tag'); ap.add_argument('bench'); ap.add_argument('kind'); ap.add_argument('--salt', default='disc')
    a = ap.parse_args()

    R = {o['path']: o for o in map(json.loads, gzip.open(os.path.join(a.tag, 'ext_findings.jsonl.gz'), 'rt'))}
    GT = em._load_gt_dappscan(a.bench, 50) if a.kind == 'dappscan' else em.load_gt(a.bench, a.kind)
    src = {}
    data = []
    for e in GT:
        o = R.get(e['path'])
        if o is None or not o['spans']:
            continue
        p = e['path']
        if p not in src:
            try:
                src[p] = CLEAN(open(os.path.join(a.bench, p), encoding='utf-8', errors='replace').read()).split('\n')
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
        sp = side(a.salt, e.get('partition') or '?') if a.kind == 'dappscan' else 'salzano'
        for (s, t), truth in ann.items():
            fired = frozenset(x['cls'] for x in o['findings'] if s <= x['line'] <= t and x['cls'])
            data.append((sp, tokens('\n'.join(L[s - 1:t])), frozenset(truth), fired))

    dev = [d for d in data if d[0] == 'dev']
    hold = [d for d in data if d[0] == 'hold']
    print('spans: dev %d, hold %d' % (len(dev), len(hold)))
    if not dev or not hold:
        print('khong du du lieu'); return

    # multinomial naive Bayes, one label per span (the first truth class, alphabetical, for a single-label fit)
    cls_tok = collections.defaultdict(collections.Counter)
    cls_n = collections.Counter()
    vocab = set()
    for _s, tk, truth, _f in dev:
        for c in truth:
            cls_n[c] += 1
            cls_tok[c].update(tk)
            vocab.update(tk)
    V = len(vocab) or 1
    tot = {c: sum(cls_tok[c].values()) for c in cls_tok}
    logprior = {c: math.log(cls_n[c] / sum(cls_n.values())) for c in cls_n}

    def predict(tk):
        best, bs = None, -1e18
        for c in cls_n:
            s = logprior[c]
            den = math.log(tot[c] + V)
            for w in tk:
                s += math.log(cls_tok[c].get(w, 0) + 1) - den
            if s > bs:
                best, bs = c, s
        return best

    top_prior = cls_n.most_common(1)[0][0]
    print('\n%-14s %6s %9s %9s %9s' % ('tap', 'n', 'NB', 'prior', 'tang'))
    for nm, pop in (('hold: all', hold),
                    ('hold: wrong', [d for d in hold if d[3] and not (d[3] & d[2])]),
                    ('hold: no_anchor', [d for d in hold if not d[3]]),
                    ('dev: all (fit)', dev)):
        if not pop:
            continue
        ok = sum(predict(d[1]) in d[2] for d in pop)
        base = sum(top_prior in d[2] for d in pop)
        n = len(pop)
        print('%-14s %6d %9.3f %9.3f %+9.3f' % (nm, n, ok / n, base / n, ok / n - base / n))

    print('\nma tran nham lan tren hold (hang = that, cot = NB du doan), chi cac lop co >=4 ca:')
    cm = collections.Counter()
    for d in hold:
        p = predict(d[1])
        for c in d[2]:
            cm[(c, p)] += 1
    rows = sorted({k[0] for k in cm}, key=lambda c: -sum(v for k, v in cm.items() if k[0] == c))
    cols = sorted({k[1] for k in cm})
    rows = [r for r in rows if sum(v for k, v in cm.items() if k[0] == r) >= 4]
    print('  %-14s %s' % ('', ' '.join('%6s' % c[:6] for c in cols)))
    for r in rows:
        print('  %-14s %s' % (r, ' '.join('%6d' % cm[(r, c)] for c in cols)))


if __name__ == '__main__':
    main()

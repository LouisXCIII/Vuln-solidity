#!/usr/bin/env python3
"""leak_check.py - how much of the label can be read from the way a row was BUILT, without reading the code?

  python3 leak_check.py --data <release dir with train.jsonl.gz, val.jsonl.gz> --out LEAK.json [--split train]

Run it on release_weak_v1 first (baseline, expected to FAIL) and then on release_weak_v2. Holdout files are never opened.

Checks
  A  invariants      rows made by enrich_integrate_v9 / mutants / rows with token_lines not aligned to indices; groups and token
                     sequences shared by train and val. All must be 0.
  B  construction    per class: AUC of the training target predicted from construction features ONLY (edges / token_lines / line_order
                     present, slice_method, ast_mode, tokenization_source, which punctuation format the tokenizer produced).
                     Group-disjoint 5-fold CV, 95 % CI by group bootstrap. Also reported: the AUC of each feature alone (which one leaks) and
                     the AUC without enrich and mutant rows (what a rebuild cannot fix). slice_method follows the anchor type, and ast_mode
                     the project's compiler, so a leak through them is not repaired by rebuilding the enrich rows.
                     PASS: CI upper <= --max-auc. FAIL: CI lower > --max-auc. Otherwise INCONCLUSIVE (too few groups to tell).
  C  one-sided cells per class: share of positive weight in (src_kind, anchor type) cells that hold no negative at all. In such a cell
                     "where the row came from" equals "vulnerable". FAIL above --max-one-sided. Rebuilding the slices does not fix this.
  S  source          per class: AUC of the target predicted from src_kind alone, and labelled rows per split. Information only. High means the
                     positives come from their own sources: judge the model INSIDE those sources. No val positives = no threshold can be set.
  D  row kind        bag-of-token AUC, rebuilt/enrich rows vs corpus rows, on positives only (the test reported as 0.991 for v1).
                     Information only: after the rebuild the two sides still hold different projects, so 0.5 is not expected.

The training target is the trainer's own (train_cloud_v9.targets_weights): y where w > 0, else y_weak where w_weak > 0.
Exit code: 0 all PASS, 1 any FAIL, 2 no FAIL but something INCONCLUSIVE."""
import argparse, collections, gzip, hashlib, json, os, sys
import numpy as np

CL10 = ['IntegerOU', 'DoS', 'Reentrancy', 'CallToUnknown', 'DoSGas', 'UncheckedCall', 'TOD', 'Timestamp', 'UnusedReturn', 'AccessControl']
# vocab_v9 ids. Only WHICH format occurs is used: a single id such as '.' would also say that the code makes a member call.
MERGED_IDS = frozenset((5, 6, 7, 8, 9, 10))                              # <PAREN> <PUNC> <ARITH> <ASSIGN> <CMP> <BLOCK>: old tokenizer flags
SPLIT_IDS = frozenset((4526, 4527, 4528, 4529, 4530, 4531, 4532))         # ( ) { } . ; ,: v9 flags
PARTS = ('edges', 'token_lines', 'line_order', 'method', 'ast', 'source', 'fmt')
ENRICH_KINDS = ('enrich', 'ctu_aec', 'topup_', 'mut_v5_')


def is_mutant(r):
    return str(r.get('src_kind') or '').startswith('mut_') or 'mutant' in json.dumps(r.get('prov') or {}).lower()


def is_enrich(r):
    """Built outside the corpus pipeline (MAILBOX_to_cloud_2026-12-22_kaggle_status.md, fact 2). Rows rebuilt by v2 keep their src_kind
    but carry v2_origin, so they are not counted."""
    if r.get('v2_origin') == 'regen': return False
    if r.get('tokenization_source') == 'anchor_slice' and r.get('edges') and r.get('token_lines') is not None: return False   # rebuilt by another builder
    return r.get('tokenization_source') == 'enrich_integrate_v9' or str(r.get('src_kind') or '').startswith(ENRICH_KINDS)


def targets(r):
    """-> [(class index, 0/1, weight)] exactly as the trainer sees them (weak weight unscaled)."""
    out = []
    for c in range(10):
        if r['w'][c] > 0: out.append((c, int(r['y'][c]), float(r['w'][c])))
        elif r['w_weak'][c] > 0: out.append((c, int(r['y_weak'][c]), float(r['w_weak'][c])))
    return out


def construction(r):
    """Hashable tuple of construction facts. Counts and lengths are left out: they also reflect the code itself."""
    ids = set(r.get('indices') or ())
    e = r.get('edges')
    return ('edges:' + ('none' if e is None else 'some' if e else 'empty'), 'token_lines:%d' % (r.get('token_lines') is not None),
            'line_order:%d' % bool(r.get('line_order')), 'method:%s' % r.get('slice_method'), 'ast:%s' % r.get('ast_mode'),
            'source:%s' % r.get('tokenization_source'), 'fmt:merged%d_split%d' % (bool(ids & MERGED_IDS), bool(ids & SPLIT_IDS)))


def h01(*k):
    return int(hashlib.sha1('|'.join(map(str, k)).encode()).hexdigest()[:12], 16) / 16 ** 12


def seq_hash(ids):
    return hashlib.blake2b(np.asarray(ids, np.int32).tobytes(), digest_size=12).digest()


def auc(y, s, w=None):
    """Weighted Mann-Whitney AUC, ties count half."""
    w = np.ones(len(y)) if w is None else w
    _, inv = np.unique(s, return_inverse=True)
    p = np.bincount(inv, w * (y == 1)); n = np.bincount(inv, w * (y == 0))
    if p.sum() == 0 or n.sum() == 0: return float('nan')
    return float((p * (np.cumsum(n) - n / 2)).sum() / (p.sum() * n.sum()))


def grouped_auc(X, y, groups, make, seed=0, boot=200):
    """Out-of-fold AUC with group-disjoint folds, and a 95 % CI from resampling groups. Folds are mixed by within-fold rank."""
    from sklearn.model_selection import StratifiedGroupKFold
    _, g = np.unique(np.asarray(groups), return_inverse=True)
    k = min(5, len(set(g[y == 1])), len(set(g[y == 0])))
    if k < 2: return None
    s = np.full(len(y), 0.5)
    for tr, te in StratifiedGroupKFold(k, shuffle=True, random_state=seed).split(X, y, g):
        if len(set(y[tr])) == 2: s[te] = make().fit(X[tr], y[tr]).predict_proba(X[te])[:, 1]
    rng = np.random.default_rng(seed); G = g.max() + 1
    bs = [auc(y, s, np.bincount(rng.integers(0, G, G), minlength=G)[g].astype(float)) for _ in range(boot)]
    bs = [b for b in bs if b == b]
    if not bs: return dict(auc=round(auc(y, s), 4))
    return dict(auc=round(auc(y, s), 4), lo=round(float(np.percentile(bs, 2.5)), 4), hi=round(float(np.percentile(bs, 97.5)), 4),
                n_pos=int((y == 1).sum()), n_neg=int((y == 0).sum()), n_groups=int(G))


def rows_of(path):
    with gzip.open(path, 'rt') as f:
        for l in f: yield json.loads(l)


def run(data, split='train', max_auc=0.60, max_one_sided=0.20, cap=20000, seed=0):
    from scipy.sparse import csr_matrix
    from sklearn.linear_model import LogisticRegression
    from sklearn.tree import DecisionTreeClassifier
    inv = collections.Counter(); seqs = {}; grp = {}
    per = {c: [] for c in range(10)}; cells = {c: collections.defaultdict(lambda: [0.0, 0.0]) for c in range(10)}
    count = {sp: [[0, 0] for _ in range(10)] for sp in ('train', 'val')}
    kind = {0: [], 1: []}; feats = {}; n = collections.Counter(); special = collections.defaultdict(collections.Counter)
    for sp in ('train', 'val'):
        p = os.path.join(data, sp + '.jsonl.gz')
        if not os.path.exists(p): continue
        seqs[sp] = set(); grp[sp] = set()
        for i, r in enumerate(rows_of(p)):
            n[sp] += 1; seqs[sp].add(seq_hash(r['indices'])); grp[sp].add(str(r['group_id']))
            inv['enrich_rows_' + sp] += is_enrich(r); inv['mutant_rows_' + sp] += is_mutant(r)
            inv['token_lines_misaligned_' + sp] += r.get('token_lines') is not None and len(r['token_lines']) != len(r['indices'])
            for c, y, _ in targets(r): count[sp][c][y] += 1
            if sp != split: continue
            t = targets(r); out = is_enrich(r) or is_mutant(r)
            if out:
                sk = '%s%s' % (r.get('src_kind'), ' [mutant]' if is_mutant(r) else ''); special[sk]['rows'] += 1
                for c, y, _ in t: special[sk]['%s|%s' % (CL10[c], 'pos' if y else 'neg')] += 1
            g = str(r['group_id']); f = construction(r); f = feats.setdefault(f, len(feats))
            a = r.get('anchor') or {}; cell = '%s|%s' % (r.get('src_kind'), a.get('vuln_type') if isinstance(a, dict) else a)
            for c, y, w in t:
                per[c].append((y, g, f, out, str(r.get('src_kind')))); cells[c][cell][y] += w
            if any(y for _, y, _ in t):
                o = int(is_enrich(r) or r.get('v2_origin') == 'regen')
                kind[o].append((h01(seed, 'kind', g), g, np.unique(np.asarray(r['indices'], np.int32))))
                if len(kind[o]) > 2 * cap: kind[o].sort(key=lambda x: x[:2]); del kind[o][cap:]
    if 'val' in seqs and 'train' in seqs:
        inv['groups_shared_train_val'] = len(grp['train'] & grp['val']); inv['token_seqs_shared_train_val'] = len(seqs['train'] & seqs['val'])
    F = list(feats); names = sorted({x for f in F for x in f}); ix = {x: j for j, x in enumerate(names)}
    M = np.zeros((len(F), max(1, len(names))), np.float32)
    for i, f in enumerate(F): M[i, [ix[x] for x in f]] = 1
    res = dict(data=os.path.abspath(data), split=split, rows=dict(n), limits=dict(max_auc=max_auc, max_one_sided=max_one_sided),
               invariants={k: int(v) for k, v in sorted(inv.items())}, classes={})
    res['enrich_and_mutant_rows'] = {k: dict(v) for k, v in sorted(special.items())}
    res['invariants_verdict'] = 'PASS' if not any(inv.values()) else 'FAIL'
    for c in range(10):
        P = per[c]; d = res['classes'][CL10[c]] = {}
        d['labelled_rows'] = {sp: dict(pos=count[sp][c][1], neg=count[sp][c][0]) for sp in count if n[sp]}
        def sample(P, S=None):
            # sample whole groups, positives and negatives separately, so a rare class keeps all its rows
            keep = []
            for y in (0, 1):
                q = sorted((h01(seed, c, p[1]), p[1], i) for i, p in enumerate(P) if p[0] == y); keep += [i for _, _, i in q[:cap]]
            if S is not None: X = np.eye(len(S), dtype=np.float32)[[S[P[i][4]] for i in keep]] if keep else np.zeros((0, len(S)))
            else: X = M[[P[i][2] for i in keep]] if keep else M[:0]
            return np.array([P[i][0] for i in keep], int), [P[i][1] for i in keep], X
        tree = lambda: DecisionTreeClassifier(min_samples_leaf=5, max_depth=8, random_state=seed)
        y, g, X = sample(P); r = grouped_auc(X, y, g, tree, seed) if len(set(y)) == 2 else None
        if r:
            d['by_feature'] = {}
            for part in PARTS:
                cols = [j for j, x in enumerate(names) if x.split(':')[0] == part]
                if len(cols) > 1: d['by_feature'][part] = grouped_auc(X[:, cols], y, g, tree, seed, boot=0)['auc']
        S = {k: j for j, k in enumerate(sorted({p[4] for p in P}))}; ys, gs, Xs = sample(P, S)
        d['source_only'] = grouped_auc(Xs, ys, gs, tree, seed, boot=0) if len(set(ys)) == 2 else None
        y2, g2, X2 = sample([p for p in P if not p[3]]); d['without_enrich'] = grouped_auc(X2, y2, g2, tree, seed) if len(set(y2)) == 2 else None
        d['construction'] = r or dict(auc=None, n_pos=int((y == 1).sum()), n_neg=int((y == 0).sum()))
        d['construction']['verdict'] = ('NOT_MEASURABLE' if r is None else 'PASS' if r['hi'] <= max_auc else 'FAIL' if r['lo'] > max_auc else 'INCONCLUSIVE')
        tot = sum(v[1] for v in cells[c].values()); one = {k: round(v[1], 2) for k, v in cells[c].items() if v[1] > 0 and v[0] == 0}
        sh = sum(one.values()) / tot if tot else None
        d['one_sided'] = dict(share_of_positive_weight=None if sh is None else round(sh, 4), verdict='NO_POSITIVES' if sh is None else 'PASS' if sh <= max_one_sided else 'FAIL',
                              largest_cells=dict(sorted(one.items(), key=lambda x: -x[1])[:5]))
    if kind[0] and kind[1]:
        K = [(0,) + x for x in sorted(kind[0], key=lambda x: x[:2])[:cap]] + [(1,) + x for x in sorted(kind[1], key=lambda x: x[:2])[:cap]]
        ptr = np.cumsum([0] + [len(x[3]) for x in K]); col = np.concatenate([x[3] for x in K])
        X = csr_matrix((np.ones(len(col), np.float32), col, ptr), shape=(len(K), int(col.max()) + 1))
        res['row_kind_bag_of_tokens'] = grouped_auc(X, np.array([x[0] for x in K]), [x[2] for x in K], lambda: LogisticRegression(max_iter=300), seed)
    else: res['row_kind_bag_of_tokens'] = None
    v = [res['invariants_verdict']] + [d[k]['verdict'] for d in res['classes'].values() for k in ('construction', 'one_sided')]
    res['verdict'] = 'FAIL' if 'FAIL' in v else 'INCONCLUSIVE' if set(v) - {'PASS'} else 'PASS'
    return res


def main():
    ap = argparse.ArgumentParser(); ap.add_argument('--data', required=True); ap.add_argument('--out', required=True)
    ap.add_argument('--split', default='train', choices=['train', 'val']); ap.add_argument('--max-auc', type=float, default=0.60)
    ap.add_argument('--max-one-sided', type=float, default=0.20); ap.add_argument('--cap', type=int, default=20000)
    a = ap.parse_args(); r = run(a.data, a.split, a.max_auc, a.max_one_sided, a.cap)
    with open(a.out, 'w') as f: json.dump(r, f, indent=1)
    print('invariants', r['invariants_verdict'], r['invariants'])
    for c, d in r['classes'].items():
        b, o = d['construction'], d['one_sided']
        print('%-14s construction AUC %s [%s, %s] pos %d neg %d %-14s | one-sided %s %s' % (c, b.get('auc'), b.get('lo'), b.get('hi'), b['n_pos'], b['n_neg'],
              b['verdict'], o['share_of_positive_weight'], o['verdict']))
    print('\nwhich feature leaks (AUC of one feature alone) | AUC without enrich and mutant rows')
    for c, d in r['classes'].items():
        o = d['without_enrich']; print('%-14s %s | %s' % (c, ' '.join('%s %.3f' % x for x in sorted(d.get('by_feature', {}).items(), key=lambda x: -x[1]) if x[1] >= 0.52) or '-',
              '%.3f [%.3f, %.3f] pos %d neg %d' % (o['auc'], o['lo'], o['hi'], o['n_pos'], o['n_neg']) if o else 'not measurable'))
    print('\nAUC from the source name alone | labelled rows')
    for c, d in r['classes'].items():
        print('%-14s %s | %s' % (c, d['source_only'] and d['source_only']['auc'], '  '.join('%s pos %d neg %d' % (k, v['pos'], v['neg']) for k, v in d['labelled_rows'].items())))
    print('\nenrich and mutant rows by src_kind')
    for k, v in r['enrich_and_mutant_rows'].items(): print('  %s: %s' % (k, v))
    print('\nrow kind (bag of tokens):', r['row_kind_bag_of_tokens']); print('VERDICT', r['verdict'])
    sys.exit({'PASS': 0, 'FAIL': 1, 'INCONCLUSIVE': 2}[r['verdict']])


if __name__ == '__main__': main()

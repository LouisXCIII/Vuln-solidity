"""train_eval_v1.py (2026-12-15) - PREREG_mutation_v1 §5-6: train arms M / N / M+N, score once on natural agent gold.

Model: TF-IDF over code tokens (comments stripped; identifiers, numbers, operators; unigrams + bigrams) + L2 logistic regression,
C picked by family-grouped 3-fold CV (average precision) inside the training rows. Gold rows are never trained.
Comparators on the same gold items: RULE-ANY (any v10 R: rule of the class, v10_pc15), RULE-LABEL (R:RET_V11_USER_TOKEN),
DIFF-ONLY (regex for the post-mutation surface). Decision: arm POSITIVE iff the paired-bootstrap 95% lower bound of
AP(arm) - max AP(comparators) is > 0.
Secondary (A2, declared before scoring): the same arms with every training row from a family that has a gold item removed.
  python3 -I pick_by_class/mutation_v1/train_eval_v1.py --cls UnusedReturn
"""
import os, sys, re, json, gzip, random, argparse, collections
import numpy as np
from scipy.sparse import hstack
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score
from sklearn.model_selection import GroupKFold
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import mutate_v1 as M

SEED = 20261215
EVAL_KITS = ['../agent_gold_v1_480', '../agent_gold_v1_714', '../agent_gold_v2_66', 'pick_by_class/human_gold_v3']
TOK = re.compile(r'[A-Za-z_]\w*|\d+|==|!=|<=|>=|&&|\|\||\+=|-=|\*=|[-+*/%<>=!&|^~?:;,.(){}\[\]]')


def toks(code): return TOK.findall(M.strip_comments(code))
def bigrams(code): t = toks(code); return [a + ' ' + b for a, b in zip(t, t[1:])]


def gold_items(c):
    """agreed (row -> VULN?) per class over the evaluation kits; rows with conflicting agreed labels are dropped."""
    lab = collections.defaultdict(set); kit_of = {}
    for k in EVAL_KITS:
        key = os.path.join(M.D, k, 'KEY_local_do_not_share.tsv')
        if not os.path.exists(key): continue
        K = {l.split('\t')[0]: l.split('\t') for l in open(key).read().split('\n')[1:] if l}
        A = [{l.split('\t')[0]: (l.split('\t') + [''])[1].strip().upper() for l in open(os.path.join(M.D, k, 'answers_rater%d.tsv' % i)).read().split('\n')[1:] if l}
             for i in (1, 2)]
        for it, row in K.items():
            if M.FE.NORM.get(row[2], row[2]) != c: continue
            a, b = A[0].get(it, ''), A[1].get(it, '')
            if a == b and a in ('VULN', 'SAFE'): lab[row[1]].add(a == 'VULN'); kit_of[row[1]] = k.split('/')[-1]
    return {r: s.pop() for r, s in lab.items() if len(s) == 1}, kit_of


def diff_only(code, c):
    s = M.strip_comments(code); n = 0
    if c == 'UnusedReturn':
        for l in s.split('\n'):
            if re.match(r'^\s*(?!require|if|return|emit|assert)[A-Za-z_][\w.]*(?:\[[^\]]*\])*(?:\([^()]*\))?\s*\.\s*(?:transfer\s*\([^;]*,[^;]*\)|transferFrom|send|call)\b[^;=]*;\s*$', l):
                n += 1
        for m in re.finditer(r'\bbool\s+(\w+)\s*\)?[^;]*=\s*[^;]*\.\s*(?:transfer|transferFrom|send|call)\b[^;]*;', s):
            if not re.search(r'\b' + m.group(1) + r'\b', s[m.end():]): n += 1
    else:
        n = len(re.findall(r'\bunchecked\s*\{[^}]*?[-+*]=?\s*\w', s))
    return n


def ap_boot(y, scores, rng, B=2000):
    y = np.asarray(y); n = len(y); out = []
    for _ in range(B):
        i = rng.integers(0, n, n)
        if y[i].sum() == 0 or y[i].sum() == n: continue
        out.append({k: average_precision_score(y[i], np.asarray(v)[i]) for k, v in scores.items()})
    return out


def fit(texts, y, groups):
    v1 = TfidfVectorizer(analyzer=toks, min_df=2, sublinear_tf=True); v2 = TfidfVectorizer(analyzer=bigrams, min_df=2, sublinear_tf=True)
    X = hstack([v1.fit_transform(texts), v2.fit_transform(texts)]).tocsr()
    best, bc = -1, 1.0
    for C in (0.1, 0.3, 1, 3, 10):
        ps = np.zeros(len(y))
        for tr, te in GroupKFold(3).split(X, y, groups):
            m = LogisticRegression(C=C, max_iter=3000, class_weight='balanced').fit(X[tr], y[tr]); ps[te] = m.predict_proba(X[te])[:, 1]
        ap = average_precision_score(y, ps)
        if ap > best: best, bc = ap, C
    m = LogisticRegression(C=bc, max_iter=3000, class_weight='balanced').fit(X, y)
    return (lambda T: m.predict_proba(hstack([v1.transform(T), v2.transform(T)]).tocsr())[:, 1]), dict(C=bc, cv_ap=round(best, 3), n=len(y), pos=int(y.sum()))


def main():
    ap = argparse.ArgumentParser(); ap.add_argument('--cls', default='UnusedReturn'); ap.add_argument('--arms', default='M,N,M+N', help='arms allowed by the §4.3 gate')
    a = ap.parse_args(); c = a.cls
    raw, feats, gold, X, U2R, R2F, T = M.load('v10_pc15'); cmap = M.TL.rule_class_map('v10_pc15')
    G, kit_of = gold_items(c)
    G = {r: y for r, y in G.items() if r in raw and raw[r].get('code')}
    gfam = {raw[r]['family'] for r in G}
    mut = [x for x in map(json.loads, gzip.open(os.path.join(HERE, 'out', 'mutants.jsonl.gz'), 'rt')) if x['cls'] == c]
    hosts = {x['host'] for x in mut}; rng = random.Random(SEED)
    ol = sorted(rid for rid, r in raw.items() if r['cls'] == 'OtherLogic' and rid not in gold and rid not in hosts and r.get('code')
                and feats.get(rid) and feats[rid]['ok'] and not any(cmap.get(x) == c for x in feats[rid]['feats']))
    rng.shuffle(ol); ol = ol[:5 * max(1, len(mut))]
    natpos = []
    for l in gzip.open(os.path.join(M.D, 'pick_by_class/unified_v1/out/positives_v2/labels_v2.jsonl.gz'), 'rt'):
        o = json.loads(l)
        if o['cls'] == c and o['y'] == 1 and not o['in_gold'] and o['id'] not in gold and o['id'] in raw and raw[o['id']].get('code'): natpos.append(o['id'])
    negfix = [rid for rid, r in raw.items() if M.FE.NORM.get(r['cls'], r['cls']) == c and r['role'] in ('neg_after_fix', 'neg_verified')
              and rid not in gold and r.get('code')] if c == 'IntegerOU' else []
    row = lambda rid, y: (raw[rid]['code'], y, raw[rid]['family'])
    arms = {}
    if mut: arms['M'] = [(x['code'], 1, x['family']) for x in mut] + [row(x['host'], 0) for x in mut] + [row(r, 0) for r in ol + negfix]
    if c == 'UnusedReturn':
        arms['N'] = [row(r, 1) for r in natpos] + [row(r, 0) for r in ol]
        if mut: arms['M+N'] = arms['M'] + [row(r, 1) for r in natpos]
    arms = {k: v for k, v in arms.items() if k in a.arms.split(',')}
    gid = sorted(G); gy = np.array([int(G[r]) for r in gid]); gcode = [raw[r]['code'] for r in gid]
    scores = {'RULE-ANY': [float(any(x.startswith('R:') and cmap.get(x) == c for x in feats[r]['feats'])) if r in feats else 0.0 for r in gid],
              'DIFF-ONLY': [float(diff_only(raw[r]['code'], c)) for r in gid]}
    if c == 'UnusedReturn': scores['RULE-LABEL'] = [float('R:RET_V11_USER_TOKEN' in feats[r]['feats']) if r in feats else 0.0 for r in gid]
    comps = list(scores); info = {}
    for variant in ('primary', 'no_gold_families'):
        for k, rows in arms.items():
            rr = [t for t in rows if variant == 'primary' or t[2] not in gfam]
            if sum(t[1] for t in rr) < 5: info['%s/%s' % (variant, k)] = 'too few positives'; continue
            pred, inf = fit([t[0] for t in rr], np.array([t[1] for t in rr]), [t[2] for t in rr])
            scores['%s/%s' % (variant, k)] = list(pred(gcode)); info['%s/%s' % (variant, k)] = inf
    R = dict(cls=c, gold_n=len(gid), gold_pos=int(gy.sum()), gold_by_kit=collections.Counter(kit_of[r] for r in gid),
             train=info, mutants=len(mut), natural_pos=len(natpos), ol_neg=len(ol),
             AP={k: round(average_precision_score(gy, v), 3) for k, v in scores.items()})
    rule = np.array(scores['RULE-ANY']); rec = (rule * gy).sum() / max(1, gy.sum())
    R['rule_any_point'] = dict(recall=round(rec, 3), precision=round((rule * gy).sum() / max(1, rule.sum()), 3))
    R['precision_at_rule_recall'] = {}
    for k, v in scores.items():
        if k in comps: continue
        o = np.argsort(-np.asarray(v)); tp = np.cumsum(gy[o]); j = int(np.argmax(tp >= rec * gy.sum()))
        R['precision_at_rule_recall'][k] = round(float(tp[j] / (j + 1)), 3)
    boots = ap_boot(gy, scores, np.random.default_rng(SEED)); R['decision'] = {}
    for k in scores:
        if k in comps: continue
        d = np.array([b[k] - max(b[x] for x in comps) for b in boots])
        R['decision'][k] = dict(diff=round(float(np.mean(d)), 3), lb95=round(float(np.percentile(d, 2.5)), 3), ub95=round(float(np.percentile(d, 97.5)), 3),
                                verdict='POSITIVE' if np.percentile(d, 2.5) > 0 else 'NEGATIVE')
    json.dump(R, open(os.path.join(HERE, 'out', 'eval_%s.json' % c), 'w'), indent=1, default=int); print(json.dumps(R, indent=1, default=int))


if __name__ == '__main__':
    main()

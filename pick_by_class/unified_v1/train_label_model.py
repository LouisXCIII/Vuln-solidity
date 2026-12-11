"""train_label_model.py - unified per-function, per-class label model with abstention (2026-12-11, review round 1 applied).

Combines what three sessions measured: this machine (rules v10, clean-label scoring, blind audits), rules_v11 (callee provenance
code), sigmine (tiered emission with a precision target). Numbers from the two cloud branches are development numbers only.

  python3 -I pick_by_class/unified_v1/train_label_model.py [--arm A|B|both] [--target 0.9] [--neg-mode full|half|exclude_hit|all] [--dev-look-hold]

What the numbers mean (read before quoting any of them)
- Every precision here is AGREEMENT WITH THE DATASET LABELS ("label-agreement"), not true precision. Arm A labels are noisy
  (the model reproduces their noise: Timestamp arm A learns "uses the timestamp"); hard negatives contain real bugs. A tier is
  called LABEL-AGREE, never "label-grade": a rule or tier becomes label-grade only after the human gold confirms it.
- Hold (family folds 3-4) is NOT fresh for anything rule-derived: hold numbers have been reported since 2026-12-07 and rules were
  added/dropped after seeing them. --dev-look-hold scores it as a declared development look. The real gate is a new human-gold
  hold (positives AND negatives) drawn from families nobody inspected, then the PROTECTED one-look.

Design (each choice answers a measured failure)
- Unit = function; one binary model per class. Features = mechanisms only (features.py); no tokens (C-view INDEP72 AUC 0.235).
- Model = L2 logistic regression or HistGradientBoosting, picked by OOF average precision on dev; a supervised fit weighs correlated
  rules jointly (OR gives each one vote; Dawid-Skene assumes independence and collapses on correlated copies).
- Folds = family hash. OOF = leave-one-fold-out over dev folds 0-2. The threshold tau is chosen on folds 0-1 only and checked on
  fold 2 (no max-over-thresholds optimism), min support 30 (10/10 has a Wilson LCB of only 0.72).
- Negatives: --neg-mode full (OtherLogic y=0 weight 1), half (OtherLogic weight 0.5), exclude_hit (OtherLogic rows where a rule of
  the class fires are left out of TRAINING). The evaluation set is always the full set so the modes are comparable.
- IntegerOU: C:pre08 is causal (a wrap needs < 0.8) but also the era. Its LABEL-AGREE threshold must be reached within pre-0.8 rows
  alone, and no IntegerOU tier is emitted on 0.8+ code without an unchecked / assembly / downcast feature.
- Arms: A (MAIN) = dataset labels. B (DECLARED ABLATION) = agent relabels (LLM verdicts). BadRandomness exists only in B.
Writes pick_by_class/unified_v1/out/<arm>_<negmode>/{report.json, REPORT.md, labels.jsonl.gz, weights_<class>.tsv}.
"""
import os, re, sys, csv, json, gzip, math, pickle, argparse, collections
import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.metrics import roc_auc_score, average_precision_score
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import features as FE
D = FE.D
CLS = ['Reentrancy', 'TOD', 'DoS', 'AccessControl', 'IntegerOU', 'Timestamp', 'UnusedReturn', 'CallToUnknown', 'DoSGas', 'BadRandomness']
ABLATION_ONLY = {'BadRandomness'}           # the class exists only because of the agent relabels
# label-tier policy of rules_v10/RULE_ERRORS_SUMMARY.md §3 (baseline 2)
TIER_RX = {'UnusedReturn': r'^R:(?:RET_V10_ERC20|EXC_007)$|^S:unchecked-send$', 'Timestamp': r'^R:TIME_V10_(?:ENTROPY|EQ|SHORTWIN)$',
           'IntegerOU': r'^R:(?:INT_011|INT_V10_\w+)$', 'DoS': r'^R:DOS_V10_(?:PUSH_REVERT|STRICT_BAL)$',
           'Reentrancy': r'^RK:(?:call|hook)\.(?!const|self|admin)\w+$', 'TOD': r'^R:(?:TOD_DEFI_ZERO|TOD_DEFI_DEADLINE|TOD_V10_\w+)$',
           'CallToUnknown': r'^R:CTU_00[1-5]$|^S:controlled-delegatecall$', 'BadRandomness': r'^R:RAND_001$|^S:weak-prng$',
           'AccessControl': r'^$', 'DoSGas': r'^$'}
MIN_SUPPORT = 30
SEC_S = set()          # security Slither detectors (filled from run_external_tool.TOOL_MAP)
NO_PROV = [False]      # --no-prov: drop the P: (rules_v11 G67) features, whose development data cannot be shown free of PROTECTED exposure
CURRENT_CLASS = [None]


def wilson_lcb(k, n, z=1.96):
    if n == 0: return 0.0
    p = k / n; d = 1 + z * z / n
    return max(0.0, (p + z * z / (2 * n) - z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))) / d)


def relabel_drop():
    """arm B only: positives the independent-agent relabels say are not their class; plus Timestamp→BadRandomness moves."""
    os.chdir(D); drop, rand = set(), set()
    for r in csv.DictReader(open('pick_by_class/relabel_tod_v1/relabel_tod_v1.tsv'), delimiter='\t'):
        if r['verdict'] != 'TOD': drop.add(r['row_id'])
    for r in csv.DictReader(open('pick_by_class/relabel_dos_v1/relabel_dos_v1.tsv'), delimiter='\t'):
        if r['mechanism'].startswith('not_DoS'): drop.add(r['row_id'])
    for r in csv.DictReader(open('pick_by_class/relabel_ac_v1/relabel_ac_v1.tsv'), delimiter='\t'):
        if r['verdict'] != 'AC': drop.add(r['row_id'])
    for r in csv.DictReader(open('pick_by_class/relabel_int_v1/relabel_int_v1.tsv'), delimiter='\t'):
        if r['verdict'] not in ('WRAP_ARITH', 'BATCH_MUL', 'UNSAFE_CAST', 'ASSEMBLY'): drop.add(r['row_id'])
    for r in csv.DictReader(open('pick_by_class/relabel_time_v1/relabel_time_v1.tsv'), delimiter='\t'):
        if r['verdict'] not in ('ENTROPY', 'EXACT_EQ', 'SHORT_WINDOW'): drop.add(r['row_id'])
    for r in csv.DictReader(open('pick_by_class/relabel_rand_v1/relabel_rand_v1.tsv'), delimiter='\t'):
        rand.add(r['row_id'])
    return drop - rand, rand


def task(rows, c, arm, drop=frozenset(), rand=frozenset()):
    """[(record, y, is_otherlogic)] for class c. pos = positives of c; neg = OtherLogic + neg_after_fix/neg_verified of c."""
    out = []
    for r in rows:
        if not r['ok']: continue
        cl = 'BadRandomness' if (arm == 'B' and r['id'] in rand and r['role'] == 'pos') else r['cls']
        if r['role'] == 'pos':
            if cl != c: continue
            if arm == 'B' and (r['id'] in drop or (c == 'TOD' and r['source'] == 'erebus')): continue
            out.append((r, 1, False))
        elif r['cls'] == 'OtherLogic' or (cl == c and r['role'] in ('neg_after_fix', 'neg_verified')):
            out.append((r, 0, r['cls'] == 'OtherLogic'))
    return out


def allowed(f):
    """mechanism features only. Dropped after reading the arm-A weights: C:nopragma (IntegerOU 89/3 = CVE snippets, a SOURCE
    marker), S:_covered (Slither compiled the file = audit-source marker), non-security Slither lint, length buckets.
    C:pre08/post08 are allowed only for IntegerOU (a wrap needs < 0.8)."""
    if f in ('C:nopragma', 'S:_covered') or f.startswith('C:len_'): return False
    if NO_PROV[0] and f.startswith('P:'): return False
    if f.startswith('S:') and f[2:] not in SEC_S: return False
    if f in ('C:pre08', 'C:post08') and CURRENT_CLASS[0] != 'IntegerOU': return False
    return True


def vectorize(recs, vocab=None, min_df=3):
    if vocab is None:
        df = collections.Counter(f for x in recs for f in x[0]['feats'] if allowed(f))
        vocab = {f: i for i, f in enumerate(sorted(f for f, n in df.items() if n >= min_df))}
    X = np.zeros((len(recs), len(vocab)), dtype=np.float32)
    for i, x in enumerate(recs):
        for f in x[0]['feats']:
            j = vocab.get(f)
            if j is not None: X[i, j] = 1.0
    return X, np.array([x[1] for x in recs]), vocab


def train_view(recs, neg_mode, cls_hit):
    """(records, sample weights) used for TRAINING under a negative-handling mode; evaluation always uses the full set."""
    if neg_mode == 'exclude_hit':
        keep = [x for x in recs if not (x[2] and cls_hit(x[0]))]
        return keep, np.ones(len(keep))
    w = np.array([0.5 if (neg_mode == 'half' and x[2]) else 1.0 for x in recs])
    return recs, w


def fit(X, y, w, kind, C=1.0):
    cw = {0: len(y) / max(1, 2 * (y == 0).sum()), 1: len(y) / max(1, 2 * (y == 1).sum())}   # balanced, combined with w
    sw = w * np.array([cw[v] for v in y])
    if kind == 'lr':
        return LogisticRegression(C=C, max_iter=3000).fit(X, y, sample_weight=sw)
    return HistGradientBoostingClassifier(max_depth=3, learning_rate=0.08, max_iter=200, random_state=0).fit(X, y, sample_weight=sw)


def oof(recs, kind, C, neg_mode, cls_hit):
    """OOF scores for every dev record (full set): leave-one-fold-out over folds 0-2, trained on the mode's view of the other folds."""
    s = np.zeros(len(recs))
    for k in (0, 1, 2):
        tr, w = train_view([x for x in recs if x[0]['fold'] != k], neg_mode, cls_hit)
        te_i = [i for i, x in enumerate(recs) if x[0]['fold'] == k]
        if len({x[1] for x in tr}) < 2 or not te_i: continue
        Xtr, ytr, V = vectorize(tr); Xte, _, _ = vectorize([recs[i] for i in te_i], V)
        s[te_i] = fit(Xtr, ytr, w, kind, C).predict_proba(Xte)[:, 1]
    return s


def threshold(scores, y, target, min_support=MIN_SUPPORT):
    """lowest score whose label-agreement (rows at or above it) has Wilson LCB >= target with support >= min_support."""
    o = np.argsort(-scores); best = None; tp = 0
    for n, i in enumerate(o, 1):
        tp += y[i]
        if n >= min_support and wilson_lcb(tp, n) >= target:
            best = scores[i]
    return best


def at(scores, y, tau):
    if tau is None or len(y) == 0: return dict(n=0, tp=0, agree=None, lcb=0.0, recall=0.0)
    sel = scores >= tau; n = int(sel.sum()); tp = int(y[sel].sum())
    return dict(n=n, tp=tp, agree=round(tp / n, 3) if n else None, lcb=round(wilson_lcb(tp, n), 3), recall=round(tp / max(1, int(y.sum())), 3))


def safe_auc(y, s):
    return round(float(roc_auc_score(y, s)), 3) if len(set(y.tolist())) == 2 else None


def int_ok(feats):
    """IntegerOU may be emitted only on pre-0.8 code, or on 0.8+ code with an explicit unchecked / assembly / downcast."""
    return 'C:pre08' in feats or bool(feats & {'C:unchecked', 'C:assembly', 'C:downcast'})


def run(arm, target, neg_mode, dev_look_hold, rows, cls_of_rule):
    drop, rand = relabel_drop() if arm == 'B' else (set(), set())
    OUT = os.path.join(HERE, 'out', '%s_%s%s' % (arm, neg_mode, '_noprov' if NO_PROV[0] else '')); os.makedirs(OUT, exist_ok=True)
    rep = {'arm': arm, 'neg_mode': neg_mode, 'target': target, 'hold_scored_as_dev_look': dev_look_hold, 'classes': {}}
    emitted = []
    for c in CLS:
        if arm == 'A' and c in ABLATION_ONLY: continue
        CURRENT_CLASS[0] = c
        cls_hit = lambda r, c=c: any(cls_of_rule.get(f) == c for f in r['feats'])
        recs = task(rows, c, arm, drop, rand)
        dev = [x for x in recs if x[0]['split'] == 'dev']; hold = [x for x in recs if x[0]['split'] == 'hold']
        yd = np.array([x[1] for x in dev]); R = {'dev_pos': int(yd.sum()), 'dev_neg': int(len(yd) - yd.sum()), 'ablation_only': c in ABLATION_ONLY}
        if yd.sum() < 8:
            R['status'] = 'too few dev positives - no model, rules only'; rep['classes'][c] = R; continue
        cands = {('lr', C): oof(dev, 'lr', C, neg_mode, cls_hit) for C in (0.1, 0.3, 1.0, 3.0)}
        cands[('hgb', None)] = oof(dev, 'hgb', None, neg_mode, cls_hit)
        ap = {k: average_precision_score(yd, v) for k, v in cands.items()}
        (kind, C), s = max(cands.items(), key=lambda kv: ap[kv[0]])
        sel = np.array([x[0]['fold'] in (0, 1) for x in dev])          # tau chosen on folds 0-1, checked on fold 2
        mask = np.array([int_ok(x[0]['feats']) for x in dev]) if c == 'IntegerOU' else np.ones(len(dev), bool)
        pre = np.array(['C:pre08' in x[0]['feats'] for x in dev])
        if c == 'IntegerOU':                                             # the threshold must hold on pre-0.8 rows alone
            tau = threshold(s[sel & pre], yd[sel & pre], target)
        else:
            tau = threshold(s[sel & mask], yd[sel & mask], target)
        tau_rev = threshold(s[sel & mask], yd[sel & mask], 0.5)
        s_eff = np.where(mask, s, 0.0)
        orv = np.array([float(cls_hit(x[0])) for x in dev])
        tierv = np.array([float(any(re.match(TIER_RX[c], f) for f in x[0]['feats'])) for x in dev]) if TIER_RX[c] != '^$' else np.zeros(len(dev))
        f2 = ~sel
        R.update(model='%s(C=%s)' % (kind, C), oof_ap={'%s(C=%s)' % k: round(float(v), 3) for k, v in ap.items()},
                 oof_auc=safe_auc(yd, s), oof_auc_pre08=safe_auc(yd[pre], s[pre]), oof_auc_post08=safe_auc(yd[~pre], s[~pre]),
                 base_rate=round(float(yd.mean()), 3), tau_label=None if tau is None else round(float(tau), 4),
                 fold2_label_agree=at(s_eff[f2], yd[f2], tau), fold2_review=at(s_eff[f2], yd[f2], tau_rev),
                 fold2_OR=at(orv[f2], yd[f2], 0.5), fold2_ruletier=at(tierv[f2], yd[f2], 0.5))
        taus = {}
        for t in (0.9, 0.8, 0.7, 0.5):
            v = threshold(s[sel & (pre if c == 'IntegerOU' and t == target else mask)], yd[sel & (pre if c == 'IntegerOU' and t == target else mask)], t)
            taus[str(t)] = None if v is None else float(v)
        R['fold2_curve'] = {t: at(s_eff[f2], yd[f2], v) for t, v in taus.items()}
        if c == 'IntegerOU':
            R['fold2_pre08'] = at(s_eff[f2 & pre], yd[f2 & pre], tau); R['fold2_post08'] = at(s_eff[f2 & ~pre], yd[f2 & ~pre], tau)
        tr_all, w_all = train_view(dev, neg_mode, cls_hit)
        Xd, yd_tr, V = vectorize(tr_all); m = fit(Xd, yd_tr, w_all, kind, C)
        wf = os.path.join(OUT, 'weights_%s.tsv' % c)
        if os.path.exists(wf): os.remove(wf)
        if kind == 'lr':
            inv = {i: f for f, i in V.items()}
            with open(wf, 'w') as fo:
                fo.write('feature\tweight\tdev_pos_with\tdev_neg_with\n')
                for j in np.argsort(-m.coef_[0]):
                    col = Xd[:, j] > 0
                    fo.write('%s\t%.3f\t%d\t%d\n' % (inv[j], m.coef_[0][j], int(yd_tr[col].sum()), int((1 - yd_tr[col]).sum())))
        if dev_look_hold and hold:
            Xh, yh, _ = vectorize(hold, V); sh = m.predict_proba(Xh)[:, 1]
            mh = np.array([int_ok(x[0]['feats']) for x in hold]) if c == 'IntegerOU' else np.ones(len(hold), bool)
            sh = np.where(mh, sh, 0.0); preh = np.array(['C:pre08' in x[0]['feats'] for x in hold])
            orh = np.array([float(cls_hit(x[0])) for x in hold])
            R['DEV_LOOK_hold'] = dict(pos=int(yh.sum()), auc=safe_auc(yh, sh), label_agree=at(sh, yh, tau), OR=at(orh, yh, 0.5),
                                     auc_pre08=safe_auc(yh[preh], sh[preh]), auc_post08=safe_auc(yh[~preh], sh[~preh]))
        allr = [r for r in rows if r['ok']]
        Xa, _, _ = vectorize([(r, 0, False) for r in allr], V); sa = m.predict_proba(Xa)[:, 1]
        oofmap = {x[0]['id']: s[i] for i, x in enumerate(dev)}
        for r, sc in zip(allr, sa):
            sc = float(oofmap.get(r['id'], sc))
            if c == 'IntegerOU' and not int_ok(r['feats']): sc = 0.0
            t = ('LABEL-AGREE' if tau is not None and sc >= tau else 'REVIEW' if tau_rev is not None and sc >= tau_rev
                 else 'ANCHOR' if cls_hit(r) else None)
            if t: emitted.append(dict(id=r['id'], cls=c, score=round(sc, 4), tier=t, split=r['split'], ablation_only=c in ABLATION_ONLY))
        R['emitted'] = dict(collections.Counter(e['tier'] for e in emitted if e['cls'] == c))
        rep['classes'][c] = R
        cv = R['fold2_curve']
        print(arm, neg_mode, c, R['model'], 'AUC', R['oof_auc'], '(pre08 %s / post08 %s)' % (R['oof_auc_pre08'], R['oof_auc_post08']),
              'fold2 @t: ' + ' | '.join('%s n%d A%s R%.2f' % (t, d['n'], d['agree'], d['recall']) for t, d in cv.items()),
              '| OR A%s R%.2f | tier A%s R%.2f' % (R['fold2_OR']['agree'], R['fold2_OR']['recall'], R['fold2_ruletier']['agree'], R['fold2_ruletier']['recall']), flush=True)
    json.dump(rep, open(os.path.join(OUT, 'report.json'), 'w'), indent=1)
    with gzip.open(os.path.join(OUT, 'labels.jsonl.gz'), 'wt') as fo:
        for e in emitted: fo.write(json.dumps(e) + '\n')
    write_md(rep, os.path.join(OUT, 'REPORT.md'))
    return rep


def write_md(rep, path):
    f = lambda d: '%s, %s, %s, %s' % (d['n'], d['agree'], d['lcb'], d['recall'])
    L = ['# Unified label model — arm %s (%s), negatives: %s, target label-agreement LCB %.2f' % (rep['arm'], 'MAIN' if rep['arm'] == 'A' else
         'DECLARED ABLATION: agent relabels', rep['neg_mode'], rep['target']), '',
         '**All numbers are agreement with the dataset labels, not true precision.** tau is chosen on dev folds 0-1 and the numbers below are',
         'fold 2 (unseen by tau). Hold was %s.' % ('scored as a DEV LOOK (not fresh for rule-derived choices)' if rep['hold_scored_as_dev_look'] else 'not scored'), '',
         '| class | dev pos/neg | model | OOF AUC (pre08 / post08) | fold 2 at tau: n, agree, LCB, recall | OR fold 2: agree, recall | rule tier fold 2: agree, recall |',
         '|---|---|---|---|---|---|---|']
    for c, R in rep['classes'].items():
        tag = ' (ablation only)' if R.get('ablation_only') else ''
        if 'model' not in R:
            L.append('| %s%s | %d/%d | — | %s | | | |' % (c, tag, R['dev_pos'], R['dev_neg'], R['status'])); continue
        g = lambda d: '%s, %s' % (d['agree'], d['recall'])
        L.append('| %s%s | %d/%d | %s | %s (%s / %s) | %s | %s | %s |' % (c, tag, R['dev_pos'], R['dev_neg'], R['model'], R['oof_auc'], R['oof_auc_pre08'],
                 R['oof_auc_post08'], f(R['fold2_label_agree']), g(R['fold2_OR']), g(R['fold2_ruletier'])))
    L += ['', '## Fold-2 operating points (tau where the folds 0-1 label-agreement LCB reaches t)', '', '| class | t=0.9 | t=0.8 | t=0.7 | t=0.5 |', '|---|---|---|---|---|']
    for c, R in rep['classes'].items():
        if 'fold2_curve' in R:
            L.append('| %s | %s |' % (c, ' | '.join(f(R['fold2_curve'][t]) for t in ('0.9', '0.8', '0.7', '0.5'))))
    if 'IntegerOU' in rep['classes'] and 'fold2_pre08' in rep['classes']['IntegerOU']:
        R = rep['classes']['IntegerOU']
        L += ['', 'IntegerOU at tau, fold 2: pre-0.8 %s; 0.8+ (unchecked/assembly/downcast only) %s' % (f(R['fold2_pre08']), f(R['fold2_post08']))]
    if rep['hold_scored_as_dev_look']:
        L += ['', '## Hold, DEV LOOK (folds 3-4; rule choices have seen these folds)', '', '| class | pos | AUC | label-agree at tau | OR |', '|---|---|---|---|---|']
        for c, R in rep['classes'].items():
            h = R.get('DEV_LOOK_hold')
            if h: L.append('| %s | %d | %s | %s | %s |' % (c, h['pos'], h['auc'], f(h['label_agree']), '%s, %s' % (h['OR']['agree'], h['OR']['recall'])))
    open(path, 'w').write('\n'.join(L) + '\n')


def rule_class_map(tag):
    cnt = collections.defaultdict(collections.Counter)
    for l in gzip.open(os.path.join(D, 'pick_by_class/rules_v10/%s/findings.jsonl.gz' % tag), 'rt'):
        for x in json.loads(l)['findings']:
            if x.get('cls'): cnt['R:' + str(x['pid']).split('@')[0]][FE.NORM.get(x['cls'], x['cls'])] += 1
    m = {f: c.most_common(1)[0][0] for f, c in cnt.items()}
    m.update({f: 'BadRandomness' for f in m if f.startswith('R:RAND_00')})
    m.update({f: 'Reentrancy' for f in ('RK:call.user', 'RK:hook.user')})
    src = open(os.path.join(D, 'pick_by_class/rules_v10/run_external_tool.py')).read()
    i = src.index("'slither': {") + len("'slither': ")
    tm = eval(src[i:src.index('}', i) + 1])
    for det, c in tm.items(): m['S:' + det] = c
    m['S:weak-prng'] = 'BadRandomness'
    SEC_S.update(tm)
    return m


if __name__ == '__main__':
    ap = argparse.ArgumentParser(); ap.add_argument('--arm', default='both'); ap.add_argument('--target', type=float, default=0.9)
    ap.add_argument('--neg-mode', default='all'); ap.add_argument('--dev-look-hold', action='store_true'); ap.add_argument('--tag', default='v10_pc11')
    ap.add_argument('--no-prov', action='store_true')
    a = ap.parse_args(); NO_PROV[0] = a.no_prov
    cache = os.path.join(HERE, 'out', 'features_%s.pkl' % a.tag); os.makedirs(os.path.dirname(cache), exist_ok=True)
    if os.path.exists(cache) and os.path.getmtime(cache) > os.path.getmtime(os.path.join(HERE, 'features.py')):
        rows = pickle.load(open(cache, 'rb'))
    else:
        rows = FE.build(a.tag); pickle.dump(rows, open(cache, 'wb'))
    cmap = rule_class_map(a.tag)
    for arm in (['A', 'B'] if a.arm == 'both' else [a.arm]):
        for nm in (['full', 'half', 'exclude_hit'] if a.neg_mode == 'all' else [a.neg_mode]):
            run(arm, a.target, nm, a.dev_look_hold, rows, cmap)

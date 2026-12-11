"""train_label_model.py - unified per-function, per-class label model with abstention (2026-12-11).

Combines what three sessions measured: this machine (rules v10, clean-label scoring, blind audits), rules_v11 (family-not-pid
agreement, callee provenance code), sigmine (tiered autolabels with a precision target). Numbers from the two cloud branches are
development numbers only (their measurement sets overlap train / sealed data); nothing here is fitted or scored on them.

  python3 -I pick_by_class/unified_v1/train_label_model.py [--arm A|B|both] [--target 0.9] [--final-hold]

Design (each choice answers a measured failure)
- Unit = one function, one binary model per class (in all 175 wrong-class cases the right class never fired, so it is not a
  pick-among-fired problem).
- Features = mechanisms only (features.py): v10 rules, Slither detectors, callee provenance, context predicates. No tokens: text
  classifiers learn era vocabulary (C-view INDEP72 AUC 0.235 here).
- Model = L2 logistic regression on binary features, class-balanced. A supervised fit learns each rule's weight jointly, which
  OR (one vote per rule) and Dawid-Skene (assumes conditionally independent rules; ours are correlated, and correlated copies
  drive its posterior to 1) cannot do. HistGradientBoosting competes in model selection as a check for interactions.
- Splits = family-hash folds. Model selection and thresholds use leave-one-fold-out over dev folds 0-2 only. Hold (folds 3-4) is
  scored once with --final-hold, everything frozen.
- Tiers per class: LABEL (score >= tau where the Wilson 95% lower bound of OOF precision >= --target, support >= 10), REVIEW
  (LCB >= 0.5), ANCHOR (any rule of the class fired), none otherwise. A class with no LABEL threshold emits no labels.
- Arms: A (MAIN) = the dataset's own labels (audit / CVE / CGT human sources). B (DECLARED ABLATION) = A with the independent-agent
  relabels applied (relabel_*_v1, LLM verdicts): reported next to A, never the main training arm until the user decides.
- Era check: OOF AUC separately for pre-0.8 and 0.8+ functions; a model that only separates eras shows up there.
Writes pick_by_class/unified_v1/out/<arm>/{report.json, REPORT.md, labels.jsonl.gz, weights_<class>.tsv}.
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
# label-tier policy of rules_v10/RULE_ERRORS_SUMMARY.md §3 (baseline 2)
TIER_RX = {'UnusedReturn': r'^R:(?:RET_V10_ERC20|EXC_007)$|^S:unchecked-send$', 'Timestamp': r'^R:TIME_V10_(?:ENTROPY|EQ|SHORTWIN)$',
           'IntegerOU': r'^R:(?:INT_011|INT_V10_\w+)$', 'DoS': r'^R:DOS_V10_(?:PUSH_REVERT|STRICT_BAL)$',
           'Reentrancy': r'^RK:(?:call|hook)\.(?!const|self|admin)\w+$', 'TOD': r'^R:(?:TOD_DEFI_ZERO|TOD_DEFI_DEADLINE|TOD_V10_\w+)$',
           'CallToUnknown': r'^R:CTU_00[1-5]$|^S:controlled-delegatecall$', 'BadRandomness': r'^R:RAND_001$|^S:weak-prng$',
           'AccessControl': r'^$', 'DoSGas': r'^$'}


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
    """[(record, y)] for class c. pos = positives of c; neg = OtherLogic + neg_after_fix/neg_verified of c; the rest are unlabelled."""
    out = []
    for r in rows:
        if not r['ok']: continue
        cl = 'BadRandomness' if (arm == 'B' and r['id'] in rand and r['role'] == 'pos') else r['cls']
        if r['role'] == 'pos':
            if cl != c: continue
            if arm == 'B' and (r['id'] in drop or (c == 'TOD' and r['source'] == 'erebus')): continue
            out.append((r, 1))
        elif r['cls'] == 'OtherLogic' or (cl == c and r['role'] in ('neg_after_fix', 'neg_verified')):
            out.append((r, 0))
    return out


SEC_S = set()          # security Slither detectors (filled in __main__ from run_external_tool.TOOL_MAP)
CURRENT_CLASS = [None]


def allowed(f):
    """mechanism features only. Dropped after reading the arm-A weights (2026-12-11): C:nopragma (89/3 for IntegerOU = CVE snippets,
    a SOURCE marker), S:_covered (Slither compiled the file = audit-source marker), non-security Slither lint (dead-code,
    naming-convention: style/era), length buckets. C:pre08/post08 are causal only for IntegerOU (wrap needs < 0.8)."""
    if f in ('C:nopragma', 'S:_covered') or f.startswith('C:len_'): return False
    if f.startswith('S:') and f[2:] not in SEC_S: return False
    if f in ('C:pre08', 'C:post08') and CURRENT_CLASS[0] != 'IntegerOU': return False
    return True


def vectorize(recs, vocab=None, min_df=3):
    if vocab is None:
        df = collections.Counter(f for r, _ in recs for f in r['feats'] if allowed(f))
        vocab = {f: i for i, f in enumerate(sorted(f for f, n in df.items() if n >= min_df))}
    X = np.zeros((len(recs), len(vocab)), dtype=np.float32)
    for i, (r, _) in enumerate(recs):
        for f in r['feats']:
            j = vocab.get(f)
            if j is not None: X[i, j] = 1.0
    return X, np.array([y for _, y in recs]), vocab


def fit(X, y, kind, C=1.0):
    if kind == 'lr':
        m = LogisticRegression(C=C, class_weight='balanced', max_iter=3000)
    else:
        m = HistGradientBoostingClassifier(max_depth=3, learning_rate=0.08, max_iter=200, class_weight='balanced', random_state=0)
    return m.fit(X, y)


def oof(recs, kind, C):
    """leave-one-fold-out over dev folds 0-2; the vocabulary is rebuilt inside each training fold."""
    s = np.full(len(recs), np.nan)
    for k in (0, 1, 2):
        tr = [x for x in recs if x[0]['fold'] != k]; te_i = [i for i, x in enumerate(recs) if x[0]['fold'] == k]
        if len({y for _, y in tr}) < 2 or not te_i: continue
        Xtr, ytr, V = vectorize(tr); Xte, _, _ = vectorize([recs[i] for i in te_i], V)
        s[te_i] = fit(Xtr, ytr, kind, C).predict_proba(Xte)[:, 1]
    return np.nan_to_num(s, nan=0.0)


def threshold(scores, y, target, min_support=10):
    """lowest score whose OOF precision at or above it has Wilson LCB >= target (support >= min_support); None if unreachable."""
    o = np.argsort(-scores); best = None; tp = 0
    for n, i in enumerate(o, 1):
        tp += y[i]
        if n >= min_support and wilson_lcb(tp, n) >= target:
            best = scores[i]
    return best


def at(scores, y, tau):
    if tau is None: return dict(n=0, tp=0, precision=None, lcb=0.0, recall=0.0)
    sel = scores >= tau; n = int(sel.sum()); tp = int(y[sel].sum())
    return dict(n=n, tp=tp, precision=round(tp / n, 3) if n else None, lcb=round(wilson_lcb(tp, n), 3), recall=round(tp / max(1, y.sum()), 3))


def safe_auc(y, s):
    return round(float(roc_auc_score(y, s)), 3) if len(set(y.tolist())) == 2 else None


def run(arm, target, final_hold, rows, cls_of_rule):
    drop, rand = relabel_drop() if arm == 'B' else (set(), set())
    OUT = os.path.join(HERE, 'out', arm); os.makedirs(OUT, exist_ok=True)
    rep = {'arm': arm, 'target': target, 'final_hold': final_hold, 'classes': {}}
    emitted = []
    for c in CLS:
        CURRENT_CLASS[0] = c
        recs = task(rows, c, arm, drop, rand)
        dev = [x for x in recs if x[0]['split'] == 'dev']; hold = [x for x in recs if x[0]['split'] == 'hold']
        yd = np.array([y for _, y in dev]); R = {'dev_pos': int(yd.sum()), 'dev_neg': int(len(yd) - yd.sum())}
        if yd.sum() < 8:
            R['status'] = 'too few dev positives - no model, rules only'; rep['classes'][c] = R; continue
        cands = {('lr', C): oof(dev, 'lr', C) for C in (0.1, 0.3, 1.0, 3.0)}
        cands[('hgb', None)] = oof(dev, 'hgb', None)
        ap = {k: average_precision_score(yd, v) for k, v in cands.items()}
        (kind, C), s = max(cands.items(), key=lambda kv: ap[kv[0]])
        tau = threshold(s, yd, target); tau_rev = threshold(s, yd, 0.5)
        orv = np.array([float(any(cls_of_rule.get(f) == c for f in r['feats'])) for r, _ in dev])
        tierv = np.array([float(any(re.match(TIER_RX[c], f) for f in r['feats'])) for r, _ in dev]) if TIER_RX[c] != '^$' else np.zeros(len(dev))
        pre = np.array(['C:pre08' in r['feats'] for r, _ in dev])
        R.update(model='%s(C=%s)' % (kind, C), oof_ap={'%s(C=%s)' % k: round(float(v), 3) for k, v in ap.items()},
                 oof_auc=safe_auc(yd, s), oof_auc_pre08=safe_auc(yd[pre], s[pre]), oof_auc_post08=safe_auc(yd[~pre], s[~pre]),
                 base_rate=round(float(yd.mean()), 3), tau_label=None if tau is None else round(float(tau), 4),
                 dev_label=at(s, yd, tau), dev_review=at(s, yd, tau_rev), dev_OR=at(orv, yd, 0.5), dev_ruletier=at(tierv, yd, 0.5))
        R['dev_curve'] = {str(t): at(s, yd, threshold(s, yd, t)) for t in (0.9, 0.8, 0.7, 0.5)}   # operating points (Wilson LCB of OOF precision)
        R['taus'] = {str(t): (lambda v: None if v is None else round(float(v), 4))(threshold(s, yd, t)) for t in (0.9, 0.8, 0.7, 0.5)}
        Xd, _, V = vectorize(dev); m = fit(Xd, yd, kind, C)
        wf = os.path.join(OUT, 'weights_%s.tsv' % c)
        if os.path.exists(wf): os.remove(wf)            # stale weights of an earlier LR fit must not survive an HGB selection
        if kind == 'lr':
            inv = {i: f for f, i in V.items()}
            with open(os.path.join(OUT, 'weights_%s.tsv' % c), 'w') as fo:
                fo.write('feature\tweight\tdev_pos_with\tdev_neg_with\n')
                for j in np.argsort(-m.coef_[0]):
                    col = Xd[:, j] > 0
                    fo.write('%s\t%.3f\t%d\t%d\n' % (inv[j], m.coef_[0][j], int(yd[col].sum()), int((1 - yd[col]).sum())))
        if final_hold and hold:
            Xh, yh, _ = vectorize(hold, V); sh = m.predict_proba(Xh)[:, 1]; preh = np.array(['C:pre08' in r['feats'] for r, _ in hold])
            orh = np.array([float(any(cls_of_rule.get(f) == c for f in r['feats'])) for r, _ in hold])
            R.update(hold_pos=int(yh.sum()), hold_auc=safe_auc(yh, sh), hold_ap=round(float(average_precision_score(yh, sh)), 3) if yh.sum() else None,
                     hold_auc_pre08=safe_auc(yh[preh], sh[preh]), hold_auc_post08=safe_auc(yh[~preh], sh[~preh]),
                     hold_label=at(sh, yh, tau), hold_review=at(sh, yh, tau_rev), hold_OR=at(orh, yh, 0.5))
            R['hold_curve'] = {t: at(sh, yh, None if v is None else v) for t, v in R['taus'].items()}
        # tiers for every function with features; dev rows get their OOF score, so no row is scored by a model that saw it
        allr = [r for r in rows if r['ok']]
        Xa, _, _ = vectorize([(r, 0) for r in allr], V); sa = m.predict_proba(Xa)[:, 1]
        oofmap = {r['id']: s[i] for i, (r, _) in enumerate(dev)}
        for r, sc in zip(allr, sa):
            sc = float(oofmap.get(r['id'], sc))
            fired = any(cls_of_rule.get(f) == c for f in r['feats'])
            t = 'LABEL' if tau is not None and sc >= tau else 'REVIEW' if tau_rev is not None and sc >= tau_rev else 'ANCHOR' if fired else None
            if t: emitted.append(dict(id=r['id'], cls=c, score=round(sc, 4), tier=t, split=r['split']))
        R['emitted'] = dict(collections.Counter(e['tier'] for e in emitted if e['cls'] == c))
        rep['classes'][c] = R
        print(arm, c, R['model'], 'AUC', R['oof_auc'], '(pre08 %s / post08 %s)' % (R['oof_auc_pre08'], R['oof_auc_post08']),
              ' | '.join('t%s n%d P%s R%.2f' % (t, d['n'], d['precision'], d['recall']) for t, d in R['dev_curve'].items()),
              '| OR P%s R%.2f | tier P%s R%.2f' % (R['dev_OR']['precision'], R['dev_OR']['recall'], R['dev_ruletier']['precision'], R['dev_ruletier']['recall']), flush=True)
    json.dump(rep, open(os.path.join(OUT, 'report.json'), 'w'), indent=1)
    with gzip.open(os.path.join(OUT, 'labels.jsonl.gz'), 'wt') as fo:
        for e in emitted: fo.write(json.dumps(e) + '\n')
    write_md(rep, os.path.join(OUT, 'REPORT.md'))
    return rep


def write_md(rep, path):
    L = ['# Unified label model — arm %s (%s), target precision LCB %.2f' % (rep['arm'], 'MAIN' if rep['arm'] == 'A' else 'DECLARED ABLATION: agent relabels', rep['target']), '',
         '| class | dev pos/neg | model | OOF AUC (pre08 / post08) | LABEL dev: n, P, LCB, R | OR dev: P, R | rule-tier dev: P, R | hold LABEL: n, P, LCB, R | hold AUC |',
         '|---|---|---|---|---|---|---|---|---|']
    for c, R in rep['classes'].items():
        if 'model' not in R:
            L.append('| %s | %d/%d | — | %s | | | | | |' % (c, R['dev_pos'], R['dev_neg'], R['status'])); continue
        f = lambda d: '%s, %s, %s, %s' % (d['n'], d['precision'], d['lcb'], d['recall'])
        g = lambda d: '%s, %s' % (d['precision'], d['recall'])
        h = R.get('hold_label')
        L.append('| %s | %d/%d | %s | %s (%s / %s) | %s | %s | %s | %s | %s |' % (c, R['dev_pos'], R['dev_neg'], R['model'], R['oof_auc'], R['oof_auc_pre08'],
                 R['oof_auc_post08'], f(R['dev_label']), g(R['dev_OR']), g(R['dev_ruletier']), f(h) if h else 'not scored', R.get('hold_auc', '')))
    L += ['', '## Operating points on dev OOF (threshold where the Wilson LCB of precision reaches t): n, P, LCB, recall', '',
          '| class | t=0.9 | t=0.8 | t=0.7 | t=0.5 | hold at the same thresholds (0.8 / 0.7) |', '|---|---|---|---|---|---|']
    for c, R in rep['classes'].items():
        if 'dev_curve' not in R: continue
        f = lambda d: '%s, %s, %s, %s' % (d['n'], d['precision'], d['lcb'], d['recall'])
        hc = R.get('hold_curve')
        L.append('| %s | %s | %s | %s | %s | %s |' % (c, *(f(R['dev_curve'][t]) for t in ('0.9', '0.8', '0.7', '0.5')),
                 ('%s / %s' % (f(hc['0.8']), f(hc['0.7']))) if hc else 'not scored'))
    open(path, 'w').write('\n'.join(L) + '\n')


def rule_class_map(tag):
    """rule feature → class: the analyzer's own class for each pattern id (majority over findings), RAND → BadRandomness,
    Slither detectors from run_external_tool.TOOL_MAP."""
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
    ap.add_argument('--final-hold', action='store_true'); ap.add_argument('--tag', default='v10_pc11'); a = ap.parse_args()
    cache = os.path.join(HERE, 'out', 'features_%s.pkl' % a.tag); os.makedirs(os.path.dirname(cache), exist_ok=True)
    if os.path.exists(cache):
        rows = pickle.load(open(cache, 'rb'))
    else:
        rows = FE.build(a.tag); pickle.dump(rows, open(cache, 'wb'))
    cmap = rule_class_map(a.tag)
    for arm in (['A', 'B'] if a.arm == 'both' else [a.arm]):
        run(arm, a.target, a.final_hold, rows, cmap)

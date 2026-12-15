"""score_v6.py (2026-12-16) - PREREG_agent_eval_v6 §3 (+A2): score the v6 kit.

Labels: both raters agree -> label; otherwise the Sonnet tie-break (A5 gate already passed for TOD / IntegerOU / Timestamp) from
human_gold_v6/tiebreak/answers.tsv when present (majority of three), else pending. QC items (480 dev) are scored as QC only.
Metrics per class on evaluation items (S1/S2/S3): inverse-probability-weighted AP (KEY weight) of the 4-seed ensemble (MODEL_ARM),
RULE-ANY and RULE-BEST (best single v10 class rule by weighted AP on v6); family-cluster bootstrap within strata (2000, seed 20261215).
POSITIVE iff the 95% lower bound of AP(ensemble) - max AP(comparators) > 0; < 30 agreed VULN -> underpowered, no decision.
  python3 -I pick_by_class/agent_labels_v1/score_v6.py
"""
import os, sys, json, gzip, hashlib, shutil, collections
import numpy as np
from sklearn.metrics import average_precision_score
HERE = os.path.dirname(os.path.abspath(__file__)); D = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset'
sys.path.insert(0, D + '/pick_by_class/mutation_v1'); sys.path.insert(0, HERE)
import mutate_v1 as M
import validity_kit as V
import ensemble_v6 as EV

KIT = EV.KIT


def ans(p):
    if not os.path.exists(p): return {}
    return {l.split('\t')[0]: (l.split('\t') + [''])[1].strip().upper() for l in open(p).read().split('\n')[1:] if l.strip()}


def wap(y, s, w):
    y, s, w = np.asarray(y), np.asarray(s), np.asarray(w)
    return average_precision_score(y, s, sample_weight=w) if 0 < y.sum() < len(y) else float('nan')


def main():
    raw, feats, gold, X, U2R, R2F, T = M.load('v10_pc15'); cmap = M.TL.rule_class_map('v10_pc15')
    key = {l.split('\t')[0]: l.split('\t') for l in open(os.path.join(KIT, 'KEY_local_do_not_share.tsv')).read().split('\n')[1:] if l}
    a1, a2 = ans(os.path.join(KIT, 'answers_rater1.tsv')), ans(os.path.join(KIT, 'answers_rater2.tsv'))
    a3 = ans(os.path.join(KIT, 'tiebreak', 'answers.tsv'))
    R = {'qc': {}, 'classes': {}}; lab = {}; pend = []
    for i, k in key.items():
        v = [a1.get(i, ''), a2.get(i, '')]
        if k[3].startswith('qc_'):
            R['qc'].setdefault(k[2], collections.Counter()).update(['r1_ok' if v[0] == k[3][3:] else 'r1_miss', 'r2_ok' if v[1] == k[3][3:] else 'r2_miss'])
            continue
        if v[0] == v[1] and v[0] in ('VULN', 'SAFE'): lab[i] = (v[0] == 'VULN', 'agreed')
        elif a3.get(i):
            cnt = collections.Counter(x for x in v + [a3[i]] if x in ('VULN', 'SAFE')); top = cnt.most_common(1)[0] if cnt else (None, 0)
            lab[i] = ((top[0] == 'VULN') if top[1] >= 2 else None, 'third_rater' if top[1] >= 2 else 'unlabelled')
        else: pend.append(i)
    both = [(a1[i], a2[i]) for i in key if not key[i][3].startswith('qc_') and a1.get(i) in ('VULN', 'SAFE') and a2.get(i) in ('VULN', 'SAFE')]
    R['ac1'] = round(V.ac1(both), 3) if both else None; R['pending_tiebreak'] = len(pend)
    TD = os.path.join(KIT, 'tiebreak')
    if pend and not any(a3.values()):
        shutil.rmtree(TD, ignore_errors=True); os.makedirs(TD); shutil.copy(os.path.join(KIT, 'DEFINITIONS.md'), os.path.join(TD, 'DEFINITIONS.md'))
        items = {}
        for blk in open(os.path.join(KIT, 'items_rater1.md')).read().split('\n## ')[1:]: items[blk.split(' ', 1)[0]] = '## ' + blk.rstrip() + '\n'
        order = sorted(pend, key=lambda i: hashlib.md5(('3' + i).encode()).hexdigest())
        open(os.path.join(TD, 'items.md'), 'w').write('# Tie-break — v6\nRead DEFINITIONS.md first. Judge each function only for the class named in its header.\n\n' + '\n'.join(items[i] for i in order))
        open(os.path.join(TD, 'answers.tsv'), 'w').write('item\tverdict(VULN/SAFE/UNSURE)\tconfidence(high/medium/low)\tnote\n' + ''.join('%s\t\t\t\n' % i for i in order))
    for c in EV.CLASSES:
        E = json.load(gzip.open(os.path.join(HERE, 'out', 'ens_v6_%s.json.gz' % c), 'rt'))
        arms = {a: dict(zip(E['rows'], E['arms'][a]['mean'])) for a in E['arms']}
        its = [i for i in key if key[i][2] == c and not key[i][3].startswith('qc_') and i in lab and lab[i][0] is not None]
        y = np.array([int(lab[i][0]) for i in its]); w = np.array([float(key[i][6]) for i in its]); rows = [key[i][1] for i in its]
        strata = [key[i][3] for i in its]; fam = [key[i][5] for i in its]
        C = dict(n=len(its), vuln=int(y.sum()), by_stratum={s: '%d/%d' % (sum(y[j] for j in range(len(its)) if strata[j] == s), strata.count(s)) for s in sorted(set(strata))},
                 how=dict(collections.Counter(lab[i][1] for i in its)), pending=sum(1 for i in pend if key[i][2] == c))
        rules = sorted({f for r in rows if r in feats for f in feats[r]['feats'] if f.startswith('R:') and cmap.get(f) == c})
        sc = {'RULE-ANY': [float(r in feats and any(f.startswith('R:') and cmap.get(f) == c for f in feats[r]['feats'])) for r in rows]}
        rap = {f: wap(y, [float(r in feats and f in feats[r]['feats']) for r in rows], w) for f in rules}
        rap = {f: v for f, v in rap.items() if v == v}
        if rap: best = max(rap, key=rap.get); sc['RULE-BEST'] = [float(r in feats and best in feats[r]['feats']) for r in rows]; C['rule_best'] = best
        model = EV.MODEL_ARM.get(c, 'primary'); sc['ENSEMBLE'] = [arms[model][r] for r in rows]
        for a in arms:
            if a != model: sc['secondary:' + a] = [arms[a][r] for r in rows]
        C['wAP'] = {k: round(wap(y, v, w), 3) for k, v in sc.items()}
        C['AP_unweighted'] = {k: round(wap(y, v, np.ones(len(y))), 3) for k, v in sc.items()}
        s1 = [j for j in range(len(its)) if strata[j] == 'S1_model_top']; C['S1_precision'] = '%d/%d' % (sum(y[j] for j in s1), len(s1))
        if C['vuln'] < 30: C['verdict'] = 'UNDERPOWERED (< 30 agreed VULN), no decision'
        else:
            rng = np.random.default_rng(20261215); comps = [k for k in sc if k in ('RULE-ANY', 'RULE-BEST')]; d = []
            byS = collections.defaultdict(lambda: collections.defaultdict(list))
            for j in range(len(its)): byS[strata[j]][fam[j]].append(j)
            for _ in range(2000):
                idx = []
                for s, fams in byS.items():
                    fl = list(fams); pick = rng.integers(0, len(fl), len(fl)); idx += [j for p in pick for j in fams[fl[p]]]
                yy = y[idx]
                if not (0 < yy.sum() < len(yy)): continue
                ww = w[idx]; m = wap(yy, np.array(sc['ENSEMBLE'])[idx], ww)
                d.append(m - max(wap(yy, np.array(sc[k])[idx], ww) for k in comps))
            d = np.array([x for x in d if x == x])
            C['diff'] = dict(mean=round(float(d.mean()), 3), lb95=round(float(np.percentile(d, 2.5)), 3), ub95=round(float(np.percentile(d, 97.5)), 3))
            C['verdict'] = 'POSITIVE' if np.percentile(d, 2.5) > 0 else 'NEGATIVE'
        R['classes'][c] = C
    R['qc'] = {c: dict(v) for c, v in R['qc'].items()}
    json.dump(R, open(os.path.join(KIT, 'score.json'), 'w'), indent=1, default=str); print(json.dumps(R, indent=1, default=str))


if __name__ == '__main__':
    main()

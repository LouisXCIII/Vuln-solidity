"""score_v7.py (2026-12-16) - PREREG_agent_labels_v1 A18 §4 + A19: score the v7 kit (E1, modern era).

Labels: both raters agree -> label; otherwise the Sonnet tie-break (out/v7/kit/tiebreak/answers.tsv, majority of three) else pending.
A17/A19 §4: a TOD item made VULN only by the third rater is unlabelled (the assumption-based case; reported with its count).
Per class: inverse-probability-weighted AP of arm S+D (decision) and S, D (secondary) vs RULE-ANY, RULE-BEST (best single class pid on
these items), RULE-LABEL (RET_V11_USER_TOKEN, UnusedReturn); family-cluster bootstrap within strata (2000, seed 20261215).
POSITIVE iff the 95% lower bound of wAP(S+D) - max wAP(comparators) > 0; < 30 agreed-or-tie-broken VULN -> underpowered.
Also: precision@20 of each arm inside S1, QC agreement per rater.
  python3 -I pick_by_class/agent_labels_v1/score_v7.py
"""
import os, sys, json, hashlib, shutil, collections
import numpy as np
from sklearn.metrics import average_precision_score
HERE = os.path.dirname(os.path.abspath(__file__)); D = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset'
sys.path.insert(0, D + '/pick_by_class/mutation_v1')
import validity_kit as V

KIT = os.path.join(HERE, 'out', 'v7', 'kit')
CLASSES = ('UnusedReturn', 'TOD')
ARMS = ('S', 'S+D', 'D')


def ans(p):
    if not os.path.exists(p): return {}
    return {l.split('\t')[0]: (l.split('\t') + [''])[1].strip().upper() for l in open(p).read().split('\n')[1:] if l.strip()}


def wap(y, s, w):
    y, s, w = np.asarray(y), np.asarray(s), np.asarray(w)
    return average_precision_score(y, s, sample_weight=w) if 0 < y.sum() < len(y) else float('nan')


def main():
    hdr, *rows = [l.split('\t') for l in open(os.path.join(KIT, 'KEY_local_do_not_share.tsv')).read().split('\n') if l]
    key = {r[0]: dict(zip(hdr, r)) for r in rows}
    a1, a2 = ans(os.path.join(KIT, 'answers_rater1.tsv')), ans(os.path.join(KIT, 'answers_rater2.tsv'))
    a3 = ans(os.path.join(KIT, 'tiebreak', 'answers.tsv'))
    R = {'qc': {}, 'classes': {}}; lab = {}; pend = []
    for i, k in key.items():
        v = [a1.get(i, ''), a2.get(i, '')]
        if k['stratum'].startswith('qc_'):
            R['qc'].setdefault(k['class'], collections.Counter()).update(['r1_ok' if v[0] == k['stratum'][3:] else 'r1_miss', 'r2_ok' if v[1] == k['stratum'][3:] else 'r2_miss'])
            continue
        if v[0] == v[1] and v[0] in ('VULN', 'SAFE'): lab[i] = (v[0] == 'VULN', 'agreed')
        elif a3.get(i):
            cnt = collections.Counter(x for x in v + [a3[i]] if x in ('VULN', 'SAFE')); top = cnt.most_common(1)[0] if cnt else (None, 0)
            if top[1] >= 2 and top[0] == 'VULN' and k['class'] == 'TOD': lab[i] = (None, 'unlabelled_assumption')
            else: lab[i] = ((top[0] == 'VULN') if top[1] >= 2 else None, 'third_rater' if top[1] >= 2 else 'unlabelled')
        else: pend.append(i)
    both = [(a1[i], a2[i]) for i in key if not key[i]['stratum'].startswith('qc_') and a1.get(i) in ('VULN', 'SAFE') and a2.get(i) in ('VULN', 'SAFE')]
    R['ac1'] = round(V.ac1(both), 3) if both else None; R['pending_tiebreak'] = len(pend)
    TD = os.path.join(KIT, 'tiebreak')
    if pend and a1 and a2 and all(a1.get(i) and a2.get(i) for i in key) and not any(a3.values()):
        shutil.rmtree(TD, ignore_errors=True); os.makedirs(TD); shutil.copy(os.path.join(KIT, 'DEFINITIONS.md'), os.path.join(TD, 'DEFINITIONS.md'))
        items = {}
        for blk in open(os.path.join(KIT, 'items_rater1.md')).read().split('\n## ')[1:]: items[blk.split(' ', 1)[0]] = '## ' + blk.rstrip() + '\n'
        order = sorted(pend, key=lambda i: hashlib.md5(('3' + i).encode()).hexdigest())
        open(os.path.join(TD, 'items.md'), 'w').write('# Tie-break — v7\nRead DEFINITIONS.md first. Judge each function only for the class named in its header.\n\n' + '\n'.join(items[i] for i in order))
        open(os.path.join(TD, 'answers.tsv'), 'w').write('item\tverdict(VULN/SAFE/UNSURE)\tconfidence(high/medium/low)\tnote\n' + ''.join('%s\t\t\t\n' % i for i in order))
        R['tiebreak_sheet'] = TD
    for c in CLASSES:
        its = [i for i in key if key[i]['class'] == c and not key[i]['stratum'].startswith('qc_') and i in lab and lab[i][0] is not None]
        y = np.array([int(lab[i][0]) for i in its]); w = np.array([float(key[i]['weight']) for i in its])
        strata = [key[i]['stratum'] for i in its]; fam = [key[i]['family'] for i in its]; pids = [set(filter(None, key[i]['pids'].split(','))) for i in its]
        C = dict(n=len(its), vuln=int(y.sum()), by_stratum={s: '%d/%d' % (sum(y[j] for j in range(len(its)) if strata[j] == s), strata.count(s)) for s in sorted(set(strata))},
                 how=dict(collections.Counter(lab[i][1] for i in key if key[i]['class'] == c and i in lab)), pending=sum(1 for i in pend if key[i]['class'] == c))
        sc = {'RULE-ANY': [float(bool(p)) for p in pids]}
        if c == 'UnusedReturn': sc['RULE-LABEL'] = [float('RET_V11_USER_TOKEN' in p) for p in pids]
        rap = {f: wap(y, [float(f in p) for p in pids], w) for f in sorted(set().union(*pids))} if pids else {}
        rap = {f: v for f, v in rap.items() if v == v}
        if rap: best = max(rap, key=rap.get); sc['RULE-BEST'] = [float(best in p) for p in pids]; C['rule_best'] = best
        for a in ARMS: sc['ARM_' + a] = [float(key[i]['arm_' + a]) for i in its]
        C['wAP'] = {k: round(wap(y, v, w), 3) for k, v in sc.items()}
        C['AP_unweighted'] = {k: round(wap(y, v, np.ones(len(y))), 3) for k, v in sc.items()}
        s1 = [j for j in range(len(its)) if strata[j] == 'S1_union_top20']
        C['S1_precision_at20'] = {a: '%d/%d' % (sum(y[j] for j in sorted(s1, key=lambda j: -sc['ARM_' + a][j])[:20]), min(20, len(s1))) for a in ARMS}
        comps = [k for k in sc if k.startswith('RULE-')]
        if C['vuln'] < 30: C['verdict'] = 'UNDERPOWERED (< 30 VULN), no decision'
        else:
            rng = np.random.default_rng(20261215); d = collections.defaultdict(list)
            byS = collections.defaultdict(lambda: collections.defaultdict(list))
            for j in range(len(its)): byS[strata[j]][fam[j]].append(j)
            for _ in range(2000):
                idx = []
                for s, fams in byS.items():
                    fl = list(fams); pick = rng.integers(0, len(fl), len(fl)); idx += [j for p in pick for j in fams[fl[p]]]
                yy = y[idx]
                if not (0 < yy.sum() < len(yy)): continue
                ww = w[idx]; base = max(wap(yy, np.array(sc[k])[idx], ww) for k in comps)
                for a in ARMS: d['ARM_%s-max_rule' % a].append(wap(yy, np.array(sc['ARM_' + a])[idx], ww) - base)
                for a in ('S+D', 'D'): d['ARM_%s-ARM_S' % a].append(wap(yy, np.array(sc['ARM_' + a])[idx], ww) - wap(yy, np.array(sc['ARM_S'])[idx], ww))
            C['diff'] = {}
            for k, v in d.items():
                v = np.array([x for x in v if x == x])
                C['diff'][k] = dict(mean=round(float(v.mean()), 3), lb95=round(float(np.percentile(v, 2.5)), 3), ub95=round(float(np.percentile(v, 97.5)), 3))
            C['verdict'] = 'POSITIVE' if C['diff']['ARM_S+D-max_rule']['lb95'] > 0 else 'NEGATIVE'
        R['classes'][c] = C
    R['qc'] = {c: dict(v) for c, v in R['qc'].items()}
    json.dump(R, open(os.path.join(KIT, 'score.json'), 'w'), indent=1, default=str); print(json.dumps(R, indent=1, default=str))


if __name__ == '__main__':
    main()

"""score_v8.py (2026-12-16) - PREREG_v8 §4: score the v8 kit (decisions D1 rules, D2 model vs rules, D3 non-template TOD).

Labels as score_v7 (agreed; else Sonnet tie-break majority; TOD VULN made only by the third rater -> unlabelled; pending otherwise).
Scores: RULE-ANY10, RULE-BEST10 (best single v10 pid on these items), V12-ANY, V10uV12, RULE-LABEL (UR: RET_V11_USER_TOKEN),
ARM_S+D, ARM_S+D+W4 (TOD). Weighted AP with KEY weights; family-cluster bootstrap within strata (2000, seed 20261215).
D1: V12-ANY - RULE-ANY10 and V10uV12 - RULE-ANY10. D2: model (UR S+D, TOD S+D+W4) - max(all rule scores). D3 (TOD, template == 0
items): S+D+W4 - S+D and S+D+W4 - max rules. POSITIVE iff 95% LB > 0; < 30 VULN in the evaluated set -> underpowered.
  python3 -I pick_by_class/agent_labels_v1/score_v8.py
"""
import os, sys, json, hashlib, shutil, collections
import numpy as np
HERE = os.path.dirname(os.path.abspath(__file__)); D = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset'
sys.path.insert(0, D + '/pick_by_class/mutation_v1'); sys.path.insert(0, HERE)
import validity_kit as V
from score_v7 import ans, wap

KIT = os.path.join(HERE, 'out', 'v8', 'kit')
CLASSES = ('UnusedReturn', 'TOD')


def boot(its, y, w, strata, fam, pairs):
    """pairs: {name: (score_a, [scores_b...])} -> {name: mean/lb/ub of wAP(a) - max wAP(b)}"""
    rng = np.random.default_rng(20261215); d = collections.defaultdict(list)
    byS = collections.defaultdict(lambda: collections.defaultdict(list))
    for j in range(len(its)): byS[strata[j]][fam[j]].append(j)
    for _ in range(2000):
        idx = []
        for s, fams in byS.items():
            fl = list(fams); pick = rng.integers(0, len(fl), len(fl)); idx += [j for p in pick for j in fams[fl[p]]]
        yy = y[idx]
        if not (0 < yy.sum() < len(yy)): continue
        ww = w[idx]
        for nm, (a, bs) in pairs.items(): d[nm].append(wap(yy, np.array(a)[idx], ww) - max(wap(yy, np.array(b)[idx], ww) for b in bs))
    out = {}
    for k, v in d.items():
        v = np.array([x for x in v if x == x])
        out[k] = dict(mean=round(float(v.mean()), 3), lb95=round(float(np.percentile(v, 2.5)), 3), ub95=round(float(np.percentile(v, 97.5)), 3),
                      verdict='POSITIVE' if np.percentile(v, 2.5) > 0 else 'NEGATIVE')
    return out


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
        open(os.path.join(TD, 'items.md'), 'w').write('# Tie-break — v8\nRead DEFINITIONS.md first. Judge each function only for the class named in its header.\n\n' + '\n'.join(items[i] for i in order))
        open(os.path.join(TD, 'answers.tsv'), 'w').write('item\tverdict(VULN/SAFE/UNSURE)\tconfidence(high/medium/low)\tnote\n' + ''.join('%s\t\t\t\n' % i for i in order))
        R['tiebreak_sheet'] = TD
    for c in CLASSES:
        its = [i for i in key if key[i]['class'] == c and not key[i]['stratum'].startswith('qc_') and i in lab and lab[i][0] is not None]
        y = np.array([int(lab[i][0]) for i in its]); w = np.array([float(key[i]['weight']) for i in its])
        strata = [key[i]['stratum'] for i in its]; fam = [key[i]['family'] for i in its]
        p10 = [set(filter(None, key[i]['pids10'].split(','))) for i in its]; p12 = [set(filter(None, key[i]['pids12'].split(','))) for i in its]
        tpl = np.array([key[i]['template'] == '1' for i in its])
        C = dict(n=len(its), vuln=int(y.sum()), by_stratum={s: '%d/%d' % (sum(y[j] for j in range(len(its)) if strata[j] == s), strata.count(s)) for s in sorted(set(strata))},
                 template='%d VULN / %d items' % (int(y[tpl].sum()), int(tpl.sum())), non_template='%d VULN / %d items' % (int(y[~tpl].sum()), int((~tpl).sum())),
                 how=dict(collections.Counter(lab[i][1] for i in key if key[i]['class'] == c and i in lab)), pending=sum(1 for i in pend if key[i]['class'] == c))
        sc = {'RULE-ANY10': [float(bool(p)) for p in p10], 'V12-ANY': [float(bool(p)) for p in p12], 'V10uV12': [float(bool(a or b)) for a, b in zip(p10, p12)]}
        if c == 'UnusedReturn': sc['RULE-LABEL'] = [float('RET_V11_USER_TOKEN' in p) for p in p10]
        rap = {f: wap(y, [float(f in p) for p in p10], w) for f in sorted(set().union(*p10))} if p10 else {}
        rap = {f: v for f, v in rap.items() if v == v}
        if rap: best = max(rap, key=rap.get); sc['RULE-BEST10'] = [float(best in p) for p in p10]; C['rule_best10'] = best
        arms = ['S+D'] + (['S+D+W4'] if c == 'TOD' else [])
        for a in arms: sc['ARM_' + a] = [float(key[i]['arm_' + a]) for i in its]
        model = 'ARM_' + arms[-1]; rules = [k for k in sc if not k.startswith('ARM_')]
        C['wAP'] = {k: round(wap(y, v, w), 3) for k, v in sc.items()}
        C['rule_precision_S2'] = {k: '%d/%d' % (sum(y[j] for j in range(len(its)) if strata[j] == 'S2_rule_hit' and sc[k][j]),
                                                sum(1 for j in range(len(its)) if strata[j] == 'S2_rule_hit' and sc[k][j])) for k in rules}
        s1 = [j for j in range(len(its)) if strata[j] == 'S1_union_top20']
        C['S1_precision_at20'] = {a: '%d/%d' % (sum(y[j] for j in sorted(s1, key=lambda j: -sc['ARM_' + a][j])[:20]), min(20, len(s1))) for a in arms}
        if C['vuln'] < 30: C['decisions'] = 'UNDERPOWERED (< 30 VULN), no decision'
        else:
            C['decisions'] = boot(its, y, w, strata, fam, {'D1_V12-ANY_vs_RULE-ANY10': (sc['V12-ANY'], [sc['RULE-ANY10']]),
                                                           'D1_V10uV12_vs_RULE-ANY10': (sc['V10uV12'], [sc['RULE-ANY10']]),
                                                           'D2_%s_vs_max_rule' % model: (sc[model], [sc[k] for k in rules])})
        if c == 'TOD':
            J = [j for j in range(len(its)) if not tpl[j]]; yj = y[J]
            sub = dict(n=len(J), vuln=int(yj.sum()), wAP={k: round(wap(yj, np.array(v)[J], w[J]), 3) for k, v in sc.items()})
            if yj.sum() >= 30:
                sub['decisions'] = boot([its[j] for j in J], yj, w[J], [strata[j] for j in J], [fam[j] for j in J],
                                        {'D3_S+D+W4_vs_S+D': (np.array(sc['ARM_S+D+W4'])[J], [np.array(sc['ARM_S+D'])[J]]),
                                         'D3_S+D+W4_vs_max_rule': (np.array(sc['ARM_S+D+W4'])[J], [np.array(sc[k])[J] for k in rules])})
            else: sub['decisions'] = 'DESCRIPTIVE (< 30 VULN in non-template items)'
            C['D3_non_template'] = sub
        R['classes'][c] = C
    R['qc'] = {c: dict(v) for c, v in R['qc'].items()}
    json.dump(R, open(os.path.join(KIT, 'score.json'), 'w'), indent=1, default=str); print(json.dumps(R, indent=1, default=str))


if __name__ == '__main__':
    main()

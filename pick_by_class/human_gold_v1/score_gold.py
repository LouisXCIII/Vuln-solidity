"""score_gold.py - score the human gold once both raters have filled answers_rater1.tsv / answers_rater2.tsv.

  python3 -I pick_by_class/human_gold_v1/score_gold.py
Reports (SCORE.md / score.json):
  - per class: Cohen's kappa between raters (VULN vs not), agreement rate, UNSURE rate
  - gold = items where both raters agree on VULN or SAFE (disagreements and UNSURE are left out, counted)
  - per class × stratum: share of VULN in gold → contamination of hard negatives (rule_hit_otherlogic), miss rate (rule_silent_other),
    validity of the dataset positives (positives), fixed-side negatives (neg_fix)
  - per rule (v10 findings inside the function): precision on gold with Wilson 95% LCB and the gate (29/29, or LCB >= 0.90)
  - after unblinding: agreement of the agent relabels with the human gold, where the same row was rated by both
"""
import os, csv, sys, json, math, pickle, collections
D = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset'; H = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, D + '/pick_by_class/unified_v1')
import train_label_model as TL


def wilson_lcb(k, n, z=1.96):
    if n == 0: return 0.0
    p = k / n; d = 1 + z * z / n
    return max(0.0, (p + z * z / (2 * n) - z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))) / d)


def kappa(a, b):
    n = len(a)
    if not n: return None
    po = sum(x == y for x, y in zip(a, b)) / n
    pa = sum(a) / n; pb = sum(b) / n; pe = pa * pb + (1 - pa) * (1 - pb)
    return None if pe == 1 else round((po - pe) / (1 - pe), 3)


def read(p):
    out = {}
    for r in csv.reader(open(p), delimiter='\t'):
        if not r or r[0] == 'item': continue
        v = (r[1] if len(r) > 1 else '').strip().upper()
        out[r[0]] = v if v in ('VULN', 'SAFE', 'UNSURE') else ''
    return out


def main():
    K = {r['item']: r for r in csv.DictReader(open(os.path.join(H, 'KEY_local_do_not_share.tsv')), delimiter='\t')}
    A1, A2 = read(os.path.join(H, 'answers_rater1.tsv')), read(os.path.join(H, 'answers_rater2.tsv'))
    done = [i for i in K if A1.get(i) and A2.get(i)]
    if not done:
        print('no item rated by both raters yet'); return
    feats = {r['id']: r for r in pickle.load(open(D + '/pick_by_class/unified_v1/out/features_v10_pc11.pkl', 'rb'))}
    cmap = TL.rule_class_map('v10_pc11')
    rep = {'rated_by_both': len(done), 'classes': {}}
    gold = {}
    for c in sorted({K[i]['class'] for i in done}):
        its = [i for i in done if K[i]['class'] == c]
        dec = [i for i in its if A1[i] != 'UNSURE' and A2[i] != 'UNSURE']
        k = kappa([A1[i] == 'VULN' for i in dec], [A2[i] == 'VULN' for i in dec])
        agree = [i for i in dec if A1[i] == A2[i]]
        for i in agree: gold[i] = A1[i] == 'VULN'
        R = dict(rated=len(its), unsure=len(its) - len(dec), kappa=k, agree_rate=round(len(agree) / max(1, len(dec)), 3), gold=len(agree), strata={})
        for s in ('positives', 'rule_hit_otherlogic', 'rule_silent_other', 'neg_fix'):
            for sp in ('dev', 'hold'):
                g = [gold[i] for i in agree if K[i]['stratum'] == s and K[i]['split'] == sp]
                if g: R['strata']['%s/%s' % (sp, s)] = dict(n=len(g), vuln=sum(g), vuln_rate=round(sum(g) / len(g), 3))
        rules = collections.defaultdict(lambda: [0, 0])
        for i in agree:
            f = feats.get(K[i]['row_id'])
            for x in (f['feats'] if f else ()):
                if cmap.get(x) == c and x.startswith(('R:', 'S:', 'RK:')):
                    rules[x][0] += gold[i]; rules[x][1] += 1
        R['rules'] = {x: dict(tp=tp, n=n, precision=round(tp / n, 3), lcb=round(wilson_lcb(tp, n), 3), gate_090=(tp == n and n >= 29) or wilson_lcb(tp, n) >= 0.90)
                      for x, (tp, n) in sorted(rules.items(), key=lambda kv: -kv[1][1])}
        rep['classes'][c] = R
    agent = {}
    for f, keep in (('relabel_tod_v1/relabel_tod_v1.tsv', lambda r: r['verdict'] == 'TOD'), ('relabel_ac_v1/relabel_ac_v1.tsv', lambda r: r['verdict'] == 'AC'),
                    ('relabel_int_v1/relabel_int_v1.tsv', lambda r: r['verdict'] in ('WRAP_ARITH', 'BATCH_MUL', 'UNSAFE_CAST', 'ASSEMBLY')),
                    ('relabel_time_v1/relabel_time_v1.tsv', lambda r: r['verdict'] in ('ENTROPY', 'EXACT_EQ', 'SHORT_WINDOW'))):
        p = os.path.join(D, 'pick_by_class', f)
        if os.path.exists(p):
            for r in csv.DictReader(open(p), delimiter='\t'): agent[r['row_id']] = keep(r)
    both = [(gold[i], agent[K[i]['row_id']]) for i in gold if K[i]['row_id'] in agent]
    if both:
        rep['agent_vs_human'] = dict(n=len(both), agree=round(sum(a == b for a, b in both) / len(both), 3),
                                     kappa=kappa([a for a, _ in both], [b for _, b in both]))
    json.dump(rep, open(os.path.join(H, 'score.json'), 'w'), indent=1)
    L = ['# Human gold v1 — score (%d items rated by both raters)' % len(done), '']
    for c, R in rep['classes'].items():
        L += ['## %s — kappa %s, agreement %s, unsure %d, gold %d' % (c, R['kappa'], R['agree_rate'], R['unsure'], R['gold']), '',
              '| split/stratum | n | VULN | VULN rate |', '|---|---|---|---|']
        L += ['| %s | %d | %d | %s |' % (k, v['n'], v['vuln'], v['vuln_rate']) for k, v in R['strata'].items()]
        L += ['', '| rule | gold n | TP | precision | Wilson LCB | gate 0.90 |', '|---|---|---|---|---|---|']
        L += ['| %s | %d | %d | %s | %s | %s |' % (x, v['n'], v['tp'], v['precision'], v['lcb'], v['gate_090']) for x, v in R['rules'].items()] + ['']
    if 'agent_vs_human' in rep: L += ['Agent relabels vs human gold: %s' % rep['agent_vs_human']]
    open(os.path.join(H, 'SCORE.md'), 'w').write('\n'.join(L) + '\n')
    print(open(os.path.join(H, 'SCORE.md')).read()[:4000])


if __name__ == '__main__':
    main()

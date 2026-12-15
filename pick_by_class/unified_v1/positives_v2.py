"""positives_v2.py (2026-12-13) - label arm "v2" (ABLATION next to trainset_v1, never overwrites it): positives only from sources that
AGENT-RATED GOLD validated; everything else of the class is UNLABELLED (for PU training), not negative.

Gold evidence (agreed items of the v1 480 / v1 714 / v3 kits; agent-rated, not human):
  UnusedReturn  RET_V11_USER_TOKEN firings: PREREG v2 A2 46/46 dev, 20/20 hold (LABEL-AGENT-GOLD)
                dataset positives from source cgt: 42/45 (0.93); other sources 0/4, 6/41, 6/13 → unlabelled
  Timestamp     dataset positives that TIME_V10_ENTROPY also fires on (rule sample 16/20 dev, 3/4 hold; point precision 0.80)
  IntegerOU     no validated source (INT_011 9/50, INT_V11 10/41; cgt positives 10/83, cve 5/30) → no positives
  TOD           no validated source (TOD_DEFI_NODEADLINE 3/45; best source code4rena 4/9) → no positives
Negatives kept only where gold says the stratum is clean: neg_after_fix / neg_verified of IntegerOU, TOD, Timestamp (pooled gold
VULN ≤ 0.05). UnusedReturn neg_fix is 13/36 VULN → unlabelled. OtherLogic → unlabelled, tagged rule_hit / rule_silent (gold:
rule-silent OtherLogic 0-5% VULN in every class, a reliable-negative pool for PU; rule-hit OtherLogic up to 16%).
Other classes are not gold-validated: their v1 labels are copied with tier 'v1_unvalidated'.
Rows in any gold kit are flagged in_gold (keep them out of training if gold is used to evaluate).
  python3 -I pick_by_class/unified_v1/positives_v2.py [--tag v10_pc15]
Writes out/positives_v2/{labels_v2.jsonl.gz, REPORT.md, report.json}.
"""
import os, sys, json, gzip, pickle, argparse, collections
D = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset'; HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import train_label_model as TL
import features as FE

VALIDATED = ['UnusedReturn', 'Timestamp', 'IntegerOU', 'TOD']
CLEAN_NEGFIX = {'IntegerOU', 'TOD', 'Timestamp'}
KITS = ['../agent_gold_v1_480', '../agent_gold_v1_714', '../agent_gold_v2_66', 'pick_by_class/human_gold_v1', 'pick_by_class/human_gold_v2',
        'pick_by_class/human_gold_v3', 'pick_by_class/human_gold_v4']


def pos_v2(r, c):
    f = r['feats']
    if c == 'UnusedReturn':
        if 'R:RET_V11_USER_TOKEN' in f: return 'rule:RET_V11_USER_TOKEN'
        if r['role'] == 'pos' and r['cls'] == c and r['source'] == 'cgt': return 'source:cgt'
    if c == 'Timestamp' and r['role'] == 'pos' and r['cls'] == c and 'R:TIME_V10_ENTROPY' in f:
        return 'rule:TIME_V10_ENTROPY&pos'
    return None


def main():
    ap = argparse.ArgumentParser(); ap.add_argument('--tag', default='v10_pc15'); a = ap.parse_args()
    os.chdir(D)
    X = FE.excluded_ids()
    rows = [r for r in pickle.load(open(os.path.join(HERE, 'out', 'features_%s.pkl' % a.tag), 'rb')) if r['id'] not in X]   # 2026-12-15 DHL>=2025
    cmap = TL.rule_class_map(a.tag)
    gold = set()
    for k in KITS:
        p = os.path.join(k, 'KEY_local_do_not_share.tsv')
        if os.path.exists(p): gold |= {l.split('\t')[1] for l in open(p).read().split('\n')[1:] if l}
    OUT = os.path.join(HERE, 'out', 'positives_v2'); os.makedirs(OUT, exist_ok=True)
    cnt = collections.defaultdict(collections.Counter)
    with gzip.open(os.path.join(OUT, 'labels_v2.jsonl.gz'), 'wt') as fo:
        for r in rows:
            base = dict(id=r['id'], family=r['family'], fold=r['fold'], split=r['split'], source=r['source'], in_gold=r['id'] in gold)
            for c in VALIDATED:
                t = pos_v2(r, c)
                if t:
                    y, tier = 1, t
                elif r['role'] == 'pos' and r['cls'] == c:
                    y, tier = None, 'dropped_unvalidated_pos'
                elif r['cls'] == c and r['role'] in ('neg_after_fix', 'neg_verified'):
                    y, tier = (0, 'neg_fix_clean') if c in CLEAN_NEGFIX else (None, 'neg_fix_contaminated')
                elif r['cls'] == 'OtherLogic':
                    hit = any(cmap.get(x) == c for x in r['feats'])
                    y, tier = None, 'otherlogic_rule_hit' if hit else 'otherlogic_rule_silent'
                else:
                    continue
                cnt[c][tier] += 1
                if y == 1 and r['id'] in gold: cnt[c]['pos_in_gold'] += 1
                fo.write(json.dumps(dict(base, cls=c, y=y, tier=tier)) + '\n')
            if r['cls'] not in VALIDATED and r['cls'] != 'OtherLogic':
                y = 1 if r['role'] == 'pos' else 0
                cnt[r['cls']]['v1_unvalidated_%s' % ('pos' if y else 'neg')] += 1
                fo.write(json.dumps(dict(base, cls=r['cls'], y=y, tier='v1_unvalidated')) + '\n')
    v1 = collections.Counter(r['cls'] for r in rows if r['role'] == 'pos')
    rep = {c: dict(cnt[c], v1_pos=v1.get(c, 0)) for c in sorted(cnt)}
    json.dump(rep, open(os.path.join(OUT, 'report.json'), 'w'), indent=1)
    L = ['# Positives v2 (ablation arm; agent-gold-validated sources only) — %s' % a.tag, '',
         '| class | v1 pos | v2 pos (by tier) | v1 pos dropped → unlabelled | neg_fix kept / → unlabelled | OtherLogic unlabelled (rule-hit / silent) | v2 pos in gold kits |',
         '|---|---|---|---|---|---|---|']
    for c in VALIDATED:
        k = cnt[c]
        pos = {t: n for t, n in k.items() if t.startswith(('rule:', 'source:'))}
        L.append('| %s | %d | %d %s | %d | %d / %d | %d / %d | %d |' % (c, v1.get(c, 0), sum(pos.values()), pos or '', k['dropped_unvalidated_pos'],
                 k['neg_fix_clean'], k['neg_fix_contaminated'], k['otherlogic_rule_hit'], k['otherlogic_rule_silent'], k['pos_in_gold']))
    L += ['', 'Not gold-validated (copied from v1, tier v1_unvalidated): ' +
          ', '.join('%s %d pos / %d neg' % (c, cnt[c]['v1_unvalidated_pos'], cnt[c]['v1_unvalidated_neg']) for c in sorted(cnt) if c not in VALIDATED)]
    open(os.path.join(OUT, 'REPORT.md'), 'w').write('\n'.join(L) + '\n'); print('\n'.join(L))


if __name__ == '__main__':
    main()

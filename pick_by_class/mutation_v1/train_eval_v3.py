"""train_eval_v3.py (2026-12-15) - PREREG_mutation_v3 §4 for one class whose validity gate passed.

Arm M = v3 mutants of the class + their hosts + 5 x #mutants rule-silent OtherLogic (+ neg_fix for IntegerOU), mutants byte-identical
to an eval-gold item dropped; UniXcoder (train_eval_v2.unixcoder) with seeds 20261215, 1, 2, 3; TF-IDF secondary; no-gold-families
secondary (seed 20261215). Eval: agreed natural agent gold of the class (480, 714, v2_66, human_gold_v3, human_gold_v4). Comparators:
RULE-ANY, RULE-BEST (best single v10 R: rule of the class by AP on this gold), DIFF-ONLY (operator surface regex). Decision: the
worst seed's paired-bootstrap 95% lower bound of AP(M) - max AP(comparators) > 0.
  HF_HOME=/home/deployer/.cache/huggingface python3 -I pick_by_class/mutation_v1/train_eval_v3.py --cls IntegerOU
"""
import os, sys, re, json, gzip, random, argparse, collections
import numpy as np
from sklearn.metrics import average_precision_score
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import mutate_v1 as M
import mutate_v2 as M2
import train_eval_v1 as E
import train_eval_v2 as E2

SEED = 20261215
SEEDS = (SEED, 1, 2, 3)


def diff_only(code, c, old):
    s = M.strip_comments(code)
    if c == 'IntegerOU':                                                  # IO4 surface: raw balance subtraction in pre-0.8 code
        return float(old) * len(re.findall(r'\w+\s*\[[^\]]*\]\s*=\s*\w+\s*\[[^\]]*\]\s*-\s*\w+\s*;', s))
    if c == 'TOD':                                                        # TD1/TD2 surface: min*/deadline parameter never checked
        hd = s[:s.find('{')] if '{' in s else s; body = s[len(hd):]
        ps = re.findall(r'\b(\w*(?:min|deadline|expir)\w*)\s*[,)]', hd, re.I)
        return float(sum(1 for p in ps if not re.search(r'\b(require|if)\s*\([^;]*\b' + re.escape(p) + r'\b', body)))
    return 0.0


def main():
    ap = argparse.ArgumentParser(); ap.add_argument('--cls', required=True); a = ap.parse_args(); c = a.cls
    raw, feats, gold, X, U2R, R2F, T = M.load('v10_pc15'); cmap = M.TL.rule_class_map('v10_pc15')
    if 'pick_by_class/human_gold_v4' not in E.EVAL_KITS: E.EVAL_KITS.append('pick_by_class/human_gold_v4')
    G, kit_of = E.gold_items(c); G = {r: y for r, y in G.items() if r in raw and raw[r].get('code')}; gfam = {raw[r]['family'] for r in G}
    gnorm = {M2.wsnorm(raw[r]['code']) for cc in ('UnusedReturn', 'IntegerOU', 'Reentrancy', 'Timestamp', 'TOD') for r in E.gold_items(cc)[0] if r in raw}
    mut = [x for x in map(json.loads, gzip.open(os.path.join(HERE, 'out', 'mutants_v3.jsonl.gz'), 'rt')) if x['cls'] == c]
    ndrop = sum(1 for x in mut if M2.wsnorm(x['code']) in gnorm); mut = [x for x in mut if M2.wsnorm(x['code']) not in gnorm]
    hosts = {x['host'] for x in mut}; rng = random.Random(SEED)
    ol = sorted(rid for rid, r in raw.items() if r['cls'] == 'OtherLogic' and rid not in gold and rid not in hosts and r.get('code')
                and feats.get(rid) and feats[rid]['ok'] and not any(cmap.get(x) == c for x in feats[rid]['feats']))
    rng.shuffle(ol); ol = ol[:5 * max(1, len(mut))]
    negfix = [rid for rid, r in raw.items() if M.FE.NORM.get(r['cls'], r['cls']) == c and r['role'] in ('neg_after_fix', 'neg_verified')
              and rid not in gold and r.get('code')] if c == 'IntegerOU' else []
    rows = [(x['code'], 1, x['family']) for x in mut] + [(x['host_code'], 0, x['family']) for x in mut] + [(raw[r]['code'], 0, raw[r]['family']) for r in ol + negfix]
    gid = sorted(G); gy = np.array([int(G[r]) for r in gid]); gcode = [raw[r]['code'] for r in gid]

    def old(r):
        v = M.pick_solc(T.get(R2F.get(r), '') or '')
        return bool(v) and M._vt(v) < (0, 8, 0)
    rules = sorted({x for r in gid if r in feats for x in feats[r]['feats'] if x.startswith('R:') and cmap.get(x) == c})
    rule_ap = {x: average_precision_score(gy, [float(r in feats and x in feats[r]['feats']) for r in gid]) for x in rules}
    best = max(rule_ap, key=rule_ap.get) if rule_ap else None
    comps = {'RULE-ANY': [float(r in feats and any(x.startswith('R:') and cmap.get(x) == c for x in feats[r]['feats'])) for r in gid],
             'DIFF-ONLY': [diff_only(raw[r]['code'], c, old(r)) for r in gid]}
    if best: comps['RULE-BEST'] = [float(r in feats and best in feats[r]['feats']) for r in gid]
    R = dict(cls=c, gold_n=len(gid), gold_pos=int(gy.sum()), gold_by_kit=collections.Counter(kit_of[r] for r in gid), mutants=len(mut),
             mutants_dropped_gold_identical=ndrop, ol_neg=len(ol), negfix=len(negfix), rule_best=best,
             AP={k: round(average_precision_score(gy, v), 3) for k, v in comps.items()}, seeds={})
    for sd in SEEDS:
        log = []; g = E2.unixcoder(rows, gcode, log, seed=sd); sc = dict(comps, M=g)
        d = np.array([b['M'] - max(b[k] for k in comps) for b in E.ap_boot(gy, sc, np.random.default_rng(SEED))])
        R['seeds'][sd] = dict(AP=round(average_precision_score(gy, g), 3), diff=round(float(d.mean()), 3), lb95=round(float(np.percentile(d, 2.5)), 3),
                              ub95=round(float(np.percentile(d, 97.5)), 3), log=log)
        print(c, 'seed', sd, R['seeds'][sd], flush=True)
    w = min(R['seeds'].values(), key=lambda v: v['lb95'])
    R['mean_AP'] = round(float(np.mean([v['AP'] for v in R['seeds'].values()])), 3); R['worst_seed'] = w
    R['verdict'] = 'POSITIVE' if w['lb95'] > 0 else 'NEGATIVE'
    rr = [t for t in rows if t[2] not in gfam]                          # secondary: no gold families
    if sum(t[1] for t in rr) >= 5:
        g = E2.unixcoder(rr, gcode, [], seed=SEED); sc = dict(comps, M=g)
        d = np.array([b['M'] - max(b[k] for k in comps) for b in E.ap_boot(gy, sc, np.random.default_rng(SEED))])
        R['no_gold_families'] = dict(AP=round(average_precision_score(gy, g), 3), lb95=round(float(np.percentile(d, 2.5)), 3), ub95=round(float(np.percentile(d, 97.5)), 3))
    pred, inf = E.fit([t[0] for t in rows], np.array([t[1] for t in rows]), [t[2] for t in rows])
    R['tfidf'] = dict(AP=round(average_precision_score(gy, pred(gcode)), 3), **inf)
    json.dump(R, open(os.path.join(HERE, 'out', 'eval_v3_%s.json' % c), 'w'), indent=1, default=int)
    print(json.dumps({k: v for k, v in R.items() if k != 'seeds'}, indent=1, default=int))


if __name__ == '__main__':
    main()

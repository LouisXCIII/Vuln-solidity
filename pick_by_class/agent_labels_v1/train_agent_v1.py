"""train_agent_v1.py (2026-12-15) - PREREG_agent_labels_v1 A6: first AGENT_LABEL models (UniXcoder), family-disjoint evaluation.

Per class: training rows = AGENT_LABEL items of the class's own sub-label (VULN 1 / SAFE 0) minus rows whose family occurs in an
evaluation kit and minus QC items. Arms: primary (agreed + third rater; 4 seeds), ablation (agreed only), definition variants
(UR-strict, TOD+approve, IntegerOU+recipient). Evaluation = agreed natural agent gold of the class (480 HOLD, 714, v2_66, v3, v4,
v5); comparators RULE-ANY, RULE-BEST, RULE-LABEL (UnusedReturn); paired bootstrap; worst primary seed decides.
  HF_HOME=/home/deployer/.cache/huggingface python3 -I pick_by_class/agent_labels_v1/train_agent_v1.py --cls UnusedReturn
"""
import os, sys, json, gzip, argparse, collections
import numpy as np
from sklearn.metrics import average_precision_score, roc_auc_score
HERE = os.path.dirname(os.path.abspath(__file__)); D = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset'
sys.path.insert(0, D + '/pick_by_class/mutation_v1')
import mutate_v1 as M
import train_eval_v1 as E
import train_eval_v2 as E2

SEED = 20261215
KITS = ['../agent_gold_v1_480', '../agent_gold_v1_714', '../agent_gold_v2_66', 'pick_by_class/human_gold_v3', 'pick_by_class/human_gold_v4',
        'pick_by_class/human_gold_v5']


def eval_gold(c, raw):
    lab, fam_rows = collections.defaultdict(set), set()
    for k in KITS:
        kp = os.path.join(D, k, 'KEY_local_do_not_share.tsv')
        K = {l.split('\t')[0]: l.split('\t') for l in open(kp).read().split('\n')[1:] if l}
        A = [{l.split('\t')[0]: (l.split('\t') + [''])[1].strip().upper() for l in open(os.path.join(D, k, 'answers_rater%d.tsv' % i)).read().split('\n')[1:] if l} for i in (1, 2)]
        for it, row in K.items():
            fam_rows.add(row[1])
            if M.FE.NORM.get(row[2], row[2]) != c or (k.endswith('480') and row[4] == 'dev'): continue
            a, b = A[0].get(it, ''), A[1].get(it, '')
            if a == b and a in ('VULN', 'SAFE'): lab[row[1]].add(a == 'VULN')
    G = {r: s.pop() for r, s in lab.items() if len(s) == 1 and r in raw and raw[r].get('code')}
    efam = {raw[r]['family'] for r in fam_rows if r in raw}
    return G, efam


def main():
    ap = argparse.ArgumentParser(); ap.add_argument('--cls', required=True); a = ap.parse_args(); c = a.cls
    raw, feats, gold, X, U2R, R2F, T = M.load('v10_pc15'); cmap = M.TL.rule_class_map('v10_pc15')
    G, efam = eval_gold(c, raw)
    L = [json.loads(l) for l in gzip.open(os.path.join(HERE, 'out', 'labels_agent_v1.jsonl.gz'), 'rt')]
    code = {o['item']: o['code'] for o in map(json.loads, gzip.open(os.path.join(HERE, 'out', 'pool_items.jsonl.gz'), 'rt'))}
    L = [x for x in L if x['label'] and x['cls'] == c and x['family'] not in efam and not x['stratum'].startswith('qc_')]
    extra = {'TOD': 'TOD_APPROVE', 'IntegerOU': 'IntegerOU_RECIPIENT_ADD'}.get(c)

    def rows(sel): return [(code[x['item']], int(x['label'] == 'VULN'), x['family']) for x in sel]
    own = [x for x in L if x['sublabel'] == c]
    arms = {'primary': rows(own), 'ablation_agreed_only': rows([x for x in own if x['how'] == 'agreed'])}
    if c == 'UnusedReturn': arms['def_UR_strict'] = rows([x for x in own if x['mech'] not in ('erc20_raw', 'eth_send_call_last')])
    if extra: arms['def_plus_' + extra] = rows(own + [x for x in L if x['sublabel'] == extra])
    gid = sorted(G); gy = np.array([int(G[r]) for r in gid]); gcode = [raw[r]['code'] for r in gid]
    rules = sorted({f for r in gid if r in feats for f in feats[r]['feats'] if f.startswith('R:') and cmap.get(f) == c})
    rap = {f: average_precision_score(gy, [float(r in feats and f in feats[r]['feats']) for r in gid]) for f in rules}
    best = max(rap, key=rap.get) if rap else None
    comps = {'RULE-ANY': [float(r in feats and any(f.startswith('R:') and cmap.get(f) == c for f in feats[r]['feats'])) for r in gid]}
    if best: comps['RULE-BEST'] = [float(r in feats and best in feats[r]['feats']) for r in gid]
    if c == 'UnusedReturn': comps['RULE-LABEL'] = [float(r in feats and 'R:RET_V11_USER_TOKEN' in feats[r]['feats']) for r in gid]
    R = dict(cls=c, gold_n=len(gid), gold_pos=int(gy.sum()), eval_families_excluded=len(efam), rule_best=best,
             train={k: dict(n=len(v), pos=sum(t[1] for t in v)) for k, v in arms.items()},
             AP={k: round(average_precision_score(gy, v), 3) for k, v in comps.items()}, runs={})

    def run(name, rr, sd):
        log = []; g = E2.unixcoder(rr, gcode, log, seed=sd); sc = dict(comps, M=g); SC['%s/seed%d' % (name, sd)] = list(map(float, g))
        d = np.array([b['M'] - max(b[k] for k in comps) for b in E.ap_boot(gy, sc, np.random.default_rng(SEED))])
        R['runs']['%s/seed%d' % (name, sd)] = dict(AP=round(average_precision_score(gy, g), 3), diff=round(float(d.mean()), 3),
                                                   lb95=round(float(np.percentile(d, 2.5)), 3), ub95=round(float(np.percentile(d, 97.5)), 3), loss=log[-1])
        print(name, sd, R['runs']['%s/seed%d' % (name, sd)], flush=True)
    SC = {}
    for sd in (SEED, 1, 2, 3): run('primary', arms['primary'], sd)
    for k in arms:
        if k != 'primary' and sum(t[1] for t in arms[k]) >= 5: run(k, arms[k], SEED)
    P = [v for k, v in R['runs'].items() if k.startswith('primary/')]
    w = min(P, key=lambda v: v['lb95']); R['primary_mean_AP'] = round(float(np.mean([v['AP'] for v in P])), 3)
    R['worst_seed'] = w; R['verdict'] = 'POSITIVE' if w['lb95'] > 0 else 'NEGATIVE'
    # A7: era shortcut check - era-only scorer, AP inside pragma strata, VULN share per stratum
    def old(r):
        v = M.pick_solc(T.get(R2F.get(r), '') or '')
        return bool(v) and M._vt(v) < (0, 8, 0)
    era = np.array([float(old(r)) for r in gid]); R['era'] = dict(n_old=int(era.sum()), n_new=int(len(era) - era.sum()),
        vuln_old=int(gy[era == 1].sum()), vuln_new=int(gy[era == 0].sum()),
        era_only_AUC=round(roc_auc_score(gy, era), 3) if 0 < gy.sum() < len(gy) else None, era_only_AP=round(average_precision_score(gy, era), 3))
    for k, v in list(comps.items()) + list(SC.items()):
        v = np.array(v); row = {}
        for nm, msk in (('old', era == 1), ('new', era == 0)):
            if 0 < gy[msk].sum() < msk.sum(): row[nm] = round(average_precision_score(gy[msk], v[msk]), 3)
        if 0 < gy.sum() < len(gy): row['AUC'] = round(roc_auc_score(gy, v), 3)
        R['era'][k] = row
    with gzip.open(os.path.join(HERE, 'out', 'scores_%s.json.gz' % c), 'wt') as fo: json.dump(dict(gid=gid, y=gy.tolist(), era=era.tolist(), comps=comps, runs=SC), fo)
    json.dump(R, open(os.path.join(HERE, 'out', 'train_%s.json' % c), 'w'), indent=1)
    print(json.dumps({k: v for k, v in R.items() if k != 'runs'}, indent=1))


if __name__ == '__main__':
    main()

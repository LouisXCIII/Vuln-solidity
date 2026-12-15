"""prevalence_v2.py (2026-12-15) - PREREG_mutation_v2 A4: 3-seed robustness of the UnusedReturn arm M and a realistic-prevalence kit.

Trains arm M exactly as train_eval_v2 (same rows, same negatives sample) with seeds 1, 2, 3; scores the 336-item gold (paired bootstrap
vs max comparator, as A3) and the candidate corpus (trainset rows outside EXCL / gold / mutation kits / arm-M training rows, code
<= 6000 chars, with a transfer/transferFrom/send/call site). Kit: top-60 by mean score where RET_V11_USER_TOKEN does not fire, top-60
where it fires (<= 3 per family each), 40 decoys from rows no UnusedReturn rule fires on. Local only (gitignored).
  HF_HOME=/home/deployer/.cache/huggingface python3 -I pick_by_class/mutation_v1/prevalence_v2.py
"""
import os, sys, re, json, gzip, random, hashlib, shutil, collections
import numpy as np
from sklearn.metrics import average_precision_score
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import mutate_v1 as M
import train_eval_v1 as E
import mutate_v2 as M2
import train_eval_v2 as E2
import validity_kit as V

SEED = 20261215; C = 'UnusedReturn'
SITE = re.compile(r'\.\s*(?:transfer|transferFrom|send|call)\b')


def main():
    raw, feats, gold, X, U2R, R2F, T = M.load('v10_pc15'); cmap = M.TL.rule_class_map('v10_pc15')
    G, _ = E.gold_items(C); G = {r: y for r, y in G.items() if r in raw and raw[r].get('code')}
    mut = [x for x in map(json.loads, gzip.open(os.path.join(HERE, 'out', 'mutants_v2.jsonl.gz'), 'rt')) if x['cls'] == C]
    mut = [x for x in mut if M2.wsnorm(x['code']) not in {M2.wsnorm(raw[r]['code']) for cc in ('UnusedReturn', 'IntegerOU', 'Reentrancy', 'Timestamp', 'TOD') for r in E.gold_items(cc)[0] if r in raw}]   # 2026-12-15: drop mutants byte-identical to an eval-gold item
    hosts = {x['host'] for x in mut}; rng = random.Random(SEED)
    ol = sorted(rid for rid, r in raw.items() if r['cls'] == 'OtherLogic' and rid not in gold and rid not in hosts and r.get('code')
                and feats.get(rid) and feats[rid]['ok'] and not any(cmap.get(x) == C for x in feats[rid]['feats']))
    rng.shuffle(ol); ol = ol[:5 * max(1, len(mut))]                     # identical to train_eval_v2 (same seed, same order)
    rows = [(x['code'], 1, x['family']) for x in mut] + [(x['host_code'], 0, x['family']) for x in mut] + [(raw[r]['code'], 0, raw[r]['family']) for r in ol]
    kits = set()
    for d in os.listdir(os.path.join(HERE, 'out')):
        k = os.path.join(HERE, 'out', d, 'KEY_local_do_not_share.tsv')
        if os.path.exists(k): kits |= {l.split('\t')[1] for l in open(k).read().split('\n')[1:] if l}
    used = hosts | set(ol)
    corpus = sorted(rid for rid, r in raw.items() if rid not in gold and rid not in kits and rid not in used and r.get('code')
                    and len(r['code']) <= 6000 and feats.get(rid) and feats[rid]['ok'] and SITE.search(M.strip_comments(r['code'])))
    gid = sorted(G); gy = np.array([int(G[r]) for r in gid]); gcode = [raw[r]['code'] for r in gid]
    comps = {'RULE-ANY': [float(any(x.startswith('R:') and cmap.get(x) == C for x in feats[r]['feats'])) for r in gid],
             'DIFF-ONLY': [float(E.diff_only(raw[r]['code'], C)) for r in gid],
             'RULE-LABEL': [float('R:RET_V11_USER_TOKEN' in feats[r]['feats']) for r in gid]}
    res = {'gold_n': len(gid), 'corpus_n': len(corpus), 'seeds': {}}; cs = []
    for sd in (1, 2, 3):
        log = []; out = E2.unixcoder(rows, gcode + [raw[r]['code'] for r in corpus], log, seed=sd)
        g, c = out[:len(gid)], out[len(gid):]; cs.append(c)
        sc = dict(comps, M=g); boots = E.ap_boot(gy, sc, np.random.default_rng(SEED))
        d = np.array([b['M'] - max(b[k] for k in comps) for b in boots])
        res['seeds'][sd] = dict(AP=round(average_precision_score(gy, g), 3), diff=round(float(d.mean()), 3),
                                lb95=round(float(np.percentile(d, 2.5)), 3), ub95=round(float(np.percentile(d, 97.5)), 3), log=log)
        print(sd, res['seeds'][sd], flush=True)
    aps = [v['AP'] for v in res['seeds'].values()]; worst = min(res['seeds'].values(), key=lambda v: v['lb95'])
    res['mean_AP'] = round(float(np.mean(aps)), 3); res['worst_seed'] = worst
    res['verdict'] = 'A3 STANDS' if worst['lb95'] > 0 else 'A3 NOT ROBUST'
    score = dict(zip(corpus, np.mean(cs, axis=0).tolist()))
    json.dump(res, open(os.path.join(HERE, 'out', 'seeds_v2_%s.json' % C), 'w'), indent=1)
    # ---- realistic-prevalence kit ----
    ret = lambda r: 'R:RET_V11_USER_TOKEN' in feats[r]['feats']
    silent = lambda r: not any(cmap.get(x) == C for x in feats[r]['feats'])

    def top(pool, n=60):
        fam, out_ = collections.Counter(), []
        for r in sorted(pool, key=lambda r: -score[r]):
            if fam[raw[r]['family']] >= 3: continue
            fam[raw[r]['family']] += 1; out_.append(r)
            if len(out_) == n: break
        return out_
    t_no = top([r for r in corpus if not ret(r)]); t_ret = top([r for r in corpus if ret(r)])
    taken = set(t_no) | set(t_ret)
    dec = sorted(r for r in corpus if silent(r) and r not in taken); random.Random(SEED).shuffle(dec); dec = dec[:40]
    items = [dict(row=r, stratum=s) for s, L in (('top_noRET', t_no), ('top_RET', t_ret), ('decoy_silent', dec)) for r in L]
    random.Random(SEED).shuffle(items)
    for i, it in enumerate(items, 1): it['item'] = 'P%04d' % i
    H = os.path.join(HERE, 'out', 'prevalence_%s' % C); os.makedirs(H, exist_ok=True)
    shutil.copy(os.path.join(M.D, 'pick_by_class/human_gold_v3/DEFINITIONS.md'), os.path.join(H, 'DEFINITIONS.md'))

    def pragma(rid):
        m = re.search(r'pragma\s+solidity[^;]*;', T.get(R2F.get(rid), '') or '')
        return m.group(0) if m else '(no pragma line in the file)'
    block = lambda it: '## %s · class under question: %s · file pragma: %s\n```solidity\n%s\n```\n' % (it['item'], C, pragma(it['row']), V.hide(raw[it['row']]['code']))
    for rater, s in (('rater1', 1), ('rater2', 2)):
        order = sorted(items, key=lambda it: hashlib.md5(('%d%s' % (s, it['item'])).encode()).hexdigest())
        open(os.path.join(H, 'items_%s.md' % rater), 'w').write('# Gold kit — %s\nRead DEFINITIONS.md first. Judge each function only for the class named in its header.\n\n' % rater
                                                              + '\n'.join(block(it) for it in order))
        with open(os.path.join(H, 'answers_%s.tsv' % rater), 'w') as fo:
            fo.write('item\tverdict(VULN/SAFE/UNSURE)\tconfidence(high/medium/low)\tnote\n')
            for it in order: fo.write('%s\t\t\t\n' % it['item'])
    with open(os.path.join(H, 'KEY_local_do_not_share.tsv'), 'w') as fo:
        fo.write('item\trow_id\tclass\tstratum\tsplit\tfamily\tscore\n')
        for it in items:
            r = it['row']; fo.write('%s\t%s\t%s\t%s\t%s\t%s\t%.4f\n' % (it['item'], r, C, it['stratum'], feats[r]['split'], raw[r]['family'], score[r]))
    json.dump(dict(cls=C, n=len(items), strata=collections.Counter(it['stratum'] for it in items), corpus=len(corpus),
                   corpus_ret=sum(ret(r) for r in corpus), corpus_silent=sum(silent(r) for r in corpus),
                   score_cut_noRET=round(score[t_no[-1]], 4) if t_no else None, score_cut_RET=round(score[t_ret[-1]], 4) if t_ret else None),
              open(os.path.join(H, 'MANIFEST.json'), 'w'), indent=1)
    print(json.dumps(res, indent=1)); print(open(os.path.join(H, 'MANIFEST.json')).read())


if __name__ == '__main__':
    main()

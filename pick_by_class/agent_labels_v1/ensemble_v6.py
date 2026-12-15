"""ensemble_v6.py (2026-12-15) - PREREG_agent_eval_v6.md (frozen 802787b before any run).

--train CLS: retrain the A6 primary arm (and the definition variant for TOD / IntegerOU) with seeds 20261215, 1, 2, 3 and score every
v6 candidate row; ensemble score = mean of the four sigmoids -> out/ens_v6_<cls>.json.gz.
--build: sample the v6 kit from the candidate pools (S1 top-40 by primary ensemble score, S2 40 uniform rule-hit, S3 60 uniform rest,
<= 3 rows per family per stratum, seed 20261216) + 15 QC items per class; KEY carries the inverse-probability weight per item.
  HF_HOME=/home/deployer/.cache/huggingface python3 -I pick_by_class/agent_labels_v1/ensemble_v6.py --train TOD
  python3 -I pick_by_class/agent_labels_v1/ensemble_v6.py --build
"""
import os, sys, re, json, gzip, random, hashlib, shutil, argparse, collections
HERE = os.path.dirname(os.path.abspath(__file__)); D = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset'
sys.path.insert(0, D + '/pick_by_class/mutation_v1'); sys.path.insert(0, HERE)
import mutate_v1 as M
import validity_kit as V
import build_pool as BP
import train_agent_v1 as TA

CLASSES = ('TOD', 'IntegerOU', 'Timestamp')
SEEDS = (20261215, 1, 2, 3)
KIT = os.path.join(D, 'pick_by_class/human_gold_v6')
MODEL_ARM = {'TOD': 'def_plus_TOD_APPROVE'}   # v6 A3: user 2026-12-15 counts the approve race as TOD (decided before the kit is built)


def kit_rows():
    rows, evalrows = set(), set()
    for k in TA.KITS + ['pick_by_class/human_gold_v1', 'pick_by_class/human_gold_v2']:
        p = os.path.join(D, k, 'KEY_local_do_not_share.tsv')
        if os.path.exists(p):
            s = {l.split('\t')[1] for l in open(p).read().split('\n')[1:] if l}; rows |= s; evalrows |= s
    mo = os.path.join(D, 'pick_by_class/mutation_v1/out')
    for d in os.listdir(mo):
        p = os.path.join(mo, d, 'KEY_local_do_not_share.tsv')
        if os.path.exists(p): rows |= {l.split('\t')[1] for l in open(p).read().split('\n')[1:] if l}
    rows |= {l.split('\t')[1] for l in open(os.path.join(HERE, 'out', 'KEY_agent_labels_v1.tsv')).read().split('\n')[1:] if l}
    return rows, evalrows


def candidates(c, raw, feats, cmap):
    kits, evalrows = kit_rows(); efam = {raw[r]['family'] for r in evalrows if r in raw}; out = {}
    for rid, r in raw.items():
        f = feats.get(rid)
        if rid in kits or r['family'] not in efam or not f or not f['ok'] or not r.get('code') or len(r['code']) > 6000: continue
        cl = M.FE.NORM.get(r['cls'], r['cls']); hit = any(cmap.get(x) == c for x in f['feats'])
        if cl == c or (r['cls'] == 'OtherLogic' and (hit or BP.site(c, r['code']))): out[rid] = hit
    return out


def train(c):
    import numpy as np
    import train_eval_v2 as E2
    raw, feats, gold, X, U2R, R2F, T = M.load('v10_pc15'); cmap = M.TL.rule_class_map('v10_pc15')
    _, efam = TA.eval_gold(c, raw)
    L = [json.loads(l) for l in gzip.open(os.path.join(HERE, 'out', 'labels_agent_v1.jsonl.gz'), 'rt')]
    code = {o['item']: o['code'] for o in map(json.loads, gzip.open(os.path.join(HERE, 'out', 'pool_items.jsonl.gz'), 'rt'))}
    L = [x for x in L if x['label'] and x['cls'] == c and x['family'] not in efam and not x['stratum'].startswith('qc_')]
    rows = lambda sel: [(code[x['item']], int(x['label'] == 'VULN'), x['family']) for x in sel]
    own = [x for x in L if x['sublabel'] == c]; arms = {'primary': rows(own)}
    extra = {'TOD': 'TOD_APPROVE', 'IntegerOU': 'IntegerOU_RECIPIENT_ADD'}.get(c)
    if extra: arms['def_plus_' + extra] = rows(own + [x for x in L if x['sublabel'] == extra])
    cand = candidates(c, raw, feats, cmap); cid = sorted(cand); ccode = [raw[r]['code'] for r in cid]
    out = dict(cls=c, rows=cid, rule_hit=[cand[r] for r in cid], arms={})
    for arm, rr in arms.items():
        S = []
        for sd in SEEDS:
            log = []; S.append(E2.unixcoder(rr, ccode, log, seed=sd)); print(c, arm, sd, log[-1], flush=True)
        out['arms'][arm] = dict(n=len(rr), pos=sum(t[1] for t in rr), mean=np.mean(S, axis=0).tolist(), seeds=[list(map(float, s)) for s in S])
    with gzip.open(os.path.join(HERE, 'out', 'ens_v6_%s.json.gz' % c), 'wt') as fo: json.dump(out, fo)
    print(c, 'candidates', len(cid), {k: (v['n'], v['pos']) for k, v in out['arms'].items()})


def build():
    raw, feats, gold, X, U2R, R2F, T = M.load('v10_pc15')
    rng = random.Random(20261216); items, man = [], {}
    K480 = os.path.join(D, '../agent_gold_v1_480')
    k4 = {l.split('\t')[0]: l.split('\t') for l in open(os.path.join(K480, 'KEY_local_do_not_share.tsv')).read().split('\n')[1:] if l}
    a4 = [{l.split('\t')[0]: (l.split('\t') + [''])[1].strip().upper() for l in open(os.path.join(K480, 'answers_rater%d.tsv' % i)).read().split('\n')[1:] if l} for i in (1, 2)]
    for c in CLASSES:
        E = json.load(gzip.open(os.path.join(HERE, 'out', 'ens_v6_%s.json.gz' % c), 'rt'))
        sc = dict(zip(E['rows'], E['arms'][MODEL_ARM.get(c, 'primary')]['mean'])); hit = dict(zip(E['rows'], E['rule_hit']))

        def take(pool, n, key=None):
            pool = sorted(pool, key=key) if key else sorted(pool)
            if not key: rng.shuffle(pool)
            fam, got = collections.Counter(), []
            for r in pool:
                if fam[raw[r]['family']] >= 3: continue
                fam[raw[r]['family']] += 1; got.append(r)
                if len(got) == n: break
            return got
        all_ = set(E['rows'])
        s1 = take(all_, 40, key=lambda r: -sc[r]); rest = all_ - set(s1)
        h = {r for r in rest if hit[r]}; s2 = take(h, 40); rest -= set(s2)
        s3 = take(rest, 60)
        # inverse-probability weights: S1 is deterministic (weight 1); S2 / S3 = pool size / sample size
        w = {'S1_model_top': 1.0, 'S2_rule_hit': len(h) / max(1, len(s2)), 'S3_random': len(rest) / max(1, len(s3))}
        for s, L in (('S1_model_top', s1), ('S2_rule_hit', s2), ('S3_random', s3)):
            items += [dict(row=r, cls=c, stratum=s, weight=w[s]) for r in L]
        qc = [(k[1], a4[0][it]) for it, k in sorted(k4.items()) if k[2] == c and k[4] == 'dev' and a4[0].get(it) == a4[1].get(it)
              and a4[0].get(it) in ('VULN', 'SAFE') and k[1] in raw and len(raw[k[1]].get('code') or '') <= 6000]
        rng.shuffle(qc)
        items += [dict(row=r, cls=c, stratum='qc_' + lab, weight=0.0) for r, lab in qc[:15]]
        man[c] = dict(pool=len(all_), S1=len(s1), S2=len(s2), S2_pool=len(h), S3=len(s3), S3_pool=len(rest), qc=min(15, len(qc)), weights=w)
    rng.shuffle(items)
    for i, it in enumerate(items, 1): it['item'] = 'H%04d' % i
    shutil.rmtree(KIT, ignore_errors=True); os.makedirs(KIT)
    shutil.copy(os.path.join(D, 'pick_by_class/human_gold_v1/DEFINITIONS.md'), os.path.join(KIT, 'DEFINITIONS.md'))   # the 480/714 text
    for c in CLASSES: assert ('## %s\n' % c) in open(os.path.join(KIT, 'DEFINITIONS.md')).read()

    def pragma(r):
        m = re.search(r'pragma\s+solidity[^;]*;', T.get(R2F.get(r), '') or '')
        return m.group(0) if m else '(no pragma line in the file)'
    for rater, s in (('rater1', 1), ('rater2', 2)):
        order = sorted(items, key=lambda it: hashlib.md5(('%d%s' % (s, it['item'])).encode()).hexdigest())
        open(os.path.join(KIT, 'items_%s.md' % rater), 'w').write('# Gold kit — %s\nRead DEFINITIONS.md first. Judge each function only for the class named in its header.\n\n' % rater +
                                                                '\n'.join('## %s · class under question: %s · file pragma: %s\n```solidity\n%s\n```\n' % (it['item'], it['cls'], pragma(it['row']), V.hide(raw[it['row']]['code'])) for it in order))
        open(os.path.join(KIT, 'answers_%s.tsv' % rater), 'w').write('item\tverdict(VULN/SAFE/UNSURE)\tconfidence(high/medium/low)\tnote\n' + ''.join('%s\t\t\t\n' % it['item'] for it in order))
    with open(os.path.join(KIT, 'KEY_local_do_not_share.tsv'), 'w') as fo:
        fo.write('item\trow_id\tclass\tstratum\tsplit\tfamily\tweight\n')
        for it in items: fo.write('%s\t%s\t%s\t%s\t%s\t%s\t%.4f\n' % (it['item'], it['row'], it['cls'], it['stratum'], feats[it['row']]['split'], raw[it['row']]['family'], it['weight']))
    json.dump(dict(seed=20261216, n=len(items), classes=man), open(os.path.join(KIT, 'MANIFEST.json'), 'w'), indent=1)
    print(json.dumps(man, indent=1))


if __name__ == '__main__':
    ap = argparse.ArgumentParser(); ap.add_argument('--train'); ap.add_argument('--build', action='store_true'); a = ap.parse_args()
    build() if a.build else train(a.train)

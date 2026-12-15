"""retrain_v7.py (2026-12-16) - PREREG_agent_labels_v1 A18: arms S / S+D / D (4-seed UniXcoder ensembles) for UnusedReturn and TOD.

--enumerate: list the D2 EVAL-RESERVE functions (A14 split; protected-set AND trainset_v1 hits dropped - reserve is evaluation use)
             with contract name, callers and same-contract helper bodies -> out/v7/reserve_fns.jsonl.gz.
--train CLS: train the three arms (A11 definitions; eval-kit families and QC removed), score the E2 gold (A6 kits) and every reserve
             function; writes out/v7/arms_<cls>.json.gz (E2 AP per arm/seed/era stratum, reserve mean scores per arm).
  python3 -I pick_by_class/agent_labels_v1/retrain_v7.py --enumerate
  HF_HOME=/home/deployer/.cache/huggingface python3 -I pick_by_class/agent_labels_v1/retrain_v7.py --train UnusedReturn
"""
import os, sys, re, json, gzip, glob, hashlib, argparse, collections
HERE = os.path.dirname(os.path.abspath(__file__)); D = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset'
for p in (D + '/pick_by_class/mutation_v1', HERE, D + '/pick_by_class/formal_check_mutation_v2'): sys.path.insert(0, p)
_argv = sys.argv; sys.argv = [sys.argv[0]]
import check_external_pool as C
sys.argv = _argv
import mutate_v1 as M
import build_pool_w3 as W3

OUT = os.path.join(HERE, 'out', 'v7')
SEEDS = (20261215, 1, 2, 3)
EVAL_KITS = ['../agent_gold_v1_480', '../agent_gold_v1_714', '../agent_gold_v2_66'] + ['pick_by_class/human_gold_v%d' % i for i in range(1, 7)]


def helpers(src, f, fs):
    body = M.strip_comments(C.BP.func_text(src, f)); out = []
    for g in fs:
        if g is f or g.get('kind') != 'function': continue
        if re.search(r'\b' + re.escape(g['name']) + r'\s*\(', body): out.append(C.BP.func_text(src, g)[:1500])
        if len(out) == 2: break
    return out


def enumerate_reserve():
    os.makedirs(OUT, exist_ok=True)
    drop = collections.defaultdict(set)
    for l in open(W3.HITS).read().split('\n')[1:]:
        f = l.split('\t')
        if len(f) >= 5: drop[(f[0], f[1])].add(f[2])                 # any hit (protected or trainset) is out of evaluation use
    n = 0
    with gzip.open(os.path.join(OUT, 'reserve_fns.jsonl.gz'), 'wt') as fo:
        for p in sorted(glob.glob(W3.ROOT + '/**/*', recursive=True)):
            if not (os.path.isfile(p) and (p.endswith('.sol') or p.endswith('contract.json'))): continue
            key = os.path.relpath(os.path.dirname(p), W3.ROOT)
            if key == W3.SEAL_KEY or int(hashlib.sha256((key + str(W3.SEED)).encode()).hexdigest(), 16) % 10 < 6: continue
            for si, src in enumerate(C.sources_of(p)):
                fid = os.path.basename(p) + '#%d' % si; fs = C.BP.functions(src)
                m = re.search(r'pragma\s+solidity[^;]*;', src); prag = m.group(0) if m else '(no pragma line in the file)'
                for f in fs:
                    if f.get('kind') != 'function' or f['name'] in drop.get((key, fid), ()): continue
                    code = C.BP.func_text(src, f)
                    if '{' not in code or len(code) > 6000: continue
                    cn, callers = W3.ctx_of(src, f, fs)
                    if not cn or cn[0] != 'contract': continue
                    hd = M.strip_comments(code); hd = hd[:hd.find('{')]
                    pub = bool(re.search(r'\b(public|external)\b', hd)) and not re.search(r'\b(view|pure|constant)\b', hd)
                    fo.write(json.dumps(dict(key=key, sid=key + '|' + fid, name=f['name'], ls=f['ls'], le=f['le'], code=code, contract=cn[1],
                                             callers=callers, helpers=helpers(src, f, fs), pragma=prag, pub=pub)) + '\n'); n += 1
    print('reserve functions', n)


def labels(path, poolp):
    code = {o['item']: o['code'] for o in map(json.loads, gzip.open(poolp, 'rt'))}
    return [dict(x, code=code[x['item']]) for x in map(json.loads, gzip.open(path, 'rt')) if x['label']]


def train(c):
    import numpy as np
    from sklearn.metrics import average_precision_score
    import train_eval_v2 as E2
    import train_agent_v1 as TA
    raw, feats, gold, X, U2R, R2F, T = M.load('v10_pc15')
    evalrows = set()
    for k in EVAL_KITS:
        p = os.path.join(D, k, 'KEY_local_do_not_share.tsv')
        if os.path.exists(p): evalrows |= {l.split('\t')[1] for l in open(p).read().split('\n')[1:] if l}
    efam = {raw[r]['family'] for r in evalrows if r in raw}
    O = os.path.join(HERE, 'out')
    w12 = labels(os.path.join(O, 'labels_agent_v1.jsonl.gz'), os.path.join(O, 'pool_items.jsonl.gz'))
    if os.path.exists(os.path.join(O, 'wave2', 'labels_agent_v1.jsonl.gz')):
        w12 += labels(os.path.join(O, 'wave2', 'labels_agent_v1.jsonl.gz'), os.path.join(O, 'wave2', 'pool_items_w2.jsonl.gz'))
    w3 = labels(os.path.join(O, 'wave3', 'labels_agent_v1.jsonl.gz'), os.path.join(O, 'wave3', 'pool_items_w3.jsonl.gz'))
    ok_sub = {c, 'TOD_APPROVE'} if c == 'TOD' else {c}                 # A11
    keep = lambda L: [x for x in L if x['cls'] == c and x['sublabel'] in ok_sub and x['family'] not in efam and x['row'] not in evalrows
                      and not x['stratum'].startswith('qc_')]
    S, Dd = keep(w12), keep(w3)
    rows = lambda L: [(x['code'], int(x['label'] == 'VULN'), x['family']) for x in L]
    arms = {'S': rows(S), 'S+D': rows(S + Dd), 'D': rows(Dd)}
    G, _ = TA.eval_gold(c, raw); gid = sorted(G); gy = np.array([int(G[r]) for r in gid]); gcode = [raw[r]['code'] for r in gid]

    def old(r):
        v = M.pick_solc(T.get(R2F.get(r), '') or '')
        return bool(v) and M._vt(v) < (0, 8, 0)
    era = np.array([float(old(r)) for r in gid])
    res = [json.loads(l) for l in gzip.open(os.path.join(OUT, 'reserve_fns.jsonl.gz'), 'rt')]
    rcode = [x['code'] for x in res]
    out = dict(cls=c, gold_n=len(gid), gold_pos=int(gy.sum()), reserve_n=len(res), arms={})
    for arm, rr in arms.items():
        A = dict(n=len(rr), pos=sum(t[1] for t in rr), seeds={}); gs, rs = [], []
        if A['pos'] < 5: out['arms'][arm] = dict(A, note='too few positives'); continue
        for sd in SEEDS:
            log = []; s = E2.unixcoder(rr, gcode + rcode, log, seed=sd); g, r = s[:len(gid)], s[len(gid):]; gs.append(g); rs.append(r)
            A['seeds'][sd] = dict(AP=round(average_precision_score(gy, g), 3), loss=log[-1]); print(c, arm, sd, A['seeds'][sd], flush=True)
        gm = np.mean(gs, axis=0); A['E2_ensemble_AP'] = round(average_precision_score(gy, gm), 3)
        A['E2_era_AP'] = {nm: round(average_precision_score(gy[m], gm[m]), 3) for nm, m in (('old', era == 1), ('new', era == 0)) if 0 < gy[m].sum() < m.sum()}
        A['gold_scores'] = list(map(float, gm)); A['reserve_scores'] = list(map(float, np.mean(rs, axis=0)))
        out['arms'][arm] = A
    with gzip.open(os.path.join(OUT, 'arms_%s.json.gz' % c), 'wt') as fo: json.dump(dict(out, gold_ids=gid), fo)
    print(json.dumps({k: ({a: {kk: vv for kk, vv in v.items() if kk not in ('gold_scores', 'reserve_scores')} for a, v in out['arms'].items()} if k == 'arms' else v) for k, v in out.items()}, indent=1))


if __name__ == '__main__':
    ap = argparse.ArgumentParser(); ap.add_argument('--enumerate', action='store_true'); ap.add_argument('--train'); a = ap.parse_args()
    enumerate_reserve() if a.enumerate else train(a.train)

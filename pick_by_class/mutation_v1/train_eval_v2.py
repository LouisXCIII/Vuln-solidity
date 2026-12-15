"""train_eval_v2.py (2026-12-15) - PREREG_mutation_v2 §3: UniXcoder-base fine-tune (primary) + TF-IDF/LR (secondary) per arm,
scored once on natural agent gold with v1's comparators (RULE-ANY, RULE-LABEL, DIFF-ONLY) and paired bootstrap.

UniXcoder: function code, comments stripped, <= 512 tokens (head 384 + tail 128), CLS -> linear, 4 epochs, lr 2e-5, batch 16, AdamW,
BCE with pos_weight = #neg/#pos, seed 20261215, fp16 autocast, one GPU job. Weights: local HF cache (HF_HUB_OFFLINE=1).
  HF_HOME=/home/deployer/.cache/huggingface python3 -I pick_by_class/mutation_v1/train_eval_v2.py --cls UnusedReturn --arms M,N,M+N
"""
import os, sys, json, gzip, random, argparse, collections
os.environ.setdefault('HF_HUB_OFFLINE', '1')
import numpy as np, torch
from sklearn.metrics import average_precision_score
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import mutate_v1 as M
import train_eval_v1 as E
import mutate_v2 as M2

SEED = 20261215


def encode(tok, code):
    ids = tok(M.strip_comments(code), add_special_tokens=True)['input_ids']
    return ids if len(ids) <= 512 else ids[:384] + ids[-128:]


def unixcoder(train, test_codes, log, seed=SEED):
    from transformers import AutoTokenizer, AutoModel
    torch.manual_seed(seed); random.seed(seed); np.random.seed(seed)
    tok = AutoTokenizer.from_pretrained('microsoft/unixcoder-base'); enc = AutoModel.from_pretrained('microsoft/unixcoder-base').cuda()
    head = torch.nn.Linear(768, 1).cuda()
    X = [encode(tok, c) for c, _, _ in train]; Y = np.array([y for _, y, _ in train], dtype=np.float32)
    pw = torch.tensor([(len(Y) - Y.sum()) / max(1.0, Y.sum())]).cuda()
    opt = torch.optim.AdamW(list(enc.parameters()) + list(head.parameters()), lr=2e-5)
    scaler = torch.cuda.amp.GradScaler(); pad = tok.pad_token_id

    def batch(seqs, idx):
        L = max(len(seqs[i]) for i in idx); ids = torch.full((len(idx), L), pad); am = torch.zeros((len(idx), L), dtype=torch.long)
        for k, i in enumerate(idx): ids[k, :len(seqs[i])] = torch.tensor(seqs[i]); am[k, :len(seqs[i])] = 1
        return ids.cuda(), am.cuda()
    rng = np.random.default_rng(seed)
    for ep in range(4):
        enc.train(); order = rng.permutation(len(X)); tot = 0.0
        for s in range(0, len(order), 16):
            idx = order[s:s + 16]; ids, am = batch(X, idx)
            with torch.autocast('cuda', dtype=torch.float16):
                logit = head(enc(input_ids=ids, attention_mask=am).last_hidden_state[:, 0]).squeeze(-1)
            loss = torch.nn.functional.binary_cross_entropy_with_logits(logit.float(), torch.tensor(Y[idx]).cuda(), pos_weight=pw)
            opt.zero_grad(); scaler.scale(loss).backward(); scaler.step(opt); scaler.update(); tot += loss.item() * len(idx)
        log.append('epoch %d loss %.4f' % (ep, tot / len(X)))
    enc.eval(); TT = [encode(tok, c) for c in test_codes]; out = []
    with torch.no_grad():
        for s in range(0, len(TT), 32):
            ids, am = batch(TT, list(range(s, min(s + 32, len(TT)))))
            with torch.autocast('cuda', dtype=torch.float16):
                out += torch.sigmoid(head(enc(input_ids=ids, attention_mask=am).last_hidden_state[:, 0]).squeeze(-1).float()).tolist()
    del enc, head, opt; torch.cuda.empty_cache()
    return out


def main():
    ap = argparse.ArgumentParser(); ap.add_argument('--cls', default='UnusedReturn'); ap.add_argument('--arms', default='M,N,M+N'); a = ap.parse_args(); c = a.cls
    raw, feats, gold, X, U2R, R2F, T = M.load('v10_pc15'); cmap = M.TL.rule_class_map('v10_pc15')
    G, kit_of = E.gold_items(c); G = {r: y for r, y in G.items() if r in raw and raw[r].get('code')}; gfam = {raw[r]['family'] for r in G}
    mut = [x for x in map(json.loads, gzip.open(os.path.join(HERE, 'out', 'mutants_v2.jsonl.gz'), 'rt')) if x['cls'] == c]
    mut = [x for x in mut if M2.wsnorm(x['code']) not in {M2.wsnorm(raw[r]['code']) for cc in ('UnusedReturn', 'IntegerOU', 'Reentrancy', 'Timestamp', 'TOD') for r in E.gold_items(cc)[0] if r in raw}]   # 2026-12-15: drop mutants byte-identical to an eval-gold item
    hosts = {x['host'] for x in mut}; rng = random.Random(SEED)
    ol = sorted(rid for rid, r in raw.items() if r['cls'] == 'OtherLogic' and rid not in gold and rid not in hosts and r.get('code')
                and feats.get(rid) and feats[rid]['ok'] and not any(cmap.get(x) == c for x in feats[rid]['feats']))
    rng.shuffle(ol); ol = ol[:5 * max(1, len(mut))]
    natpos = [o['id'] for o in map(json.loads, gzip.open(os.path.join(M.D, 'pick_by_class/unified_v1/out/positives_v2/labels_v2.jsonl.gz'), 'rt'))
              if o['cls'] == c and o['y'] == 1 and not o['in_gold'] and o['id'] not in gold and o['id'] in raw and raw[o['id']].get('code')]
    negfix = [rid for rid, r in raw.items() if M.FE.NORM.get(r['cls'], r['cls']) == c and r['role'] in ('neg_after_fix', 'neg_verified')
              and rid not in gold and r.get('code')] if c == 'IntegerOU' else []
    row = lambda rid, y: (raw[rid]['code'], y, raw[rid]['family'])
    arms = {'M': [(x['code'], 1, x['family']) for x in mut] + [(x['host_code'], 0, x['family']) for x in mut] + [row(r, 0) for r in ol + negfix]}
    if c == 'UnusedReturn':
        arms['N'] = [row(r, 1) for r in natpos] + [row(r, 0) for r in ol]; arms['M+N'] = arms['M'] + [row(r, 1) for r in natpos]
    arms = {k: v for k, v in arms.items() if k in a.arms.split(',')}
    gid = sorted(G); gy = np.array([int(G[r]) for r in gid]); gcode = [raw[r]['code'] for r in gid]
    scores = {'RULE-ANY': [float(any(x.startswith('R:') and cmap.get(x) == c for x in feats[r]['feats'])) if r in feats else 0.0 for r in gid],
              'DIFF-ONLY': [float(E.diff_only(raw[r]['code'], c)) for r in gid]}
    if c == 'UnusedReturn': scores['RULE-LABEL'] = [float('R:RET_V11_USER_TOKEN' in feats[r]['feats']) if r in feats else 0.0 for r in gid]
    comps = list(scores); info = {}; primary = []
    for variant in ('primary', 'no_gold_families'):
        for k, rows in arms.items():
            rr = [t for t in rows if variant == 'primary' or t[2] not in gfam]
            if sum(t[1] for t in rr) < 5: info['%s/%s' % (variant, k)] = 'too few positives'; continue
            log = []; name = '%s/%s/unixcoder' % (variant, k)
            scores[name] = unixcoder(rr, gcode, log); info[name] = dict(n=len(rr), pos=sum(t[1] for t in rr), log=log)
            if variant == 'primary': primary.append(name)
            pred, inf = E.fit([t[0] for t in rr], np.array([t[1] for t in rr]), [t[2] for t in rr])
            scores['%s/%s/tfidf' % (variant, k)] = list(pred(gcode)); info['%s/%s/tfidf' % (variant, k)] = inf
            print(name, log[-1], 'AP', round(average_precision_score(gy, scores[name]), 3), flush=True)
    R = dict(cls=c, gold_n=len(gid), gold_pos=int(gy.sum()), gold_by_kit=collections.Counter(kit_of[r] for r in gid), mutants=len(mut),
             mutants_by_src=collections.Counter(x['src'] for x in mut), natural_pos=len(natpos), ol_neg=len(ol), train=info,
             AP={k: round(average_precision_score(gy, v), 3) for k, v in scores.items()})
    boots = E.ap_boot(gy, scores, np.random.default_rng(SEED)); R['decision'] = {}
    for k in scores:
        if k in comps: continue
        d = np.array([b[k] - max(b[x] for x in comps) for b in boots])
        R['decision'][k] = dict(diff=round(float(np.mean(d)), 3), lb95=round(float(np.percentile(d, 2.5)), 3), ub95=round(float(np.percentile(d, 97.5)), 3),
                                verdict=('POSITIVE' if np.percentile(d, 2.5) > 0 else 'NEGATIVE') + ('' if k in primary else ' (not decision-bearing)'))
    json.dump(R, open(os.path.join(HERE, 'out', 'eval_v2_%s.json' % c), 'w'), indent=1, default=int); print(json.dumps(R, indent=1, default=int))


if __name__ == '__main__':
    main()

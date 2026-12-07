"""train_cview.py - arm C-view (user's design): ONE sequence per contract = u1/cview_v1 contract view (whole contract minus unrelated code,
<VULN_START>/<VULN_END> on analyzer anchor lines), v9 ids, QAQ^T GraphBilinear encoder initialised from the MLM-pretrained base (P1 init),
max_len configurable (RoPE re-built for the longer length; no learned positional table). Heads: 7 classes + ANY.
Labels contract-level, partial (masked where unknown). U1 before/after contracts train ANY + pair rank loss.
Folds = the same family hash as train_slice.py (trainset family 'u10:ts:<group>', U1 family). Selection on mean per-class AUC over classes with
>=30 fold positives; patience 3. Per epoch: per-class contract AUC, era-only AUC, ge08 strata, vulnerable-blocked / clean-passed at the
contract threshold that blocks 95% of fold positives, U1 pair accuracy. Writes rows_ep*.json (per contract scores)."""
import os, sys, json, gzip, time, random, hashlib, argparse, collections, types, numpy as np
D = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset'; os.chdir(D); sys.path.insert(0, D)
import v11_repro as V
import torch, torch.nn as nn, torch.nn.functional as F
from model_graph_bilinear import GraphBilinearVulnModel
from sklearn.metrics import roc_auc_score
ap = argparse.ArgumentParser()
ap.add_argument('--fold', type=int, default=0); ap.add_argument('--maxlen', type=int, default=2048); ap.add_argument('--epochs', type=int, default=20)
ap.add_argument('--patience', type=int, default=3); ap.add_argument('--lr', type=float, default=5e-5); ap.add_argument('--accum', type=int, default=8)
ap.add_argument('--w-pair', type=float, default=1.0); ap.add_argument('--init', default='u1/pretrain_v1/mlm_ep1.pt'); ap.add_argument('--seed', type=int, default=0)
ap.add_argument('--data', default='v2', choices=['v1', 'v2']); ap.add_argument('--limit', type=int, default=0); ap.add_argument('--out', required=True); a = ap.parse_args()
os.makedirs(a.out, exist_ok=True); random.seed(a.seed); torch.manual_seed(a.seed)
CLS = ['IntegerOU', 'Timestamp', 'TOD', 'UnusedReturn', 'DoS', 'AccessControl', 'Reentrancy']; K = len(CLS); ANY = K; HEADS = CLS + ['ANY']
fold_of = lambda fam: int(hashlib.md5(fam.encode()).hexdigest(), 16) % 5
def truncate(ids, atok=None):
    """keep everything if it fits; else keep the tokens nearest to the anchor positions (atok = token index of each anchor line start in ids;
    v1 data: marker id 29), in original order; no anchors -> head."""
    if len(ids) <= a.maxlen: return ids
    body = ids[1:-1]; B = a.maxlen - 2
    anc = [p - 1 for p in (atok or []) if 1 <= p <= len(body)] or [i for i, t in enumerate(body) if t == 29]
    if not anc: return [ids[0]] + body[:B] + [ids[-1]]
    d = np.full(len(body), 10 ** 9)
    for p in anc: d = np.minimum(d, np.abs(np.arange(len(body)) - p))
    keep = sorted(np.argsort(d, kind='stable')[:B]); return [ids[0]] + [body[i] for i in keep] + [ids[-1]]
C = []
SUF = '' if a.data == 'v1' else '_v2'   # v2 = structure-preserving .sol view, no inline markers (build_cview_v2.py)
for l in gzip.open('u1/cview_v1/trainset_cview%s.jsonl.gz' % SUF, 'rt'):
    r = json.loads(l); C.append(dict(key='ts:' + r['file_sha'], fam='u10:ts:' + str(r['group']), src='trainset', y=r['y'], ge08=r['ge08'], text=r['text'], pair=None, atok=r.get('anchor_tok')))
for l in gzip.open('u1/cview_v1/u1_cview%s.jsonl.gz' % SUF, 'rt'):
    r = json.loads(l)
    if r['split'] != 'train': continue
    C.append(dict(key='u1:%s|%s' % (r['pair_key'], r['side']), fam=r['family'], src='u1', y=r['y'], ge08=None, text=r['text'], pair=r['pair_key'], side=r['side'], atok=r.get('anchor_tok')))
if a.limit: random.shuffle(C); C = C[:a.limit]
for c in C:
    ids = V.encode(c['text']); c['n_tok'] = len(ids); c['ids'] = truncate(ids, c.get('atok')); c['trunc'] = len(ids) > a.maxlen
    c['t'] = [(HEADS.index(h), float(v)) for h, v in c['y'].items() if h in HEADS and v is not None]
TR = [c for c in C if fold_of(c['fam']) != a.fold]; EV = [c for c in C if fold_of(c['fam']) == a.fold]
PAIRS = collections.defaultdict(dict)
for c in TR:
    if c['pair']: PAIRS[c['pair']][c['side']] = c
PAIRS = [p for p in PAIRS.values() if len(p) == 2]
print('contracts train %d eval %d | u1 train pairs %d | truncated %.1f%% at maxlen %d' % (len(TR), len(EV), len(PAIRS), 100 * np.mean([c['trunc'] for c in C]), a.maxlen), flush=True)
dev = 'cuda' if torch.cuda.is_available() else 'cpu'
cfg = types.SimpleNamespace(vocab_size=4566, embedding_dim=256, num_bilinear_heads=3, num_attn_sub_heads=2, num_layers=4, max_length=a.maxlen,
    dropout=0.2, fft_gate_init_bias=-2.0, rope_base=10000.0, rope_scaling=None, special_tokens={'<pad>': 0, '<unk>': 1, '<sos>': 2, '<eos>': 3, '<mask>': 4},
    aux_projection_dim=0, num_classes=10, num_aux_features=2, anchor_token_id=29, end_token_id=30, selected_aux_names=['a0', 'a1'], gb_anchor_input=False,
    m2_two_tier_groups=0, gb_use_fft=False, gb_sdpa=True, gb_mask_token_ids=[4547, 4548, 4549, 4550, 4551, 4552, 4553], gb_pool='mean+marker')
base = GraphBilinearVulnModel(cfg); sd = {k.replace('_orig_mod.', ''): v for k, v in torch.load(a.init, map_location='cpu', weights_only=False)['state_dict'].items()}
own = base.state_dict(); drop = [k for k, v in sd.items() if k in own and own[k].shape != v.shape]
print('init', a.init, '| dropped (shape differs, length-dependent buffers):', drop[:6], len(drop), '|', base.load_state_dict({k: v for k, v in sd.items() if k not in drop}, strict=False), flush=True)
class M(nn.Module):
    def __init__(s): super().__init__(); s.base = base; s.head = nn.Linear(256, K + 1)
    def forward(s, ids):
        x = torch.tensor([ids], device=dev); h, km = s.base.encode(x); return s.head(s.base.readout(h, x, km))[0]
m = M().to(dev); opt = torch.optim.AdamW(m.parameters(), lr=a.lr, weight_decay=1e-4)
def logits(c):
    with torch.autocast('cuda', dtype=torch.bfloat16, enabled=dev == 'cuda'): return m(c['ids']).float()
@torch.no_grad()
def evaluate():
    m.eval(); S = {c['key']: logits(c).cpu().numpy().tolist() for c in EV}; m.train(); res = {}
    for h, name in enumerate(HEADS):
        P = [S[c['key']][h] for c in EV if c['src'] == 'trainset' and c['y'].get(name) == 1]; N = [S[c['key']][h] for c in EV if c['src'] == 'trainset' and c['y'].get(name) == 0]
        r = dict(n_pos=len(P), n_neg=len(N))
        if len(P) >= 3 and len(N) >= 3:
            t = float(np.quantile(P, 0.05)); r.update(auc=float(roc_auc_score([1] * len(P) + [0] * len(N), P + N)), thr95=t, vuln_blocked=float(np.mean(np.array(P) >= t)), clean_passed=float(np.mean(np.array(N) < t)))
            E = [c for c in EV if c['src'] == 'trainset' and c['y'].get(name) in (0, 1) and c['ge08'] is not None]
            ye = [c['y'][name] for c in E]
            if 0 < sum(ye) < len(ye): r['era_only_auc'] = float(roc_auc_score(ye, [0.0 if c['ge08'] else 1.0 for c in E]))
            for gv in (True, False):
                Eg = [c for c in E if c['ge08'] is gv]; yg = [c['y'][name] for c in Eg]
                r['ge08_%s' % gv] = dict(n_pos=sum(yg), n_neg=len(yg) - sum(yg), auc=float(roc_auc_score(yg, [S[c['key']][h] for c in Eg])) if 2 < sum(yg) < len(yg) - 2 else None)
        res[name] = r
    pr = collections.defaultdict(dict)
    for c in EV:
        if c['pair']: pr[c['pair']][c['side']] = S[c['key']][ANY]
    acc = [1.0 if p['before'] > p['after'] else 0.5 if p['before'] == p['after'] else 0.0 for p in pr.values() if len(p) == 2]
    res['u1_pairs'] = dict(n=len(acc), before_gt_after=float(np.mean(acc)) if acc else None)
    res['truncated_eval'] = float(np.mean([c['trunc'] for c in EV]))
    return res, S
best, bad, hist, t0 = -1.0, 0, [], time.time()
for ep in range(a.epochs):
    items = [('c', c) for c in TR if c['t'] and not c['pair']] + [('p', p) for p in PAIRS]; random.shuffle(items); tot = n = 0; opt.zero_grad(set_to_none=True)
    for kind, it in items:
        if kind == 'c':
            lg = logits(it); idx = torch.tensor([h for h, _ in it['t']], device=dev); tg = torch.tensor([v for _, v in it['t']], device=dev)
            loss = F.binary_cross_entropy_with_logits(lg[idx], tg)
        else:
            lb, la = logits(it['before']), logits(it['after'])
            loss = F.binary_cross_entropy_with_logits(lb[ANY], torch.tensor(1.0, device=dev)) + F.binary_cross_entropy_with_logits(la[ANY], torch.tensor(0.0, device=dev)) + a.w_pair * F.softplus(la[ANY] - lb[ANY])
        (loss / a.accum).backward(); tot += loss.item(); n += 1
        if n % a.accum == 0: torch.nn.utils.clip_grad_norm_(m.parameters(), 1.0); opt.step(); opt.zero_grad(set_to_none=True)
        if n % 500 == 0: print('ep', ep, 'items', n, 'loss %.4f' % (tot / n), '%.1f min' % ((time.time() - t0) / 60), flush=True)
    ev, S = evaluate(); sel = [v['auc'] for k, v in ev.items() if k in CLS and v.get('auc') is not None and v['n_pos'] >= 30]
    ev['macro_auc'] = float(np.mean(sel)) if sel else 0.0; hist.append(dict(ep=ep, loss=tot / max(n, 1), eval=ev)); print('EPOCH', json.dumps(hist[-1]), flush=True)
    json.dump(S, open('%s/rows_ep%d.json' % (a.out, ep), 'w'))
    if ev['macro_auc'] > best: best, bad = ev['macro_auc'], 0; torch.save(dict(state_dict=m.state_dict(), heads=HEADS, args=vars(a), ep=ep), a.out + '/best.pt')
    else: bad += 1
    json.dump(dict(args=vars(a), history=hist, best_macro_auc=best, minutes=(time.time() - t0) / 60), open(a.out + '/metrics.json', 'w'), indent=1)
    print('macro_auc %.4f best %.4f bad %d' % (ev['macro_auc'], best, bad), flush=True)
    if a.patience and bad >= a.patience: print('EARLY STOP at ep', ep, flush=True); break
print('DONE', a.out)

"""pretrain_mlm.py - arm P1: masked-token LM on the unlabeled BCCC v3 corpus (u1/pretrain_v1/corpus.jsonl.gz, labels never read), starting
from v12B; writes an INIT-compatible checkpoint (state_dict of the GraphBilinear base) for train_slice.py (env INIT_CKPT).
--stage tok: v9 token ids (v11 recipe) -> tok_v9.npz (CPU).  --stage train: MLM 15% (80% <mask>=4 / 10% random / 10% keep), ids <31 never masked;
output head tied to the token embedding."""
import os, sys, json, gzip, time, random, argparse, numpy as np
D = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset'; os.chdir(D); sys.path.insert(0, D)
ap = argparse.ArgumentParser(); ap.add_argument('--stage', choices=['tok', 'train'], required=True); ap.add_argument('--epochs', type=int, default=2)
ap.add_argument('--bs', type=int, default=32); ap.add_argument('--lr', type=float, default=1e-4); ap.add_argument('--maxlen', type=int, default=512); a = ap.parse_args()
P = 'u1/pretrain_v1'; INIT = 'cloud_train/kaggle_results/v12B_v5/runs_v12B/best_graph_seed0.pt'
if a.stage == 'tok':
    import v11_repro as V; seqs = []; t0 = time.time()
    for i, l in enumerate(gzip.open(P + '/corpus.jsonl.gz', 'rt')):
        s = V.encode(json.loads(l)['slice_text'])
        if len(s) > a.maxlen: s = [s[0]] + s[1:a.maxlen - 1] + [s[-1]]
        seqs.append(np.array(s, np.int16))
        if i % 50000 == 0: print(i, '%.1f min' % ((time.time() - t0) / 60), flush=True)
    lens = np.array([len(s) for s in seqs]); np.savez(P + '/tok_v9.npz', flat=np.concatenate(seqs), off=np.concatenate([[0], np.cumsum(lens)]))
    print('done', len(seqs), 'tokens', int(lens.sum()), 'mean len %.0f' % lens.mean()); sys.exit()
import torch, torch.nn as nn, torch.nn.functional as F
from compare_v12_ablation import model as load_v12
dev = 'cuda'; z = np.load(P + '/tok_v9.npz'); flat, off = z['flat'], z['off']; N = len(off) - 1
base, _ = load_v12(INIT); base = base.to(dev).train(); V_ = base.token_embedding.num_embeddings
bias = nn.Parameter(torch.zeros(V_, device=dev)); opt = torch.optim.AdamW(list(base.parameters()) + [bias], lr=a.lr, weight_decay=1e-4)
rng = np.random.default_rng(0); t0 = time.time(); log = []
for ep in range(a.epochs):
    order = rng.permutation(N); tot = n = 0
    for b0 in range(0, N, a.bs):
        idx = order[b0:b0 + a.bs]; L = max(off[i + 1] - off[i] for i in idx); x = torch.zeros(len(idx), L, dtype=torch.long)
        for j, i in enumerate(idx): x[j, :off[i + 1] - off[i]] = torch.from_numpy(flat[off[i]:off[i + 1]].astype(np.int64))
        cand = x >= 31; sel = cand & (torch.rand(x.shape) < 0.15)
        if not sel.any(): continue
        y = torch.where(sel, x, torch.full_like(x, -100)); r = torch.rand(x.shape); xm = x.clone()
        xm[sel & (r < 0.8)] = 4; rnd = sel & (r >= 0.8) & (r < 0.9); xm[rnd] = torch.randint(31, V_, (int(rnd.sum()),))
        xm, y = xm.to(dev), y.to(dev)
        with torch.autocast('cuda', dtype=torch.bfloat16):
            h, _ = base.encode(xm); hs = h[y != -100]
            logits = hs.float() @ base.token_embedding.weight.float().t() + bias
        loss = F.cross_entropy(logits, y[y != -100]); opt.zero_grad(set_to_none=True); loss.backward()
        torch.nn.utils.clip_grad_norm_(base.parameters(), 1.0); opt.step(); tot += loss.item(); n += 1
        if n % 500 == 0: print('ep', ep, 'step', n, 'mlm_loss %.4f' % (tot / n), '%.1f min' % ((time.time() - t0) / 60), flush=True)
    log.append(dict(ep=ep, mlm_loss=tot / max(n, 1), minutes=(time.time() - t0) / 60)); print('EPOCH', json.dumps(log[-1]), flush=True)
    torch.save(dict(state_dict=base.state_dict(), pretrain=dict(corpus=P + '/corpus.jsonl.gz', init=INIT, args=vars(a), log=log)), P + '/mlm_ep%d.pt' % ep)
print('DONE')

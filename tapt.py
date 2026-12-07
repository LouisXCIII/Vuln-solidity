"""tapt.py - Task-adaptive pretraining (TAPT) cho CHINH encoder cua Model 2 (P11, 2026-11-13).

Khong doi kien truc: dau ra an lay bang forward hook tren model.ff_norms[-1] khi goi
model(seq, aux=0), tuc dung nguyen duong forward cua VulnerabilityDetectionBilinearFFTRoPE.
Dau MLM / RTD la module RIENG, bi bo sau khi hoc truoc -> state_dict cua model giu nguyen khoa,
nap lai bang load_state_dict(strict=True).

  mode='mlm': che 15% token THUONG (khong dung <pad>/<unk>/<sos>/<eos>/<mask>/VULN_START/VULN_END),
              80% -> <mask>, 10% -> token thuong ngau nhien, 10% giu nguyen; du doan token goc
              qua dau BERT (Linear-GELU-LN) + ma tran ra BUOC voi token_embedding.
  mode='rtd': ELECTRA-lite KHONG co generator: thay 15% token thuong bang token lay theo phan bo
              unigram cua corpus; dau nhi phan doan token nao bi thay, loss tren MOI token that.
"""
import hashlib
import math
import time

import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F

SPECIAL_NAMES = ('<pad>', '<unk>', '<sos>', '<eos>', '<mask>', 'VULN_START', 'VULN_END',
                 '<VULN_START>', '<VULN_END>')


def special_ids_from_vocab(tok):
    return sorted({int(tok[n]) for n in SPECIAL_NAMES if n in tok})


def corpus_md5(X):
    return hashlib.md5(np.ascontiguousarray(X, dtype=np.int64).tobytes()).hexdigest()


class _Hidden:
    """Bat dau ra lop cuoi cua encoder (sau ff_norms[-1]) ma khong sua mo hinh."""

    def __init__(self, model):
        self.h = None
        self.hd = model.ff_norms[-1].register_forward_hook(self._hook)

    def _hook(self, mod, inp, out):
        self.h = out

    def remove(self):
        self.hd.remove()


class MLMHead(nn.Module):
    def __init__(self, emb):
        super().__init__()
        D = emb.weight.shape[1]
        self.emb = emb                      # buoc trong so voi token_embedding (khong luu)
        self.transform = nn.Sequential(nn.Linear(D, D), nn.GELU(), nn.LayerNorm(D))
        self.bias = nn.Parameter(torch.zeros(emb.weight.shape[0]))
        self.scale = 1.0 / math.sqrt(D)

    def forward(self, h):
        # nn.Embedding cua Model 2 khoi tao N(0,1) (chuan ~ sqrt(D)) -> chia sqrt(D) de logit ban dau ~ O(1)
        return (self.transform(h) @ self.emb.weight.t()) * self.scale + self.bias


def corrupt(seq, mode, eligible_ids, unigram, mask_id, p, gen):
    """seq (B,L) long cpu -> (inp, target, sel). sel = vi tri duoc chon (mlm) / bi thay (rtd)."""
    elig = torch.isin(seq, eligible_ids)
    sel = (torch.rand(seq.shape, generator=gen) < p) & elig
    inp = seq.clone()
    if mode == 'mlm':
        r = torch.rand(seq.shape, generator=gen)
        rnd = eligible_ids[torch.randint(len(eligible_ids), seq.shape, generator=gen)]
        inp = torch.where(sel & (r < 0.8), torch.full_like(seq, mask_id), inp)
        inp = torch.where(sel & (r >= 0.8) & (r < 0.9), rnd, inp)
        return inp, seq, sel
    # rtd: lay mau theo unigram; neu trung token goc thi KHONG tinh la bi thay (nhu ELECTRA)
    samp = torch.multinomial(unigram, seq.numel(), replacement=True, generator=gen).view(seq.shape)
    inp = torch.where(sel, samp, inp)
    replaced = sel & (inp != seq)
    return inp, replaced.float(), elig


def tapt_pretrain(model, X, mode, epochs, seed, device, special_ids, mask_id, n_aux,
                  batch_size=32, lr=5e-4, mask_prob=0.15, weight_decay=1e-2, log=print):
    """Hoc truoc tai cho tren X (n, L) chi so token (0 = pad). Tra dict thong ke. model doi tai cho."""
    assert mode in ('mlm', 'rtd'), mode
    X = torch.as_tensor(np.asarray(X), dtype=torch.long)
    X = X[(X != 0).any(1)]
    vocab = model.token_embedding.weight.shape[0]
    sp = torch.tensor(special_ids, dtype=torch.long)
    eligible = torch.tensor([i for i in range(vocab) if i not in set(special_ids)], dtype=torch.long)
    counts = torch.bincount(X.flatten(), minlength=vocab).float()
    counts[sp] = 0
    unigram = (counts + 1e-3 * (counts.sum() / vocab)) * torch.isin(torch.arange(vocab), eligible).float()
    unigram = unigram / unigram.sum()
    head = (MLMHead(model.token_embedding) if mode == 'mlm'
            else nn.Linear(model.token_embedding.weight.shape[1], 1)).to(device)
    params = list(model.parameters()) + [p for n, p in head.named_parameters() if not n.startswith('emb.')]
    opt = torch.optim.AdamW(params, lr=lr, weight_decay=weight_decay)
    n_b = math.ceil(len(X) / batch_size)
    total = max(1, epochs * n_b)
    warm = max(1, int(0.06 * total))
    sched = torch.optim.lr_scheduler.LambdaLR(
        opt, lambda s: (s + 1) / warm if s < warm else max(0.0, (total - s) / max(1, total - warm)))
    scaler = torch.amp.GradScaler(enabled=device.type == 'cuda')
    gen = torch.Generator().manual_seed(seed + 7919)
    hid = _Hidden(model)
    aux0 = torch.zeros(batch_size, n_aux, device=device)
    hist = []
    n_steps = 0
    model.train()
    head.train()
    try:
        for ep in range(epochs):
            t0 = time.time()
            perm = torch.randperm(len(X), generator=gen)
            tot = n = 0.0
            hit = cnt = 0
            for b in range(n_b):
                seq = X[perm[b * batch_size:(b + 1) * batch_size]]
                inp, tgt, sel = corrupt(seq, mode, eligible, unigram, mask_id, mask_prob, gen)
                if sel.sum() == 0:
                    continue
                inp, tgt, sel = inp.to(device), tgt.to(device), sel.to(device)
                with torch.autocast(device_type=device.type, dtype=torch.float16, enabled=device.type == 'cuda'):
                    model(inp, aux0[:len(inp)])
                    h = hid.h
                    out = head(h[sel] if mode == 'mlm' else h).float()
                if mode == 'mlm':
                    loss = F.cross_entropy(out, tgt[sel])
                    hit += int((out.argmax(-1) == tgt[sel]).sum())
                    cnt += int(sel.sum())
                else:
                    lo = out.squeeze(-1)
                    loss = F.binary_cross_entropy_with_logits(lo[sel], tgt[sel])
                    hit += int(((lo[sel] > 0).float() == tgt[sel]).sum())
                    cnt += int(sel.sum())
                opt.zero_grad(set_to_none=True)
                scaler.scale(loss).backward()
                scaler.unscale_(opt)
                nn.utils.clip_grad_norm_(params, 1.0)
                scaler.step(opt)
                scaler.update()
                sched.step()
                n_steps += 1
                tot += float(loss) * len(seq)
                n += len(seq)
            rec = {'epoch': ep + 1, 'loss': tot / max(n, 1), 'acc': hit / max(cnt, 1), 'sec': time.time() - t0}
            hist.append(rec)
            log(f"  [tapt {mode}] epoch {ep + 1}/{epochs} loss {rec['loss']:.4f} acc {rec['acc']:.3f} ({rec['sec']:.0f}s)")
    finally:
        hid.remove()
    # hien tuong suy bien: mlm acc ~ tan suat token pho bien nhat
    base = float(unigram.max())
    return {'mode': mode, 'n_seq': int(len(X)), 'n_tok': int((X != 0).sum()), 'corpus_md5': corpus_md5(X.numpy()),
            'epochs': epochs, 'optimizer_steps': n_steps, 'batch_size': batch_size, 'lr': lr, 'mask_prob': mask_prob, 'special_ids': list(map(int, special_ids)),
            'majority_token_rate': base, 'history': hist}

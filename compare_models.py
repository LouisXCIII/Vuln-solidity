#!/usr/bin/env python3
"""
compare_models.py - so sanh CONG BANG Model 2 (Bilinear FFT-RoPE) va AGBA (2026-11-10)
================================================================================
Cung du lieu (processed_data_dedup_groupsplit.pt), cung sieu tham so, cung
chien luoc mat can bang (WeightedRandomSampler 'sqrt' + CE label smoothing -
Option A mac dinh cua v5_22), cung seed; chi khac KIEN TRUC. Chon epoch tot
nhat theo val macro-F1, bao cao test macro-F1/accuracy; nhieu seed -> mean +- std
(tra loi nhan xet phan bien: "1 lan chay/seed, khong kiem dinh thong ke",
"bien nhieu chien luoc mat can bang khac nhau giua cac mo hinh").

Tu nhan biet du lieu DA NHAN (processed_data.pt co 'multilabel' = True, sinh
boi dedup_and_group_split.py --multilabel): sigmoid + BCEWithLogits, nguong
rieng tung lop chinh tren VAL, bao cao macro/micro-F1, subset accuracy va
top1-in-set (lop co xac suat cao nhat nam trong tap nhan dung).

CACH DUNG:
    python3 compare_models.py --data outputs/processed_data_dedup_groupsplit.pt \
        --vocab vocab_v8_952k_run.json --models baseline,agba --seeds 42,43,44 --epochs 15
"""
import argparse
import json
import math
import time
import types

import numpy as np
import torch
import torch.nn as nn
from sklearn.metrics import accuracy_score, f1_score
from torch.utils.data import DataLoader, TensorDataset, WeightedRandomSampler

from ModelAdapted_BilinearAttention_FFT_RoPE_FINAL_v5_22 import VulnerabilityDetectionBilinearFFTRoPE
from model_agba import VulnerabilityDetectionAGBA

MODELS = {"baseline": VulnerabilityDetectionBilinearFFTRoPE, "agba": VulnerabilityDetectionAGBA}


def set_seed(seed):
    np.random.seed(seed)
    torch.manual_seed(seed)
    torch.cuda.manual_seed_all(seed)


def make_config(data, anchor_id, args):
    n_aux = int(data["auxiliary"].shape[1])
    return types.SimpleNamespace(
        vocab_size=int(data["vocab_size"]), embedding_dim=256, num_bilinear_heads=3,
        num_attn_sub_heads=2, num_layers=4, max_length=int(data["max_len"]), dropout=0.2,
        fft_gate_init_bias=-2.0, rope_base=10000.0, rope_scaling=None,
        special_tokens={"<pad>": 0}, aux_projection_dim=64, num_classes=int(data["num_classes"]),
        num_aux_features=n_aux, selected_aux_names=[f"aux{i}" for i in range(n_aux)],
        anchor_token_id=anchor_id)


def loaders(data, split_idx, batch_size, seed, train):
    idx = torch.as_tensor(np.asarray(split_idx), dtype=torch.long)
    seq = torch.as_tensor(data["sequences"])[idx].long()
    aux = torch.as_tensor(data["auxiliary"])[idx].float()
    y = torch.as_tensor(data["labels"])[idx].long()
    if data.get("multilabel"):
        # target multi-hot; y (nhan chinh) chi dung cho sampler
        ds = TensorDataset(seq, aux, torch.as_tensor(data["labels_multi"])[idx].float())
    else:
        ds = TensorDataset(seq, aux, y)
    if not train:
        return DataLoader(ds, batch_size=batch_size * 2, shuffle=False)
    counts = torch.bincount(y, minlength=int(data["num_classes"])).float().clamp(min=1)
    w = (1.0 / counts.sqrt())[y]
    g = torch.Generator().manual_seed(seed)
    sampler = WeightedRandomSampler(w, num_samples=len(y), replacement=True, generator=g)
    return DataLoader(ds, batch_size=batch_size, sampler=sampler)


@torch.no_grad()
def predict(model, loader, device):
    model.eval()
    ys, outs = [], []
    for seq, aux, y in loader:
        with torch.autocast(device_type=device.type, dtype=torch.float16, enabled=device.type == "cuda"):
            logits = model(seq.to(device), aux.to(device))
        outs.append(logits.float().cpu())
        ys.append(y)
    return torch.cat(ys).numpy(), torch.cat(outs)


def multilabel_decide(probs, thresholds):
    """Nhan = moi lop co xac suat >= nguong lop do; neu khong lop nao vuot nguong -> argmax
    (moi mau luon co it nhat 1 nhan, ke ca NonVulnerable)."""
    pred = (probs >= thresholds[None, :]).astype(np.int64)
    empty = pred.sum(1) == 0
    pred[empty, probs[empty].argmax(1)] = 1
    return pred


def multilabel_metrics(Y, pred, probs):
    top1 = Y[np.arange(len(Y)), probs.argmax(1)] == 1
    return {"macro_f1": f1_score(Y, pred, average="macro", zero_division=0),
            "micro_f1": f1_score(Y, pred, average="micro", zero_division=0),
            "subset_acc": float((pred == Y).all(1).mean()),
            "top1_in_set": float(top1.mean())}


def tune_thresholds(Y, probs, grid=np.arange(0.05, 0.96, 0.05)):
    """Nguong rieng tung lop toi da F1 tren tap VAL (khong bao gio dung tap test)."""
    th = np.full(Y.shape[1], 0.5)
    for c in range(Y.shape[1]):
        if Y[:, c].sum() == 0:
            continue
        scores = [f1_score(Y[:, c], probs[:, c] >= t, zero_division=0) for t in grid]
        th[c] = grid[int(np.argmax(scores))]
    return th


def evaluate(model, loader, device, multilabel=False, thresholds=None):
    y, logits = predict(model, loader, device)
    if not multilabel:
        p = logits.argmax(-1).numpy()
        return f1_score(y, p, average="macro", zero_division=0), accuracy_score(y, p), y, p
    probs = torch.sigmoid(logits).numpy()
    th = np.full(probs.shape[1], 0.5) if thresholds is None else thresholds
    pred = multilabel_decide(probs, th)
    m = multilabel_metrics(y.astype(np.int64), pred, probs)
    return m["macro_f1"], m["top1_in_set"], y, (pred, probs, m)


def run_one(name, data, cfg, seed, args, device):
    set_seed(seed)
    model = MODELS[name](cfg).to(device)
    tr = loaders(data, data["train_idx"], args.batch_size, seed, True)
    va = loaders(data, data["val_idx"], args.batch_size, seed, False)
    te = loaders(data, data["test_idx"], args.batch_size, seed, False)
    opt = torch.optim.AdamW(model.parameters(), lr=args.lr, weight_decay=1e-4)
    total = args.epochs * math.ceil(len(tr) / args.accum)
    warm = min(200, total // 10)
    sched = torch.optim.lr_scheduler.LambdaLR(
        opt, lambda s: (s + 1) / warm if s < warm else 0.5 * (1 + math.cos(math.pi * (s - warm) / max(1, total - warm))))
    scaler = torch.cuda.amp.GradScaler(enabled=device.type == "cuda")
    multilabel = bool(data.get("multilabel"))
    crit = nn.BCEWithLogitsLoss() if multilabel else nn.CrossEntropyLoss(label_smoothing=0.05)
    best = (-1.0, None)
    hist = []
    t0 = time.time()
    for ep in range(1, args.epochs + 1):
        model.train()
        opt.zero_grad(set_to_none=True)
        for step, (seq, aux, y) in enumerate(tr, 1):
            seq, aux, y = seq.to(device), aux.to(device), y.to(device)
            with torch.autocast(device_type=device.type, dtype=torch.float16, enabled=device.type == "cuda"):
                loss = crit(model(seq, aux), y)
            scaler.scale(loss / args.accum).backward()
            if step % args.accum == 0 or step == len(tr):
                scaler.unscale_(opt)
                nn.utils.clip_grad_norm_(model.parameters(), 1.0)
                scaler.step(opt)
                scaler.update()
                opt.zero_grad(set_to_none=True)
                sched.step()
        vf1, vacc, _, _ = evaluate(model, va, device, multilabel)
        hist.append({"epoch": ep, "val_macro_f1": vf1, "val_acc": vacc, "loss": float(loss)})
        print(f"  [{name} seed={seed}] epoch {ep:2d}/{args.epochs} loss={float(loss):.3f} "
              f"val_f1={vf1:.4f} val_acc={vacc:.4f} ({time.time() - t0:.0f}s)", flush=True)
        if vf1 > best[0]:
            best = (vf1, {k: v.detach().cpu().clone() for k, v in model.state_dict().items()})
    model.load_state_dict(best[1])
    if multilabel:
        yv, lv = predict(model, va, device)
        th = tune_thresholds(yv.astype(np.int64), torch.sigmoid(lv).numpy())
        _, _, _, (_, _, m05) = evaluate(model, te, device, True)
        tf1, tacc, y, (pred, _, m) = evaluate(model, te, device, True, th)
        per_class = f1_score(y.astype(np.int64), pred, average=None, zero_division=0)
        return {"model": name, "seed": seed, "multilabel": True, "best_val_macro_f1": best[0],
                "test_macro_f1": tf1, "test_acc": tacc, "test_metrics_tuned": m,
                "test_metrics_th05": m05, "thresholds": th.tolist(),
                "test_per_class_f1": per_class.tolist(), "history": hist,
                "params_M": sum(q.numel() for q in model.parameters()) / 1e6,
                "train_seconds": time.time() - t0}
    tf1, tacc, y, p = evaluate(model, te, device)
    per_class = f1_score(y, p, average=None, labels=list(range(cfg.num_classes)), zero_division=0)
    return {"model": name, "seed": seed, "best_val_macro_f1": best[0], "test_macro_f1": tf1,
            "test_acc": tacc, "test_per_class_f1": per_class.tolist(), "history": hist,
            "params_M": sum(q.numel() for q in model.parameters()) / 1e6,
            "train_seconds": time.time() - t0}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", required=True)
    ap.add_argument("--vocab", required=True)
    ap.add_argument("--models", default="baseline,agba")
    ap.add_argument("--seeds", default="42")
    ap.add_argument("--epochs", type=int, default=15)
    ap.add_argument("--batch-size", type=int, default=8)
    ap.add_argument("--accum", type=int, default=4, help="gradient accumulation (batch hieu dung = batch*accum)")
    ap.add_argument("--lr", type=float, default=2e-4)
    ap.add_argument("--output", default="compare_results.json")
    args = ap.parse_args()

    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    data = torch.load(args.data, weights_only=False, map_location="cpu")
    with open(args.vocab, encoding="utf-8") as f:
        vocab = json.load(f)["TOKEN"]
    anchor_id = vocab.get("VULN_START", vocab.get("<VULN_START>"))
    cfg = make_config(data, anchor_id, args)
    print(f"device={device} train/val/test={len(data['train_idx'])}/{len(data['val_idx'])}/{len(data['test_idx'])} "
          f"vocab={cfg.vocab_size} max_len={cfg.max_length} aux={cfg.num_aux_features} anchor_id={anchor_id}")

    results = []
    for seed in [int(s) for s in args.seeds.split(",")]:
        for name in args.models.split(","):
            r = run_one(name, data, cfg, seed, args, device)
            results.append(r)
            extra = ""
            if r.get("multilabel"):
                m = r["test_metrics_tuned"]
                extra = (f" micro-F1={m['micro_f1']:.4f} subset-acc={m['subset_acc']:.4f} "
                         f"| nguong 0.5: macro-F1={r['test_metrics_th05']['macro_f1']:.4f}")
            print(f"==> {name} seed={seed}: test macro-F1={r['test_macro_f1']:.4f} "
                  f"{'top1-in-set' if r.get('multilabel') else 'acc'}={r['test_acc']:.4f}{extra} "
                  f"(best val F1={r['best_val_macro_f1']:.4f})", flush=True)
            with open(args.output, "w") as f:
                json.dump(results, f, indent=2)

    print("\nTONG KET (test, chon epoch theo val macro-F1):")
    for name in args.models.split(","):
        f1s = [r["test_macro_f1"] for r in results if r["model"] == name]
        accs = [r["test_acc"] for r in results if r["model"] == name]
        print(f"  {name:9s} macro-F1 = {np.mean(f1s):.4f} +- {np.std(f1s):.4f}   "
              f"{'top1-in-set' if data.get('multilabel') else 'acc'} = {np.mean(accs):.4f} +- "
              f"{np.std(accs):.4f}   (n={len(f1s)} seed)")


if __name__ == "__main__":
    main()

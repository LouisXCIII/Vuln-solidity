#!/usr/bin/env python3
"""train_cloud_v9.py - self-contained baseline trainer for the v9 graph-biased detector.

Runs on a rented GPU (Vast.ai etc.). Trains GraphBilinearVulnModel (model 3, D284) on dataset_v9
under the LOCKED protocol (DETECTOR_PROTOCOL_LOCKED.md): train on `train`, select epoch+thresholds
on `val`, evaluate `test` ONCE (skipped with --no-test or without a test split). Reports per-class P/R/F1, macro-F1 (9 non-exploratory classes),
macro-AP, support and per-class confusion. CallToUnknown is exploratory -> reported, excluded from macro.

Requires (setup.sh): torch>=2.3 (cuda), numpy, scikit-learn, and these repo files beside this script
or on PYTHONPATH: model_graph_bilinear.py, ModelAdapted_BilinearAttention_FFT_RoPE_FINAL_v5_22.py,
slice_graph_v9.py  (model_fixes_v9.py / class_map_v9_proposal.py optional).

Example:
  Epoch selection (2026-12-22): --select eval-ap (default) uses classes with >= 10 eval-flagged positives and
  negatives in val and stops when fewer than 3 qualify. The old --select eval-f1 on flagged positives only prefers a model that calls
  everything vulnerable.
  --keep-epochs saves every epoch, so the epoch can be chosen again with pick_epoch_v9.py when the val eval cells change.

  python3 train_cloud_v9.py --data ./dataset_v9 --out ./runs/graph_baseline \
      --model graph --seeds 0 1 2 --epochs 15 --batch-size 64 --max-len 512 --lr 2e-4
"""
import argparse, gzip, json, os, sys, time, math, random
import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F
from torch.utils.data import Dataset, DataLoader

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import slice_graph_v9 as SG
from model_graph_bilinear import GraphBilinearVulnModel

# --- v12 label cleaning (env-gated: CLEAN_V12=1). Default OFF -> hành vi cũ nguyên vẹn. ---
CLEAN_V12 = os.environ.get('CLEAN_V12') == '1'
_clean_row = None
if CLEAN_V12:
    sys.path.insert(0, os.path.dirname(HERE))   # dataset dir (chứa label_cleaning_v12.py)
    from label_cleaning_v12 import clean_row as _clean_row
    print('[v12] LABEL CLEANING ENABLED: tier-weight + SafeMath-zero + weak-demote', flush=True)

CL10 = ['IntegerOU', 'DoS', 'Reentrancy', 'CallToUnknown', 'DoSGas', 'UncheckedCall', 'TOD', 'Timestamp', 'UnusedReturn', 'AccessControl']
EXPLORATORY = {'CallToUnknown'}                       # reported separately, not in headline macro-F1
MACRO_IDX = [i for i, c in enumerate(CL10) if c not in EXPLORATORY]
SPECIALS = {'<pad>': 0, '<unk>': 1, '<sos>': 2, '<eos>': 3, '<mask>': 4}
VULN_START, VULN_END = 29, 30
SOLC_IDS = [4547, 4548, 4549, 4550, 4551, 4552, 4553]
VOCAB_SIZE = 4566


# ------------------------------------------------------------------ data
import pickle as _pk
class V9Data(Dataset):
    def __init__(self, path, max_len, limit=0):
        self.max_len = max_len
        self.rows = []
        for i, line in enumerate(gzip.open(path, 'rt')):
            r = json.loads(line)
            y_a = np.asarray(r['y'], np.float32); w_a = np.asarray(r['w'], np.float32)
            yw_a = np.asarray(r['y_weak'], np.float32); ww_a = np.asarray(r['w_weak'], np.float32)
            if CLEAN_V12:
                cy, tierw, _flags = _clean_row(r)          # cy: SafeMath-zeroed y; tierw: per-class tier weight
                tierw = np.asarray(tierw, np.float32)
                y_a = np.asarray(cy, np.float32)            # drop IntegerOU SafeMath false-positives
                w_a = w_a * tierw                           # tier-scale confident weight (GOLD>CONS>RULE>SYN)
                ww_a = ww_a * tierw                         # tier-scale weak weight too
            # compact storage (2026-11-30): python int lists cost ~36 B/token and get copied into every DataLoader
            # worker on first touch (refcount COW) -> OOM with many workers. int32 arrays, converted back to lists in
            # __getitem__, so the model sees byte-identical inputs.
            _tl = r.get('token_lines')
            self.rows.append(_pk.dumps(dict(indices=np.asarray(r['indices'] or [VULN_START], np.int32), edges=r.get('edges') or [],
                                  line_order=r.get('line_order'), slice_lines=r.get('slice_lines'),
                                  token_lines=(np.asarray(_tl, np.int32) if _tl is not None else None),
                                  y=y_a, w=w_a, yw=yw_a, ww=ww_a,
                                  ev=np.asarray(r['eval'], np.int8), group=r['group_id']), protocol=5))   # 2026-12-01: one bytes object per row -> no refcount COW in workers
            if limit and i + 1 >= limit:
                break
        # one contiguous uint8 buffer + offsets: workers never touch per-row Python objects (no COW growth)
        lens = np.fromiter((len(b) for b in self.rows), np.int64, len(self.rows))
        self.off = np.zeros(len(lens) + 1, np.int64); np.cumsum(lens, out=self.off[1:])
        self.buf = np.frombuffer(b''.join(self.rows), np.uint8); self.n = len(lens); self.rows = None

    def __len__(self):
        return self.n

    def __getitem__(self, i):
        r = _pk.loads(self.buf[self.off[i]:self.off[i + 1]].tobytes())
        tl = r.get('token_lines'); tl = tl.tolist() if tl is not None else None
        g = SG.parse_slice_graph(r, r.get('slice_lines'))
        item = SG.build_item(r['indices'].tolist(), g, self.max_len, VULN_START, tl)
        return item, r['y'], r['w'], r['yw'], r['ww'], r['ev'], i


REL_LMAX = 192          # fixed line-relation dim so torch.compile sees static shapes (n_lines p99~71, max~110)


def make_collate(max_len, fixed=True):
    def collate(batch):
        items = [b[0] for b in batch]
        if fixed:
            B = len(items)
            seq = np.zeros((B, max_len), np.int64); li = np.zeros((B, max_len), np.int64)
            rel = np.zeros((B, REL_LMAX, REL_LMAX), np.int64)
            for b, (ids, lid, R) in enumerate(items):
                n = min(len(ids), max_len); seq[b, :n] = ids[:n]
                lc = np.clip(lid[:n], 0, REL_LMAX - 1); li[b, :n] = lc
                L = min(R.shape[0], REL_LMAX); rel[b, :L, :L] = R[:L, :L]
            seq, li, rel = torch.from_numpy(seq), torch.from_numpy(li), torch.from_numpy(rel)
        else:
            seq, li, rel = SG.collate_graph(items, max_len)
        y = torch.from_numpy(np.stack([b[1] for b in batch]))
        w = torch.from_numpy(np.stack([b[2] for b in batch]))
        yw = torch.from_numpy(np.stack([b[3] for b in batch]))
        ww = torch.from_numpy(np.stack([b[4] for b in batch]))
        ev = torch.from_numpy(np.stack([b[5] for b in batch]))
        idx = torch.tensor([b[6] for b in batch])
        return seq, li, rel, y, w, yw, ww, ev, idx
    return collate


# ------------------------------------------------------------------ model config
def graph_cfg(max_len):
    import types
    return types.SimpleNamespace(
        vocab_size=VOCAB_SIZE, embedding_dim=256, num_bilinear_heads=3, num_attn_sub_heads=2, num_layers=4,
        max_length=max_len, dropout=0.2, fft_gate_init_bias=-2.0, rope_base=10000.0, rope_scaling=None,
        special_tokens=SPECIALS, aux_projection_dim=0, num_classes=10, num_aux_features=2,
        anchor_token_id=VULN_START, end_token_id=VULN_END, selected_aux_names=['a0', 'a1'],
        gb_anchor_input=False, m2_two_tier_groups=0, gb_use_fft=False, gb_sdpa=True,
        gb_mask_token_ids=SOLC_IDS, gb_pool='mean+marker')


# ------------------------------------------------------------------ loss: confident label wins, else weak (down-weighted)
def targets_weights(y, w, yw, ww, weak_lambda):
    use_conf = w > 0
    t = torch.where(use_conf, y, yw)
    om = torch.where(use_conf, w, ww * weak_lambda)
    return t, om


def compute_loss(logit, t, om, bce, kind, gamma, alpha_pos):
    """weighted multi-label loss. kind in {bce, focal}. alpha_pos (10,) up-weights the positive term per class."""
    base = bce(logit, t)                                  # (B, 10), reduction none
    if alpha_pos is not None:
        cw = t * alpha_pos.view(1, -1) + (1 - t)          # positives scaled by alpha_pos, negatives x1
        base = base * cw
    if kind == 'focal':
        p = torch.sigmoid(logit.detach().float())
        pt = (t * p + (1 - t) * (1 - p)).clamp(1e-4, 1 - 1e-4)
        base = base * (1 - pt).pow(gamma).to(base.dtype)
    return (base * om).sum() / om.sum().clamp_min(1.0)


# ------------------------------------------------------------------ eval
@torch.no_grad()
def predict(model, loader, device, weak_lambda=None):
    """-> prob, y, eval mask; with weak_lambda also the training target and its weight per cell (targets_weights)."""
    model.eval()
    P, Y, EV, T, OM = [], [], [], [], []
    for seq, li, rel, y, w, yw, ww, ev, idx in loader:
        seq, li, rel = seq.to(device), li.to(device), rel.to(device)
        aux = torch.zeros(seq.shape[0], 2, device=device)
        with torch.amp.autocast('cuda', dtype=torch.bfloat16):
            logit = model(seq, aux, line_ids=li, line_rel=rel)
        P.append(torch.sigmoid(logit.float()).cpu().numpy())
        Y.append(y.numpy()); EV.append(ev.numpy())
        if weak_lambda is not None:
            t, om = targets_weights(y, w, yw, ww, weak_lambda); T.append(t.numpy()); OM.append(om.numpy())
    out = np.concatenate(P), np.concatenate(Y), np.concatenate(EV)
    return out if weak_lambda is None else out + (np.concatenate(T), np.concatenate(OM))


def select_ap(prob, target, weight, min_cells=10):
    """Epoch selection score: mean over classes of the weighted average precision on val cells with weight > 0.
    eval-ap passes (y, eval flag); val-ap passes the target and weight of the loss, weak labels included. A class counts only with >= min_cells positives AND negatives: on positives alone every ranking looks
    perfect. Which classes count depends on the val labels only, so it is the same in every epoch. It is not a
    precision estimate."""
    from sklearn.metrics import average_precision_score
    per = {}
    for c, name in enumerate(CL10):
        keep = weight[:, c] > 0
        t = target[keep, c] > 0.5
        d = per[name] = dict(ap=None, pos=int(t.sum()), neg=int((~t).sum()))
        if min(d['pos'], d['neg']) >= max(1, min_cells):
            d['ap'] = round(float(average_precision_score(t, prob[keep, c], sample_weight=weight[keep, c])), 6)
    used = [d['ap'] for d in per.values() if d['ap'] is not None]
    return dict(score=float(np.mean(used)) if used else float('nan'), per_class=per, unused=[n for n, d in per.items() if d['ap'] is None])


def _validate_eval_arrays(prob, y, ev):
    if prob.shape != y.shape or y.shape != ev.shape:
        raise ValueError('prob, y, and ev must have identical shapes')
    if prob.ndim != 2 or prob.shape[1] != len(CL10):
        raise ValueError('prob, y, and ev must have shape (N, %d)' % len(CL10))
    if not np.all((ev == 0) | (ev == 1)):
        raise ValueError('ev must contain only 0/1 values')


def best_thresholds(prob, y, ev):
    """Fit per-class F1 thresholds only on evaluation-eligible validation cells."""
    from sklearn.metrics import precision_recall_curve
    _validate_eval_arrays(prob, y, ev)
    ths = np.full(len(CL10), 0.5)
    for c in range(len(CL10)):
        keep = ev[:, c] == 1
        yc = y[keep, c]
        pc = prob[keep, c]
        # A threshold cannot be identified from an empty or one-outcome class.
        if not np.any(yc == 1) or not np.any(yc == 0):
            continue
        pr, rc, t = precision_recall_curve(yc, pc)
        f1 = 2 * pr * rc / (pr + rc + 1e-9)
        if len(t):
            ths[c] = float(t[np.nanargmax(f1[:-1])])
    return ths


def metrics(prob, y, ths, ev):
    from sklearn.metrics import average_precision_score
    _validate_eval_arrays(prob, y, ev)
    if np.asarray(ths).shape != (len(CL10),):
        raise ValueError('ths must have shape (%d,)' % len(CL10))
    out = {}
    f1s = []
    for c, name in enumerate(CL10):
        keep = ev[:, c] == 1
        yc = y[keep, c]
        pc = prob[keep, c]
        pred = (pc >= ths[c]).astype(int)
        tp = int(((pred == 1) & (yc == 1)).sum()); fp = int(((pred == 1) & (yc == 0)).sum())
        fn = int(((pred == 0) & (yc == 1)).sum()); tn = int(((pred == 0) & (yc == 0)).sum())
        prec = tp / (tp + fp) if tp + fp else 0.0
        rec = tp / (tp + fn) if tp + fn else 0.0
        f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
        n_pos = int((yc == 1).sum()); n_neg = int((yc == 0).sum())
        ap = float(average_precision_score(yc, pc)) if n_pos and n_neg else float('nan')
        out[name] = dict(precision=round(prec, 4), recall=round(rec, 4), f1=round(f1, 4), ap=round(ap, 4),
                         support_pos=n_pos, support_neg=n_neg, support_labeled=len(yc),
                         tp=tp, fp=fp, fn=fn, tn=tn, threshold=round(float(ths[c]), 4),
                         exploratory=name in EXPLORATORY)
        if name not in EXPLORATORY and len(yc):
            f1s.append(f1)
    out['macro_f1_9'] = round(float(np.mean(f1s)), 4) if f1s else float('nan')
    aps = [out[CL10[i]]['ap'] for i in MACRO_IDX if np.isfinite(out[CL10[i]]['ap'])]
    out['macro_ap_9'] = round(float(np.mean(aps)), 4) if aps else float('nan')
    return out


def epoch_path(out, seed, ep):
    return os.path.join(out, 'epochs', 'graph_seed%d_ep%02d.pt' % (seed, ep))


def save_epoch(args, seed, ep, model):
    """One file per epoch (--keep-epochs). No thresholds: they depend on the val cells the epoch is later chosen on."""
    path = epoch_path(args.out, seed, ep)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    state = {k.removeprefix('_orig_mod.'): v.detach().cpu().clone() for k, v in model.state_dict().items()}   # --compile adds the prefix
    torch.save({'state_dict': state, 'cfg': vars(graph_cfg(args.max_len)), 'seed': seed, 'epoch': ep}, path)


# ------------------------------------------------------------------ train one seed
def train_seed(args, seed, data):
    device = 'cuda'
    random.seed(seed); np.random.seed(seed); torch.manual_seed(seed); torch.cuda.manual_seed_all(seed)
    tr, va, te = data
    col = make_collate(args.max_len)
    tl = DataLoader(tr, batch_size=args.batch_size, shuffle=True, num_workers=args.workers, collate_fn=col,
                    drop_last=True, pin_memory=True, persistent_workers=args.workers > 0)
    vl = DataLoader(va, batch_size=args.batch_size, shuffle=False, num_workers=args.workers, collate_fn=col, pin_memory=True)
    el = None if te is None else DataLoader(te, batch_size=args.batch_size, shuffle=False, num_workers=args.workers, collate_fn=col, pin_memory=True)

    model = GraphBilinearVulnModel(graph_cfg(args.max_len)).to(device)
    if args.compile:
        model = torch.compile(model, dynamic=False)        # fixed-shape collate -> compile once, no recompile storm
    opt = torch.optim.AdamW(model.parameters(), lr=args.lr, weight_decay=0.01)
    steps = args.epochs * len(tl)
    sched = torch.optim.lr_scheduler.OneCycleLR(opt, max_lr=args.lr, total_steps=steps, pct_start=0.05)
    bce = nn.BCEWithLogitsLoss(reduction='none')
    alpha_pos = None
    if args.class_balanced:
        pos = np.zeros(len(CL10), np.float64)             # confident-positive counts on train
        for k in range(len(tr)):
            r = _pk.loads(tr.buf[tr.off[k]:tr.off[k + 1]].tobytes()); pos += (r['w'] > 0) * r['y']
        inv = 1.0 / np.sqrt(np.clip(pos, 1, None))
        alpha_pos = torch.tensor((inv / inv.mean()).astype(np.float32), device=device)   # mean 1, rare classes up-weighted
        print('class-balanced alpha_pos:', {CL10[i]: round(float(alpha_pos[i]), 2) for i in range(len(CL10))}, flush=True)

    best_score, best_f1, best_state, best_ths, patience = -1.0, float('nan'), None, None, 0
    t0 = time.time()
    for ep in range(args.epochs):
        model.train(); run = 0.0; nb = 0; tstep = time.time(); seen = 0
        for seq, li, rel, y, w, yw, ww, ev, idx in tl:
            seq, li, rel = seq.to(device), li.to(device), rel.to(device)
            y, w, yw, ww = y.to(device), w.to(device), yw.to(device), ww.to(device)
            t, om = targets_weights(y, w, yw, ww, args.weak_lambda)
            aux = torch.zeros(seq.shape[0], 2, device=device)
            opt.zero_grad(set_to_none=True)
            with torch.amp.autocast('cuda', dtype=torch.bfloat16):
                logit = model(seq, aux, line_ids=li, line_rel=rel)
                loss = compute_loss(logit, t, om, bce, args.loss, args.focal_gamma, alpha_pos)
            loss.backward()
            nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            opt.step(); sched.step()
            run += float(loss.detach()); nb += 1; seen += seq.shape[0]
            if nb % args.log_every == 0:
                sps = seen / (time.time() - tstep)
                print('[seed %d] ep %d step %d/%d  %.0f samp/s  (epoch eta %.0f min)'
                      % (seed, ep, nb, len(tl), sps, (len(tr) / max(sps, 1)) / 60), flush=True)
        if args.keep_epochs:
            save_epoch(args, seed, ep, model)                    # before the selection, which can stop the run
        vp, vy, vev, vt, vom = predict(model, vl, device, args.weak_lambda)
        ths = best_thresholds(vp, vy, vev)
        vm = metrics(vp, vy, ths, vev)
        sel_eval = select_ap(vp, vy, vev.astype(np.float32), args.select_min_cells)
        sel_weak = select_ap(vp, vt, vom, args.select_min_cells)
        sel = sel_weak if args.select == 'val-ap' else sel_eval
        n_used = len(CL10) - len(sel['unused'])
        score = vm['macro_f1_9'] if args.select == 'eval-f1' else sel['score'] if n_used >= max(1, args.select_min_classes) else float('nan')
        if not np.isfinite(score) and not args.keep_epochs:
            raise RuntimeError('validation split has no evaluable non-exploratory labels' if args.select == 'eval-f1' else
                               '--select %s: %d classes have >= %d positive and negative val cells, need %d; pos/neg per class: %s' % (
                                   args.select, n_used, args.select_min_cells, args.select_min_classes,
                                   ', '.join('%s %d/%d' % (n, d['pos'], d['neg']) for n, d in sel['per_class'].items())))
        if ep == 0:
            print('[seed %d] epoch chosen by %s; val cells pos/neg: %s' % (seed, args.select, '  '.join(
                '%s %d/%d%s' % (n, d['pos'], d['neg'], ' (not used)' if args.select != 'eval-f1' and d['ap'] is None else '')
                for n, d in sel['per_class'].items())), flush=True)
        dt = (time.time() - t0) / 60
        print('[seed %d] ep %2d  loss %.4f  val AP eval %.4f weak %.4f  macroF1 %.4f  (%.1f min)' % (seed, ep, run / max(nb, 1), sel_eval['score'], sel_weak['score'], vm['macro_f1_9'], dt), flush=True)
        if not np.isfinite(score):
            print('[seed %d] ep %2d  no epoch choice: %d classes qualify, need %d; epoch kept for pick_epoch_v9.py' % (seed, ep, n_used, args.select_min_classes), flush=True)
        elif score > best_score:
            best_score = score; best_f1 = vm['macro_f1_9']; best_ths = ths; patience = 0; best_ep = ep
            best_state = {k: v.detach().cpu().clone() for k, v in model.state_dict().items()}
            os.makedirs(args.out, exist_ok=True)                 # mid-run checkpoint: survive an interrupted run
            torch.save({'state_dict': best_state, 'thresholds': best_ths.tolist(), 'seed': seed,
                        'epoch': ep, 'val_macro_f1': best_f1, 'select': args.select, 'select_score': best_score}, os.path.join(args.out, 'best_graph_seed%d.pt' % seed))
            json.dump(dict(seed=seed, epoch=ep, val_macro_f1=best_f1, select=args.select, select_score=best_score, val_select=sel_eval, val_select_weak=sel_weak, val=vm),
                      open(os.path.join(args.out, 'progress_graph_seed%d.json' % seed), 'w'), indent=1)
        else:
            patience += 1
            if patience >= args.patience and not args.keep_epochs:   # a later choice needs all epochs
                print('[seed %d] early stop at ep %d' % (seed, ep), flush=True)
                break

    if best_state is None:                                       # only with --keep-epochs
        print('[seed %d] no epoch chosen; choose with pick_epoch_v9.py' % seed, flush=True)
        return None
    # restore best, evaluate TEST once with val-chosen thresholds
    model.load_state_dict(best_state)
    test_m = None
    if el is not None:
        tp_, ty_, tev_ = predict(model, el, device)
        test_m = metrics(tp_, ty_, best_ths, tev_)
    os.makedirs(args.out, exist_ok=True)
    torch.save({'state_dict': best_state, 'cfg': vars(graph_cfg(args.max_len)), 'thresholds': best_ths.tolist(), 'seed': seed,
                'epoch': best_ep, 'select': args.select, 'select_score': best_score},
               os.path.join(args.out, 'best_graph_seed%d.pt' % seed))
    json.dump(dict(seed=seed, epoch=best_ep, val_macro_f1=best_f1, select=args.select, select_score=best_score, test=test_m, train_minutes=round((time.time() - t0) / 60, 1)),
              open(os.path.join(args.out, 'metrics_graph_seed%d.json' % seed), 'w'), indent=1)
    if test_m is None:
        print('[seed %d] best epoch %d, %s %.4f; test not scored' % (seed, best_ep, args.select, best_score), flush=True)
        return None
    print('[seed %d] TEST macroF1 %.4f  macroAP %.4f' % (seed, test_m['macro_f1_9'], test_m['macro_ap_9']), flush=True)
    return test_m


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--data', required=True)
    ap.add_argument('--out', required=True)
    ap.add_argument('--model', default='graph', choices=['graph'])
    ap.add_argument('--seeds', type=int, nargs='+', default=[0, 1, 2])
    ap.add_argument('--epochs', type=int, default=15)
    ap.add_argument('--batch-size', type=int, default=64)
    ap.add_argument('--max-len', type=int, default=512)
    ap.add_argument('--lr', type=float, default=2e-4)
    ap.add_argument('--weak-lambda', type=float, default=0.3)
    ap.add_argument('--loss', default='bce', choices=['bce', 'focal'])
    ap.add_argument('--focal-gamma', type=float, default=2.0)
    ap.add_argument('--class-balanced', action='store_true')
    ap.add_argument('--select', default='eval-ap', choices=['eval-ap', 'val-ap', 'eval-f1'], help='how the best epoch is chosen: eval-ap = mean '
                    'per-class AP on eval-flagged val cells; val-ap = same on all labelled val cells, weak labels included; eval-f1 = the old macro-F1')
    ap.add_argument('--select-min-cells', type=int, default=10, help='AP modes: a class counts with at least this many positives and negatives')
    ap.add_argument('--select-min-classes', type=int, default=3, help='AP modes: stop when fewer classes than this count')
    ap.add_argument('--no-test', action='store_true', help='do not open test.jsonl.gz even if it exists')
    ap.add_argument('--keep-epochs', action='store_true', help='save every epoch in OUT/epochs, run all epochs (no early stop) and go on when too '
                    'few classes qualify; choose the epoch afterwards with pick_epoch_v9.py. Needs --no-test')
    ap.add_argument('--patience', type=int, default=3)
    ap.add_argument('--workers', type=int, default=8)
    ap.add_argument('--compile', action='store_true')
    ap.add_argument('--log-every', type=int, default=200)
    ap.add_argument('--limit', type=int, default=0, help='debug: cap rows per split')
    a = ap.parse_args()
    if a.keep_epochs and not a.no_test:
        ap.error('--keep-epochs needs --no-test: the test split must not be scored before the epoch is final')
    torch.backends.cuda.matmul.allow_tf32 = True; torch.backends.cudnn.allow_tf32 = True
    print('GPU:', torch.cuda.get_device_name(0), '| torch', torch.__version__, flush=True)
    print('loading data...', flush=True)
    tr = V9Data(os.path.join(a.data, 'train.jsonl.gz'), a.max_len, a.limit)
    va = V9Data(os.path.join(a.data, 'val.jsonl.gz'), a.max_len, a.limit)
    tp = os.path.join(a.data, 'test.jsonl.gz')
    te = V9Data(tp, a.max_len) if os.path.exists(tp) and not a.no_test else None      # release_weak_* has no test split
    print('rows: train %d val %d test %s' % (len(tr), len(va), 'none' if te is None else len(te)), flush=True)
    results = []
    for s in a.seeds:
        results.append(train_seed(a, s, (tr, va, te)))
    if te is None:
        print('test not scored (--no-test or no test.jsonl.gz): no test metrics, no SUMMARY_graph.json; see progress_graph_seed*.json', flush=True)
        return
    # aggregate
    agg = {}
    for name in CL10 + ['macro_f1_9', 'macro_ap_9']:
        if name in ('macro_f1_9', 'macro_ap_9'):
            vals = [r[name] for r in results]
        else:
            vals = [r[name]['f1'] for r in results]
        agg[name] = dict(mean=round(float(np.mean(vals)), 4), sd=round(float(np.std(vals)), 4))
    json.dump(dict(seeds=a.seeds, args=vars(a), per_seed=results, aggregate=agg),
              open(os.path.join(a.out, 'SUMMARY_graph.json'), 'w'), indent=1)
    print('\n=== AGGREGATE (mean over seeds) ===', flush=True)
    print('macro-F1(9): %.4f +/- %.4f | macro-AP(9): %.4f +/- %.4f'
          % (agg['macro_f1_9']['mean'], agg['macro_f1_9']['sd'], agg['macro_ap_9']['mean'], agg['macro_ap_9']['sd']), flush=True)
    for c in CL10:
        print('  %-14s F1 %.4f +/- %.4f%s' % (c, agg[c]['mean'], agg[c]['sd'], '  (exploratory)' if c in EXPLORATORY else ''), flush=True)


if __name__ == '__main__':
    main()

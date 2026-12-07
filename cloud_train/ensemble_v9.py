#!/usr/bin/env python3
"""ensemble_v9.py - Thuật toán 4-5: late-fusion ensemble (Graph-biased QAQ^T + CodeBERT).

Căn chỉnh theo row_id (xử lý cùng lúc 2 model trên CÙNG hàng, cùng thứ tự) nên logit khớp từng mẫu.
Hiệu chỉnh nhiệt độ + stacking per-class trên val; chấm test một lần. Báo per-class P/R/F1 + macro-F1(9),
so với từng thành viên, và precision@coverage có bảo chứng (Clopper-Pearson) của ensemble.

Run (khi cả 2 checkpoint sẵn sàng, GPU rảnh):
  python3 ensemble_v9.py --data ../external_benchmarks/dataset_v9 --vocab ../external_benchmarks/vocab_v9/vocab_v9.json \
    --graph-ckpt runs/graph_baseline/best_graph_seed0.pt --cb-ckpt ../local_train/runs/codebert/best_codebert.pt \
    --out runs/ensemble.json --device cuda
"""
import argparse, gzip, json, os, sys, time
import numpy as np, torch
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, '..'))                 # dataset/: slice_graph_v9, model_graph_bilinear, ...
sys.path.insert(0, os.path.join(HERE, '..', 'local_train'))  # train_local_codebert_v9
import slice_graph_v9 as SG
from train_cloud_v9 import graph_cfg, REL_LMAX, CL10, EXPLORATORY, VULN_START
from model_graph_bilinear import GraphBilinearVulnModel
from train_local_codebert_v9 import load_id2tok, detok, CodeClassifier
from transformers import AutoTokenizer
from scipy.stats import beta
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score

MACRO_IDX = [i for i, c in enumerate(CL10) if c not in EXPLORATORY]


def read_rows(path, max_rows=0):
    rows = []
    for line in gzip.open(path, 'rt'):
        r = json.loads(line); rows.append(r)
        if max_rows and len(rows) >= max_rows: break
    return rows


def graph_batch(rows, max_len):
    B = len(rows); seq = np.zeros((B, max_len), np.int64); li = np.zeros((B, max_len), np.int64)
    rel = np.zeros((B, REL_LMAX, REL_LMAX), np.int64)
    for b, r in enumerate(rows):
        g = SG.parse_slice_graph(r, r.get('slice_lines'))
        ids, lid, R = SG.build_item(r['indices'] or [VULN_START], g, max_len, VULN_START, r.get('token_lines'))
        n = min(len(ids), max_len); seq[b, :n] = ids[:n]
        lc = np.clip(lid[:n], 0, REL_LMAX - 1); li[b, :n] = lc
        L = min(R.shape[0], REL_LMAX); rel[b, :L, :L] = R[:L, :L]
    return torch.from_numpy(seq), torch.from_numpy(li), torch.from_numpy(rel)


@torch.no_grad()
def logits_both(rows, gmodel, cbmodel, tok, id2tok, dev, max_len_g, max_len_b, bs=64):
    """return z_graph, z_cb, y aligned over rows (same order)."""
    ZG, ZB, Y = [], [], []
    for i in range(0, len(rows), bs):
        chunk = rows[i:i + bs]
        # graph
        seq, li, rel = graph_batch(chunk, max_len_g); seq, li, rel = seq.to(dev), li.to(dev), rel.to(dev)
        aux = torch.zeros(len(chunk), 2, device=dev)
        with torch.amp.autocast('cuda', dtype=torch.bfloat16) if dev == 'cuda' else torch.no_grad():
            zg = gmodel(seq, aux, line_ids=li, line_rel=rel).float().cpu().numpy()
        # codebert
        texts = [detok(r['indices'] or [VULN_START], id2tok) for r in chunk]
        enc = tok(texts, truncation=True, max_length=max_len_b, padding=True, return_tensors='pt')
        enc = {k: v.to(dev) for k, v in enc.items()}
        with torch.amp.autocast('cuda', dtype=torch.float16) if dev == 'cuda' else torch.no_grad():
            zb = cbmodel(enc).float().cpu().numpy()
        ZG.append(zg); ZB.append(zb); Y.append(np.stack([np.asarray(r['y'], np.float32) for r in chunk]))
    return np.concatenate(ZG), np.concatenate(ZB), np.concatenate(Y)


def fit_temp(z, y):
    t = torch.nn.Parameter(torch.ones(1)); opt = torch.optim.LBFGS([t], lr=0.1, max_iter=50)
    zt = torch.tensor(z); yt = torch.tensor(y); bce = torch.nn.BCEWithLogitsLoss()
    def cl(): opt.zero_grad(); l = bce(zt / t, yt); l.backward(); return l
    opt.step(cl); return max(float(t.detach()), 1e-2)


def best_thr(prob, y):
    from sklearn.metrics import precision_recall_curve
    if y.sum() == 0: return 0.5
    pr, rc, t = precision_recall_curve(y, prob); f1 = 2 * pr * rc / (pr + rc + 1e-9)
    return float(t[max(0, np.nanargmax(f1[:-1]))]) if len(t) else 0.5


def prf(prob, y, thr):
    pred = (prob >= thr).astype(int)
    tp = int(((pred == 1) & (y == 1)).sum()); fp = int(((pred == 1) & (y == 0)).sum()); fn = int(((pred == 0) & (y == 1)).sum())
    p = tp / (tp + fp) if tp + fp else 0.0; r = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * p * r / (p + r) if p + r else 0.0
    ap = float(average_precision_score(y, prob)) if y.sum() else float('nan')
    return dict(precision=round(p, 4), recall=round(r, 4), f1=round(f1, 4), ap=round(ap, 4), tp=tp, fp=fp, support=int(y.sum()))


def cp_lower(tp, n, delta=0.05):
    return 0.0 if (n == 0 or tp == 0) else float(beta.ppf(delta, tp, n - tp + 1))


def selective(pv, yv, pt, yt, target=0.98, delta=0.05, min_n=10):
    order = np.argsort(-pv); ys = yv[order]; tp = np.cumsum(ys); n = np.arange(1, len(ys) + 1); best = None
    for k in range(len(ys)):
        if n[k] >= min_n and cp_lower(int(tp[k]), int(n[k]), delta) >= target: best = pv[order][k]
    if best is None: return None
    pred = pt >= best; tpt = int((pred & (yt == 1)).sum()); fpt = int((pred & (yt == 0)).sum()); pos = int((yt == 1).sum())
    return dict(threshold=round(float(best), 4), test_precision=round(tpt / max(tpt + fpt, 1), 4),
                test_recall=round(tpt / max(pos, 1), 4), test_coverage=round(float(pred.mean()), 4))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--data', required=True); ap.add_argument('--vocab', required=True)
    ap.add_argument('--graph-ckpt', required=True); ap.add_argument('--cb-ckpt', required=True)
    ap.add_argument('--out', required=True); ap.add_argument('--device', default='cuda')
    ap.add_argument('--max-len-g', type=int, default=512); ap.add_argument('--max-len-b', type=int, default=320)
    ap.add_argument('--val-max', type=int, default=0)
    a = ap.parse_args()
    dev = a.device
    # models
    gck = torch.load(a.graph_ckpt, map_location=dev, weights_only=False)
    gmodel = GraphBilinearVulnModel(graph_cfg(a.max_len_g)).to(dev)
    gsd = {k.replace('_orig_mod.', ''): v for k, v in gck['state_dict'].items()}; gmodel.load_state_dict(gsd); gmodel.eval()
    cck = torch.load(a.cb_ckpt, map_location=dev, weights_only=False)
    cbmodel = CodeClassifier(cck['model']).to(dev); cbmodel.load_state_dict(cck['state_dict']); cbmodel.eval()
    tok = AutoTokenizer.from_pretrained(cck['model']); id2tok = load_id2tok(a.vocab)
    print('graph epoch', gck.get('epoch'), 'valF1', gck.get('val_macro_f1'),
          '| codebert epoch', cck.get('epoch'), 'valF1', cck.get('val_macro_f1'), flush=True)
    # logits aligned
    t0 = time.time()
    vr = read_rows(os.path.join(a.data, 'val.jsonl.gz'), a.val_max)
    tr = read_rows(os.path.join(a.data, 'test.jsonl.gz'))
    zgv, zbv, yv = logits_both(vr, gmodel, cbmodel, tok, id2tok, dev, a.max_len_g, a.max_len_b)
    zgt, zbt, yt = logits_both(tr, gmodel, cbmodel, tok, id2tok, dev, a.max_len_g, a.max_len_b)
    print('logits done %.1f min (val %d, test %d)' % ((time.time() - t0) / 60, len(vr), len(tr)), flush=True)
    rep = dict(classes={}, macro={})
    f1_g, f1_b, f1_e = [], [], []
    for ci, c in enumerate(CL10):
        Tg, Tb = fit_temp(zgv[:, ci], yv[:, ci]), fit_temp(zbv[:, ci], yv[:, ci])
        pgv, pbv = 1 / (1 + np.exp(-zgv[:, ci] / Tg)), 1 / (1 + np.exp(-zbv[:, ci] / Tb))
        pgt, pbt = 1 / (1 + np.exp(-zgt[:, ci] / Tg)), 1 / (1 + np.exp(-zbt[:, ci] / Tb))
        # stacking per-class (logreg on calibrated logits)
        Xv = np.stack([zgv[:, ci] / Tg, zbv[:, ci] / Tb], 1); Xt = np.stack([zgt[:, ci] / Tg, zbt[:, ci] / Tb], 1)
        if yv[:, ci].sum() >= 5 and (yv[:, ci] == 0).sum() >= 5:
            lr = LogisticRegression(max_iter=1000, class_weight='balanced').fit(Xv, yv[:, ci])
            pev, pet = lr.predict_proba(Xv)[:, 1], lr.predict_proba(Xt)[:, 1]
        else:
            pev, pet = 0.5 * (pgv + pbv), 0.5 * (pgt + pbt)              # fallback: mean
        thg, thb, the = best_thr(pgv, yv[:, ci]), best_thr(pbv, yv[:, ci]), best_thr(pev, yv[:, ci])
        mg, mb, me = prf(pgt, yt[:, ci], thg), prf(pbt, yt[:, ci], thb), prf(pet, yt[:, ci], the)
        rep['classes'][c] = dict(exploratory=c in EXPLORATORY, graph=mg, codebert=mb, ensemble=me,
                                 ensemble_sel98=selective(pev, yv[:, ci], pet, yt[:, ci]))
        if c not in EXPLORATORY:
            f1_g.append(mg['f1']); f1_b.append(mb['f1']); f1_e.append(me['f1'])
    rep['macro'] = dict(graph_f1=round(np.mean(f1_g), 4), codebert_f1=round(np.mean(f1_b), 4), ensemble_f1=round(np.mean(f1_e), 4))
    json.dump(rep, open(a.out, 'w'), indent=1)
    print('\n=== TEST macro-F1(9) ===', flush=True)
    print('  Graph      %.4f' % rep['macro']['graph_f1'], flush=True)
    print('  CodeBERT   %.4f' % rep['macro']['codebert_f1'], flush=True)
    print('  Ensemble   %.4f' % rep['macro']['ensemble_f1'], flush=True)
    print('\n=== per-class F1 (graph / codebert / ensemble) + ensemble precision@98 ===', flush=True)
    for c in CL10:
        r = rep['classes'][c]; s = r['ensemble_sel98']
        sel = ('P%.3f@cov%.3f' % (s['test_precision'], s['test_coverage'])) if s else 'không đạt'
        print('  %-14s %.3f / %.3f / %.3f   sel98: %s%s'
              % (c, r['graph']['f1'], r['codebert']['f1'], r['ensemble']['f1'], sel, '  [expl]' if r['exploratory'] else ''), flush=True)
    print('\nwrote', a.out, flush=True)


if __name__ == '__main__':
    main()

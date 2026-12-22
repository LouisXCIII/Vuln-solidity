#!/usr/bin/env python3
"""Precision-coverage of the current CL10 model on the VAL split only (Kaggle GPU kernel).

Implements pick_by_class/tiered_corpus_v1/REQUEST_precision_coverage.md:
  - val / calibration split only; refuses any holdout/test path,
  - scores on raw FP32 logits (no sigmoid, no bf16 autocast),
  - counts by family (group_id): one alert per family = max logit over its rows,
  - two evaluations per class: gold-only (rows whose label for that class is eval-eligible, ev[c]==1)
    and all val labels (weak, reference only); gold-only also split corpus-pipeline vs enrich rows,
  - one-sided 95% Clopper-Pearson lower bound on precision; lowest threshold reaching CP >= .90/.95/.98,
  - TPR / FPR at each summary threshold so PPV can be recomputed at other prevalences.

Inputs (Kaggle mounts datasets read-only under /kaggle/input/<slug>/):
  --code  dir with train_cloud_v9.py, model_graph_bilinear.py, slice_graph_v9.py,
          ModelAdapted_BilinearAttention_FFT_RoPE_FINAL_v5_22.py
  --val   val.jsonl.gz (same row schema as the trainer)
  --ckpt  one or more best_graph_seed*.pt (logits are averaged over checkpoints)
Output: PRECISION_COVERAGE_current_model.json + .md in --out.
"""
import argparse, gzip, hashlib, json, os, re, sys, time

import numpy as np

FORBIDDEN = re.compile(r'holdout|HOLDOUT|(^|[/_.-])test([/_.-]|$)|SCONE|BlockBench|CVE-holdout|split_assignment'
                       r'|sealed_key|KEY_do_not_give|adjudication_cve')
LEVELS = (0.90, 0.95, 0.98)


def guard(path):
    if FORBIDDEN.search(path):
        sys.exit('REFUSED: path looks like holdout/test data: %s' % path)
    return path


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''):
            h.update(b)
    return h.hexdigest()


def cp_lower(tp, n, alpha=0.05):
    """one-sided (1-alpha) Clopper-Pearson lower bound for tp successes out of n."""
    from scipy.stats import beta
    return 0.0 if tp == 0 else float(beta.ppf(alpha, tp, n - tp + 1))


def row_meta(val_path):
    """light pass: family id and enrich flag per row (same order as V9Data)."""
    fam, enrich = [], []
    for line in gzip.open(val_path, 'rt'):
        r = json.loads(line)
        g = str(r.get('group_id'))
        fam.append(g)
        prov = json.dumps(r.get('prov') or {}).lower()
        src = str(r.get('source') or r.get('src') or r.get('origin') or '').lower()
        enrich.append(int('enrich' in prov or 'enrich' in src or g.lower().startswith('enrich')))
    return fam, np.asarray(enrich, np.int8)


def load_model(ckpt_path, T, device, max_len):
    import torch
    ck = torch.load(ckpt_path, map_location='cpu', weights_only=False)
    sd = ck['state_dict'] if 'state_dict' in ck else ck
    sd = {k.replace('_orig_mod.', '', 1): v for k, v in sd.items()}           # saved from torch.compile
    model = T.GraphBilinearVulnModel(T.graph_cfg(max_len))
    missing, unexpected = model.load_state_dict(sd, strict=False)
    if missing or unexpected:
        sys.exit('checkpoint does not match model: missing=%s unexpected=%s' % (missing[:5], unexpected[:5]))
    return model.to(device).eval(), ck


def logits_for(model, loader, device):
    import torch
    out = []
    with torch.no_grad():
        for seq, li, rel, *_ in loader:
            seq, li, rel = seq.to(device), li.to(device), rel.to(device)
            aux = torch.zeros(seq.shape[0], 2, device=device)
            out.append(model(seq, aux, line_ids=li, line_rel=rel).float().cpu().numpy())   # FP32, no autocast
    return np.concatenate(out)


def family_table(logit, y, mask, fam_idx, n_fam):
    """per family: max logit over masked rows, label = any positive among masked rows."""
    fl = np.full(n_fam, -np.inf); fy = np.zeros(n_fam, np.int8); has = np.zeros(n_fam, bool)
    idx = np.nonzero(mask)[0]
    np.maximum.at(fl, fam_idx[idx], logit[idx])
    np.maximum.at(fy, fam_idx[idx], y[idx].astype(np.int8))
    has[fam_idx[idx]] = True
    return fl[has], fy[has]


def curve(fl, fy, n_points=200):
    pos, neg = int(fy.sum()), int((1 - fy).sum())
    order = np.argsort(-fl); s, t = fl[order], fy[order]
    ctp = np.cumsum(t); cfp = np.cumsum(1 - t)
    rows, summary = [], {}
    # evaluate at every distinct score (exact for the summary), keep a thinned copy for the table
    last = np.r_[np.nonzero(np.diff(s))[0], len(s) - 1] if len(s) else np.array([], int)
    for k in last:
        tp, fp = int(ctp[k]), int(cfp[k]); n = tp + fp
        rows.append(dict(threshold=float(s[k]), alerts=n, tp=tp, fp=fp, precision=tp / n, cp_lower=cp_lower(tp, n),
                         recall=tp / pos if pos else None, tpr=tp / pos if pos else None,
                         fpr=fp / neg if neg else None, alert_rate=n / len(fl)))
    for lv in LEVELS:
        ok = [r for r in rows if r['cp_lower'] >= lv]
        summary['cp>=%.2f' % lv] = (min(ok, key=lambda r: r['threshold']) if ok else 'not reached')
        if neg == 0 or pos == 0:                       # no negatives -> FP impossible -> precision is not a measurement
            summary['cp>=%.2f' % lv] = 'not measurable (%d pos / %d neg families)' % (pos, neg)
    step = max(1, len(rows) // n_points)
    return dict(pos_families=pos, neg_families=neg, unreliable=pos < 30 or neg == 0, summary=summary, table=rows[::step])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--code', required=True)
    ap.add_argument('--val', required=True)
    ap.add_argument('--ckpt', required=True, nargs='+')
    ap.add_argument('--out', default='/kaggle/working')
    ap.add_argument('--max-len', type=int, default=512)
    ap.add_argument('--batch-size', type=int, default=64)
    ap.add_argument('--workers', type=int, default=2)
    ap.add_argument('--limit', type=int, default=0, help='smoke test only: cap val rows')
    a = ap.parse_args()
    for p in [a.code, a.val] + a.ckpt:
        guard(p)
    os.environ.pop('CLEAN_V12', None)                  # raw labels as stored; no label cleaning at eval
    sys.path.insert(0, a.code)
    import torch
    from torch.utils.data import DataLoader
    import train_cloud_v9 as T
    CL10 = T.CL10
    device = 'cuda' if torch.cuda.is_available() else 'cpu'
    print('device:', torch.cuda.get_device_name(0) if device == 'cuda' else 'cpu', '| torch', torch.__version__, flush=True)

    t0 = time.time()
    ds = T.V9Data(a.val, a.max_len, a.limit)
    fam, enrich = row_meta(a.val)
    fam, enrich = fam[:len(ds)], enrich[:len(ds)]
    uf = {g: i for i, g in enumerate(dict.fromkeys(fam))}
    fam_idx = np.asarray([uf[g] for g in fam]); n_fam = len(uf)
    Y, EV = [], []
    for line in gzip.open(a.val, 'rt'):
        r = json.loads(line); Y.append(r['y']); EV.append(r['eval'])
        if len(Y) >= len(ds):
            break
    Y = np.asarray(Y, np.int8); EV = np.asarray(EV, np.int8)
    print('val rows %d families %d enrich rows %d (%.0fs)' % (len(ds), n_fam, int(enrich.sum()), time.time() - t0), flush=True)

    loader = DataLoader(ds, batch_size=a.batch_size, shuffle=False, num_workers=a.workers,
                        collate_fn=T.make_collate(a.max_len, fixed=True))
    L, ck_info = [], []
    for p in a.ckpt:
        model, ck = load_model(p, T, device, a.max_len)
        t1 = time.time(); L.append(logits_for(model, loader, device))
        ck_info.append(dict(path=os.path.basename(p), sha256=sha256(p), seed=ck.get('seed'), epoch=ck.get('epoch'),
                            val_macro_f1=ck.get('val_macro_f1')))
        print('scored %s in %.0fs' % (os.path.basename(p), time.time() - t1), flush=True)
        del model; torch.cuda.empty_cache() if device == 'cuda' else None
    logit = np.mean(L, axis=0)

    res = dict(checkpoints=ck_info, val_path=os.path.basename(a.val), val_sha256=sha256(a.val), val_rows=len(ds),
               val_families=n_fam, limit=a.limit, scoring='raw FP32 logit, family = group_id, max over rows',
               note='gold-only uses the per-row eval flag; in release_weak_v1 val that flag marks LLM-judge positives, not gold, and val has ~0 gold negatives, so gold-only is NOT a precision measurement. all-labels = agreement with weak labels only',
               classes={})
    allrows = np.ones(len(ds), bool)
    for c, name in enumerate(CL10):
        gold = EV[:, c] == 1
        sub = dict(gold_only=curve(*family_table(logit[:, c], Y[:, c], gold, fam_idx, n_fam)),
                   gold_only_corpus=curve(*family_table(logit[:, c], Y[:, c], gold & (enrich == 0), fam_idx, n_fam)),
                   gold_only_enrich=curve(*family_table(logit[:, c], Y[:, c], gold & (enrich == 1), fam_idx, n_fam)),
                   all_labels_weak=curve(*family_table(logit[:, c], Y[:, c], allrows, fam_idx, n_fam)))
        res['classes'][name] = sub
    os.makedirs(a.out, exist_ok=True)
    jp = os.path.join(a.out, 'PRECISION_COVERAGE_current_model.json')
    json.dump(res, open(jp, 'w'), indent=1)

    md = ['# Precision-coverage (val only, family-level, raw logits)', '',
          'checkpoints: ' + ', '.join('%s (%s)' % (c['path'], c['sha256'][:12]) for c in ck_info),
          'val: %s sha256 %s, %d rows, %d families' % (res['val_path'], res['val_sha256'][:12], len(ds), n_fam), '',
          '| class | view | gold pos fam | gold neg fam | CP>=0.90 (thr / recall / alerts) | CP>=0.95 | CP>=0.98 |',
          '|---|---|---|---|---|---|---|']
    for name, sub in res['classes'].items():
        for view in ('gold_only', 'gold_only_corpus', 'all_labels_weak'):
            v = sub[view]
            cells = []
            for lv in LEVELS:
                s = v['summary']['cp>=%.2f' % lv]
                cells.append('not reached' if isinstance(s, str) else '%.2f / %.3f / %d' % (s['threshold'], s['recall'], s['alerts']))
            md.append('| %s | %s%s | %d | %d | %s |' % (name, view, ' (UNRELIABLE: <30 pos or 0 neg)' if v['unreliable'] else '',
                                                       v['pos_families'], v['neg_families'], ' | '.join(cells)))
    open(os.path.join(a.out, 'PRECISION_COVERAGE_current_model.md'), 'w').write('\n'.join(md) + '\n')
    print('\n'.join(md), flush=True)
    print('wrote', jp, '(%.0fs total)' % (time.time() - t0), flush=True)


if __name__ == '__main__':
    main()

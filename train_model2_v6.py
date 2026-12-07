#!/usr/bin/env python3
"""
train_model2_v6.py  (ban 2, 2026-11-13: sua REVIEW_EVAL B3/B4/B5/M3/M5/M6/M7 + red-team C104 + DIRECTOR_LOG D8)
================================================================================
Huan luyen lai Model 2 (ModelAdapted_BilinearAttention_FFT_RoPE_FINAL_v5_22, KHONG sua kien truc,
nap qua train_gold_slices.build_model('baseline')) va cham TRUNG THUC.

DU LIEU GOLD
  --data dataset_v6.csv (build_dataset_v6.py >= 6.2): label, weight, fold (0-4 CV, -1 chi train, -2 conflict),
         group_id (cum union-find = cum bootstrap + don vi chia fold), row_id, gold_outside_slice, ...
  --gold-ref <thu muc dataset_v6> (mac dinh = thu muc cua --data): MANIFEST.json, split.json, file_groups.csv,
         gold_lines.csv, dedup_members.csv -> bang DAU-CUOI theo DONG VANG (B3).
  --legacy: --data la handlabel_slices.csv kieu cu (nhan train = gold_match). Fold/cum = NHOM cua file trong
         --gold-ref (file_groups.csv; khong co thi split.json file_group + file_dedup.csv kept_as). File khong
         co nhom -> BO; khong bao gio crc32 (B4). Cham tren CUNG don vi dong vang, cung dinh nghia vang.

BANG DAU-CUOI (don vi = dong vang; moi dong vang vao DUNG MOT o)
  covered | miss | conflict_only | excluded_train_only | excluded_not_scored. Diem = max diem OOF cua cac slice
  phu dong do (ban trung da gop -> diem cua dai dien nhom). R_e2e = trung / (covered + miss).
  AP_e2e = sum_t dR(t) * P(t): dR chi tu dong vang DUOC PHU, chia cho TONG dong vang (ke ca bo sot) -> bo sot
  khong bao gio duoc diem (M6). P(t) = do chinh xac cua bo bao dong = moi slice pipeline (thanh vien dedup)
  da cham, nhan = slice chua dong vang cung lop (cung dinh nghia cho cu va moi).

BO TEST DOC LAP (B5)
  Khong co mac dinh. --test <csv> --test-manifest (mac dinh indep_split_v1/DEV.json: danh sach file + sha256).
  Dong cua file LOCK bi bo TRUOC moi tinh toan. File nao trung ten/sha256 voi LOCK.json hoac sha256/md5 chuan
  hoa voi --sealed-hashes (sealed_test_v1/sealed_hashes.txt) -> DUNG. LOCK chi mo voi --final-eval (kiem
  LOCK.sha256, SEAL, EVAL_LOG.md phai co dong chua --run-name TRUOC). Cum bootstrap = cluster cua manifest (M5).
  Bang chinh = DON VI tu *_labels.json: CGT (contract, lop DASP), SCRUBD (ham, RE/UX); don vi khong slice =
  bo sot; tap con theo dinh nghia HUMAN cua context_probe.py, CUNG mot ham cho slice va don vi (M7).

DUONG CO SO trong MOI bang (M3, D8): 'blind' = hoi quy logistic tren loai anchor + do dai + vi tri
  VULN_START/VULN_END (khong doc noi dung); 'prior' = chi loai anchor (ty le duong cua loai tren train).
  Kem hieu so GHEP CAP Model2 - baseline, KTC95 bootstrap theo cum.

PHUONG PHAP (trich dan):
  - Bootstrap theo cum (resample cum, khong resample dong): Field & Welsh 2007, "Bootstrapping clustered
    data", JRSS-B 69(3); Davison & Hinkley 1997, Bootstrap Methods, muc 3.8.
  - So sanh 2 he thong: bootstrap ghep cap tren cung mau (Efron & Tibshirani 1993, ch. 16; Berg-Kirkpatrick
    et al. 2012, EMNLP; Dror et al. 2018, ACL "Hitchhiker's guide to testing statistical significance in NLP").
    Chi noi "tot hon" khi KTC95 cua hieu so khong chua 0.
  - AP = tong dR*P nhu sklearn average_precision_score (khong noi suy; Davis & Goadrich 2006, ICML).
  - Dong vang khong duoc phat hien tinh la bo sot: nhu PrimeVul (Ding et al. 2024, ICSE'25) va SySeVR
    (Li et al. 2021, TDSC) bao "do phu" cua buoc trich ung vien tach khoi mo hinh.
  Chung minh tren ca tu dung: python3 train_model2_v6.py --selftest

GIAO THUC: hoc truoc --weak (tuy chon; lop chi co 1 loai nhan bi bo, C104) -> tinh chinh gold. Fold test k,
  val = fold (k+1)%5, train = con lai (+ fold -1). Epoch + nguong theo lop chon tren val. Gop 5 fold (test) va
  seed: trung binh xac suat, da so phieu.

CACH DUNG
  python3 train_model2_v6.py --selftest
  python3 train_model2_v6.py --data D/dataset_v6.csv --vocab V --seeds 42,43,44 --run-name v6_gold \\
      [--test external_benchmarks/independent_slices/independent_slices.csv] [--m2-flags '{"m2_pool":"marker"}']
  python3 train_model2_v6.py --legacy --data external_benchmarks/handlabel_slices_v5/handlabel_slices.csv \\
      --vocab external_benchmarks/handlabel_slices_v5/vocab_run.json --gold-ref D --run-name old_v5
  python3 train_model2_v6.py --compare external_benchmarks/model2_v6/old_v5 external_benchmarks/model2_v6/v6_gold
================================================================================
"""
import argparse
import collections
import csv
import hashlib
import json
import math
import os
import platform
import re
import subprocess
import sys
import time

import numpy as np
import pandas as pd

HERE = os.path.dirname(os.path.abspath(__file__))
OUT_ROOT = os.path.join(HERE, 'external_benchmarks', 'model2_v6')
INDEP = os.path.join('external_benchmarks', 'indep_split_v1')
HUMAN_CGT = {'CodeSmells', 'JiuZhou', 'SWCregistry', 'NotSoSmartC', 'EverEvolvingG'}   # nhu context_probe.py
MODEL_FILE = os.path.join(HERE, 'ModelAdapted_BilinearAttention_FFT_RoPE_FINAL_v5_22.py')
DASP_ACCEPT = {'reentrancy': ['Reentrancy'], 'arithmetic': ['IntegerUO'], 'time_manipulation': ['Timestamp'],
               'denial_of_service': ['DenialOfService', 'GasException'], 'front_running': ['TransactionOrderDependence'],
               'access_control': ['WeakAccessMod'], 'unchecked_low_level_calls': ['MishandledException', 'UnusedReturn']}
SCRUBD_ACCEPT = {'RE': ['Reentrancy'], 'UX': ['MishandledException', 'UnusedReturn']}
SKIP_LINE_STATUS = {'duplicate_file', 'excluded_sealed', 'excluded_bad_file'}
REFS = ('analyzer', 'prior', 'blind', 'tfidf')     # CRITIQUE 6.13.5: chi analyzer, prior loai, khong doc code, TF-IDF+LR
SYS = ('model',) + REFS
SCHEMA_VERSION = 'tm2v6.1'
STRATA = ('gold_outside_slice', 'seen_fn_template', 'largest_group', 'dominant_group')
TEST_PRED_COLS = (['schema', 'run', 'row', 'file_name', 'src_path', 'cluster', 'subset', 'anchor_vuln_type', 'anchor_line', 'gold_function',
                   'gold_match', 'seed', 'model_prob', 'model_pred'] + [f'{r}_{k}' for r in REFS for k in ('prob', 'pred')])
TEST_UNITS_COLS = (['schema', 'unit_id', 'subset', 'tier_stored', 'cls', 'y', 'cluster', 'cov', 'slice_rows']
                   + [f'{s}_{k}' for s in SYS for k in ('score', 'pred')])
SCHEMA = {
    'version': SCHEMA_VERSION,
    'test_pred.csv': {'row': 'chi so slice (0..n-1) sau khi loc manifest; test_units.slice_rows tro vao cot nay',
                      'cluster': 'cluster cua manifest (cum bootstrap)', 'subset': 'cgt_human|cgt_tool|cgt_solidifi|scrubd (HUMAN cua context_probe)',
                      'seed': "seed hoac 'ens' (trung binh xac suat 5 fold x seed; pred = da so phieu, moi fold dung nguong val cua no)",
                      'model_prob/pred': 'Model 2', '<moc>_prob/pred': 'chi co o dong ens; moc = ' + ','.join(REFS),
                      'gold_match': 'nhan cap contract/ham cu (bang phu), KHONG phai nhan don vi'},
    'test_units.csv': {'unit_id': 'CGT: file|lop_DASP ; SCRUBD: file|ham|RE/UX', 'y': 'nhan don vi tu *_labels.json',
                       'cov': '1 neu don vi co >= 1 slice dung loai', 'slice_rows': "cac row cua test_pred.csv (seed='ens') thuoc don vi",
                       '<he>_score': 'max <he>_prob tren slice_rows (-inf neu khong co)', '<he>_pred': 'any <he>_pred tren slice_rows'},
    'metric_definitions': {'AP_e2e': 'sum_t dR(t)*P(t), dR tu don vi duong duoc phu / TONG don vi duong; P(t) tren don vi co slice',
                           'R_e2e': 'so don vi duong co pred=1 / tong don vi duong = coverage x R_on_covered',
                           'bootstrap': 'resample cum (cluster) co hoan lai, 2000 lan, percentile 2.5/97.5; hieu so ghep cap trong cung mau'},
}
NAN = float('nan')


# ================================================================== tien ich
def md5(path):
    if not path or not os.path.exists(path):
        return None
    h = hashlib.md5()
    with open(path, 'rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''):
            h.update(b)
    return h.hexdigest()


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''):
            h.update(b)
    return h.hexdigest()


_CMT = re.compile(r'//[^\n]*|/\*.*?\*/', re.S)


def norm_md5(path):
    s = open(path, encoding='utf-8', errors='surrogateescape').read()
    return hashlib.md5(re.sub(r'\s+', '', _CMT.sub('', s)).encode('utf-8', 'surrogateescape')).hexdigest()


def _git(*args):
    try:
        return subprocess.check_output(['git', '-c', 'safe.directory=*', '-C', HERE] + list(args), text=True,
                                       stderr=subprocess.DEVNULL)
    except Exception:
        return None


def git_head():
    o = _git('rev-parse', 'HEAD')
    return o.strip() if o else None


def load_tokens(path):
    with open(path, encoding='utf-8') as f:
        v = json.load(f)
    return v.get('TOKEN', v)


def parse_ids(s):
    return np.array([int(x) for x in str(s).split(',') if x.strip().lstrip('-').isdigit()], dtype=np.int64)


def lines_of(s):
    out = set()
    for x in str(s).split(','):
        x = x.strip()
        if x and x != 'nan':
            try:
                out.add(int(float(x)))
            except ValueError:
                pass
    return out


def remapper(src_tok, dst_tok):
    if src_tok == dst_tok:
        return None
    unk = dst_tok.get('<unk>', dst_tok.get('UNK', 1))
    r = np.full(max(int(v) for v in src_tok.values()) + 1, unk, dtype=np.int64)
    for t, i in src_tok.items():
        r[int(i)] = dst_tok.get(t, unk)
    return r, unk


def blind_features(ids, vs, ve):
    """Dac trung KHONG doc noi dung (REVIEW_EVAL M3; giong shortcut_baseline.py cua phan bien)."""
    L = len(ids)
    a = np.flatnonzero(ids == vs) if vs is not None else np.zeros(0, int)
    b = np.flatnonzero(ids == ve) if ve is not None else np.zeros(0, int)
    S = int(a[0]) if len(a) else -1
    E = int(b[0]) if len(b) else -1
    return [np.log1p(L), S / max(L, 1), np.log1p(max(S, 0)), np.log1p(max(L - E, 0)) if E >= 0 else 0.0,
            float(len(a)), np.log1p(max(E - S, 0)) if E >= 0 else 0.0, float(L > 256), float(L > 512)]


def encode(series, max_len, anchor_id, end_id=None, remap=None):
    """-> (X cat quanh anchor, max id, ti le <unk>, dac trung blind tinh tren chuoi DAY DU)."""
    import train_gold_slices as G
    seqs, n_unk, n_tok, F = [], 0, 0, []
    for s in series:
        ids = parse_ids(s)
        if remap is not None:
            r, unk = remap
            ids = np.where(ids < len(r), r[np.minimum(ids, len(r) - 1)], unk)
            n_unk += int((ids == unk).sum())
        n_tok += len(ids)
        seqs.append(ids)
        F.append(blind_features(ids, anchor_id, end_id))
    mx = max((int(s.max()) for s in seqs if len(s)), default=0)
    return G.encode_sequences(seqs, max_len, anchor_id), mx, n_unk / max(n_tok, 1), np.array(F, np.float32).reshape(-1, 8)


def onehot(types_series, types_):
    a = np.zeros((len(types_series), len(types_)), dtype=np.float32)
    for i, t in enumerate(pd.Series(list(types_series)).fillna('').astype(str)):
        if t in types_:
            a[i, types_.index(t)] = 1.0
    return a


def subset_of_sources(sources):
    """Dinh nghia HUMAN cua context_probe.py: nhan nguoi <=> MOI nguon thuoc HUMAN. Dung chung cho slice va don vi."""
    s = set(sources)
    if 'SolidiFI' in s:
        return 'cgt_solidifi'
    return 'cgt_human' if s and s <= HUMAN_CGT else 'cgt_tool'


def _isnan(v):
    return isinstance(v, (float, np.floating)) and math.isnan(v)


# ================================================================== chi so cap slice
def fast_ap(y, p):
    """Average precision = sum dR*P, giong sklearn (xu ly diem bang nhau)."""
    y = np.asarray(y)
    npos = int(y.sum())
    if npos == 0 or npos == len(y):
        return NAN
    o = np.argsort(-p, kind='mergesort')
    ys, ps = y[o], p[o]
    ends = np.r_[np.flatnonzero(np.diff(ps)), len(ps) - 1]
    tps = np.cumsum(ys)[ends]
    return float(np.sum(np.diff(np.r_[0.0, tps / npos]) * (tps / (ends + 1))))


def best_f1_threshold(y, p):
    o = np.argsort(-p, kind='mergesort')
    ys, ps = y[o], p[o]
    ends = np.r_[np.flatnonzero(np.diff(ps)), len(ps) - 1]
    tps = np.cumsum(ys)[ends]
    prec, rec = tps / (ends + 1), tps / max(y.sum(), 1)
    f1 = 2 * prec * rec / np.maximum(prec + rec, 1e-9)
    return float(ps[ends[int(f1.argmax())]])


def class_thresholds(yv, pv, cls_v, classes, min_pos):
    glob = best_f1_threshold(yv, pv) if 0 < yv.sum() < len(yv) else 0.5
    th = {}
    for c in classes:
        m = cls_v == c
        th[c] = best_f1_threshold(yv[m], pv[m]) if (yv[m].sum() >= min_pos and (1 - yv[m]).sum() >= 1) else glob
    return th, glob


def prf(y, pred):
    tp = int((pred & (y == 1)).sum())
    npred, npos = int(pred.sum()), int((y == 1).sum())
    p = tp / npred if npred else NAN
    r = tp / npos if npos else NAN
    f = 2 * p * r / (p + r) if (npred and npos and p + r > 0) else (0.0 if npos else NAN)
    return p, r, f


def core(y, p, pred, cls, classes):
    out, aps, f1s = {}, [], []
    for c in classes:
        m = cls == c
        if not m.any():
            continue
        ap = fast_ap(y[m], p[m])
        pp, rr, ff = prf(y[m], pred[m])
        out[f'{c}|AP'], out[f'{c}|P'], out[f'{c}|R'], out[f'{c}|F1'] = ap, pp, rr, ff
        if not math.isnan(ap):
            aps.append(ap)
            f1s.append(ff)
    pp, rr, ff = prf(y, pred)
    out['micro|AP'], out['micro|P'], out['micro|R'], out['micro|F1'] = fast_ap(y, p), pp, rr, ff
    out['macro|AP'] = float(np.mean(aps)) if aps else NAN
    out['macro|F1'] = float(np.mean(f1s)) if f1s else NAN
    return out


def _with_refs(results, keep):
    """results = {'model': {...}, 'blind': {...}} -> phang, hau to @ten, va hieu so model - ten."""
    out = dict(results['model'])
    for name, r in results.items():
        if name == 'model':
            continue
        out.update({f'{k}@{name}': v for k, v in r.items()})
        for k, v in results['model'].items():
            c, m = k.split('|')
            if m in keep:
                o = r.get(k, NAN)
                out[f'{c}|d{m}@{name}'] = v - o if not (_isnan(v) or _isnan(o)) else NAN
    return out


def core_sys(y, systems, cls, classes):
    return _with_refs({k: core(y, p, q, cls, classes) for k, (p, q) in systems.items()}, ('AP', 'F1'))


def cluster_index(clusters):
    uc, inv = np.unique(np.asarray(clusters).astype(str), return_inverse=True)
    order = np.argsort(inv, kind='mergesort')
    bounds = np.r_[0, np.cumsum(np.bincount(inv, minlength=len(uc)))]
    return uc, [order[bounds[i]:bounds[i + 1]] for i in range(len(uc))]


def _percentiles(acc, n_boot):
    return {k: [float(np.percentile(v, 2.5)), float(np.percentile(v, 97.5))] for k, v in acc.items() if len(v) >= 0.5 * n_boot}


def _pvals(acc, n_boot):
    """p hai phia cua hieu so ghep cap tu phan phoi bootstrap (Efron & Tibshirani 1993, 16.4): 2*min(P(d<=0), P(d>=0))."""
    out = {}
    for k, v in acc.items():
        if '|d' in k and len(v) >= 0.5 * n_boot:
            v = np.asarray(v)
            out[k] = float(min(1.0, 2 * min((v <= 0).mean(), (v >= 0).mean())))
    return out


def holm(pvals):
    """Holm 1979 step-down: {ten: p} -> {ten: p da hieu chinh}."""
    ks = sorted(pvals, key=lambda k: pvals[k])
    m, run, out = len(ks), 0.0, {}
    for i, k in enumerate(ks):
        run = max(run, min(1.0, (m - i) * pvals[k]))
        out[k] = run
    return out


# ---------------- bao cao bo sung (IMBALANCE.md 6: F1 --report-nap, F2 --report-classes); MAC DINH TAT
REPORT = {'nap': False, 'classes': []}
# CLASS_DROP_PREREG_v2 5.2: LOAI = bo moi dong cua lop (train, OOF, test_pred, test_units); HA = train binh thuong, khong vao so chinh
CLASS_POLICY = {'drop': set(), 'demote': set()}


def op_points(pos_scores, n_pos_total, pool_y, pool_s, p_min=0.5, fpr_max=0.01):
    """Diem van hanh kieu PrimeVul VD-S (Ding et al. 2024): R@P>=p_min va FNR@FPR<=fpr_max.
    Recall tinh tren TONG duong (bo sot khong bao gio truy hoi); P va FPR tinh tren bo bao dong."""
    if n_pos_total == 0 or len(pool_s) == 0:
        return NAN, NAN
    order = np.argsort(-pool_s, kind='mergesort')
    ss, sy = pool_s[order], pool_y[order]
    ts = np.unique(ss)[::-1]
    k = np.searchsorted(-ss, -ts, side='right')
    tp = np.cumsum(sy)[k - 1]
    prec, fpr = tp / k, (k - tp) / max(int((pool_y == 0).sum()), 1)
    ps = np.sort(pos_scores)
    rec = (len(ps) - np.searchsorted(ps, ts, side='left')) / n_pos_total
    ok, okf = prec >= p_min, fpr <= fpr_max
    return (float(rec[ok].max()) if ok.any() else 0.0), (float(1 - rec[okf].max()) if okf.any() else 1.0)


def kish_neff(clusters_of_pos):
    """Kish n_eff cua duong theo cum: (sum m_c)^2 / sum m_c^2."""
    _, m = np.unique(np.asarray(clusters_of_pos).astype(str), return_counts=True)
    return float(m.sum() ** 2 / (m ** 2).sum()) if len(m) else 0.0


def pr_curve(pos_scores, n_pos_total, pool_y, pool_s, max_pts=200):
    """Diem PR (recall tren TONG duong), kem pi; giam mau con <= max_pts."""
    if n_pos_total == 0 or len(pool_s) == 0:
        return None
    order = np.argsort(-pool_s, kind='mergesort')
    ss, sy = pool_s[order], pool_y[order]
    ts = np.unique(ss)[::-1]
    k = np.searchsorted(-ss, -ts, side='right')
    tp = np.cumsum(sy)[k - 1]
    ps = np.sort(pos_scores)
    rec = (len(ps) - np.searchsorted(ps, ts, side='left')) / n_pos_total
    ix = np.unique(np.linspace(0, len(ts) - 1, min(max_pts, len(ts))).astype(int))
    return {'recall': rec[ix].round(4).tolist(), 'precision': (tp / k)[ix].round(4).tolist(),
            'threshold': ts[ix].round(5).tolist(), 'pi': float(pool_y.mean())}


def rank_norm(p, cls):
    """Chuan hoa thu hang TRONG lop: diem -> phan vi (hang trung binh / n_c)."""
    from scipy.stats import rankdata
    out = np.zeros(len(p))
    for c in np.unique(cls):
        m = cls == c
        out[m] = rankdata(p[m]) / m.sum()
    return out


def _nap(row):
    ap, pr = row.get('AP', NAN), row.get('AP@prior', NAN)
    if not (_isnan(ap) or _isnan(pr)) and pr < 1:
        row['nAP'], row['pi'] = (ap - pr) / (1 - pr), pr      # nAP am giu nguyen, khong cat ve 0


def extra_slice_reports(res, y, p, cls, clusters, refs):
    """F1: nAP = (AP - AP_prior)/(1 - AP_prior) (cap slice AP_prior = pi), R@P50, FNR@FPR1%, Kish n_eff, PR.
    F2: macro / micro CHI tren lop chung nhan; micro in kem prior va ban chuan hoa thu hang trong lop."""
    if REPORT['nap']:
        for c, row in res['classes'].items():
            if c == 'macro':
                continue
            m = (cls == c) if c != 'micro' else np.ones(len(y), bool)
            _nap(row)
            row['R@P50'], row['FNR@FPR1'] = op_points(p[m][y[m] == 1], int(y[m].sum()), y[m], p[m])
            row['n_pos_eff_kish'] = kish_neff(clusters[m & (y == 1)])
            row['pr_curve'] = pr_curve(p[m][y[m] == 1], int(y[m].sum()), y[m], p[m])
    cc = [c for c in REPORT['classes'] if c in res['classes'] and c not in CLASS_POLICY['demote'] and c not in CLASS_POLICY['drop']]
    if cc:
        rows = [res['classes'][c] for c in cc]
        mk = np.isin(cls, cc)
        out = {'classes': cc, 'macro_AP': float(np.nanmean([r.get('AP', NAN) for r in rows])),
               'micro_AP': fast_ap(y[mk], p[mk]), 'micro_AP_rank_norm': fast_ap(y[mk], rank_norm(p[mk], cls[mk])),
               'note': 'micro khong phai so tieu de (IMBALANCE 5)'}
        if 'prior' in refs:
            out['micro_AP_prior'] = fast_ap(y[mk], refs['prior'][0][mk])
            out['macro_AP_prior'] = float(np.nanmean([r.get('AP@prior', NAN) for r in rows]))
        if REPORT['nap']:
            out['macro_nAP'] = float(np.nanmean([r.get('nAP', NAN) for r in rows]))
        res['certified'] = out
    return res


def extra_unit_reports(res, U0, P0, classes, accept):
    if REPORT['nap']:
        for c, row in res['classes'].items():
            if c == 'macro':
                continue
            mu = (U0['cls'] == c) if c != 'micro' else np.ones(len(U0['y']), bool)
            mp = (np.ones(len(P0['y']), bool) if c == 'micro' else
                  np.isin(P0['cls'], list(accept[c])) if accept is not None else (P0['cls'] == c))
            cp = (U0['y'][mu] == 1) & U0['cov'][mu]
            npos = int(U0['y'][mu].sum())
            _nap(row)
            row['R@P50'], row['FNR@FPR1'] = op_points(U0['score'][mu][cp], npos, P0['y'][mp], P0['score'][mp])
            row['n_pos_eff_kish'] = kish_neff(U0['clu'][mu][U0['y'][mu] == 1])
            row['pr_curve'] = pr_curve(U0['score'][mu][cp], npos, P0['y'][mp], P0['score'][mp])
    cc = [c for c in REPORT['classes'] if c in res['classes'] and c not in CLASS_POLICY['demote'] and c not in CLASS_POLICY['drop']]
    if cc:
        rows = [res['classes'][c] for c in cc]
        res['certified'] = {'classes': cc, 'macro_AP': float(np.nanmean([r.get('AP', NAN) for r in rows])),
                            'macro_R': float(np.nanmean([r.get('R', NAN) for r in rows])),
                            'macro_AP_prior': float(np.nanmean([r.get('AP@prior', NAN) for r in rows])),
                            **({'macro_nAP': float(np.nanmean([r.get('nAP', NAN) for r in rows]))} if REPORT['nap'] else {})}
    return res


def print_extra(res):
    if not (REPORT['nap'] or REPORT['classes']):
        return
    if REPORT['nap']:
        print(f"  {'lop':26s} {'pi':>5s} {'nAP':>6s} {'R@P50':>5s} {'FNR@FPR1':>8s} {'n_eff':>6s}   (FPR/P tren am CHUA xac minh neu la sealed)")
        for c, r in res['classes'].items():
            if c != 'macro':
                print(f"  {c[:26]:26s} {_f(r.get('pi', NAN))} {_f(r.get('nAP', NAN)):>6s} {_f(r.get('R@P50', NAN))} "
                      f"{_f(r.get('FNR@FPR1', NAN)):>8s} {r.get('n_pos_eff_kish', 0):6.1f}")
    if 'certified' in res:
        print('  [lop chung nhan] ' + ', '.join(f'{k}={_f(v) if isinstance(v, float) else v}' for k, v in res['certified'].items()))


def vs_strongest(res, pv, metric='AP', alpha=0.05):
    """CRITIQUE 6.13.5: so voi moc MANH NHAT (diem cao nhat) cua tung lop; 'tot hon' khi KTC95 hieu so khong chua 0
    VA p Holm (qua cac lop dinh luong, khong tinh lop chi mo ta) < alpha."""
    raw = {}
    for c, row in res['classes'].items():
        cand = [(row.get(f'{metric}@{r}', NAN), r) for r in REFS if not _isnan(row.get(f'{metric}@{r}', NAN))]
        if not cand:
            continue
        best = max(cand)[1]
        ci = row.get(f'd{metric}@{best}_ci95')
        row['vs_strongest'] = {'baseline': best, 'baseline_' + metric: row.get(f'{metric}@{best}'), 'delta': row.get(f'd{metric}@{best}'),
                               'ci95': ci, 'p': pv.get(f'{c}|d{metric}@{best}')}
        if c in CLASS_POLICY['demote']:
            row['demoted'] = True        # HA: van in, KHONG vao Holm / so chinh
        if c not in ('micro', 'macro') and not row.get('descriptive_only') and row['vs_strongest']['p'] is not None \
                and c not in CLASS_POLICY['demote']:
            raw[c] = row['vs_strongest']['p']
    adj = holm(raw)
    for c, row in res['classes'].items():
        v = row.get('vs_strongest')
        if v is None:
            continue
        v['p_holm'] = adj.get(c)
        ok_ci = bool(v['ci95'] and v['ci95'][0] > 0)
        # lop chi mo ta (< 30 cum duong) va micro/macro khong vao Holm -> KHONG bao gio 'tot hon' (chi mo ta)
        v['better'] = bool(ok_ci and v['p_holm'] is not None and v['p_holm'] < alpha)
        v['descriptive'] = c not in raw
    res['holm_classes'] = sorted(raw)
    return res


def bootstrap(y, p, pred, cls, clusters, classes, n_boot, seed=0, refs=None, return_p=False):
    """KTC95 bootstrap theo CUM (Field & Welsh 2007). refs -> KTC cua hieu so ghep cap trong cung mau lai."""
    uc, groups = cluster_index(clusters)
    rng = np.random.default_rng(seed)
    acc = collections.defaultdict(list)
    for _ in range(n_boot):
        ix = np.concatenate([groups[i] for i in rng.integers(0, len(uc), len(uc))])
        systems = {'model': (p[ix], pred[ix]), **{k: (rp[ix], rq[ix]) for k, (rp, rq) in (refs or {}).items()}}
        for k, v in core_sys(y[ix], systems, cls[ix], classes).items():
            if not _isnan(v):
                acc[k].append(v)
    return (_percentiles(acc, n_boot), _pvals(acc, n_boot)) if return_p else _percentiles(acc, n_boot)


def evaluate(y, p, pred, cls, clusters, certain_neg, classes, n_boot, uncovered=None, min_pos_groups=30, refs=None):
    """Bang cap slice (+ baseline). uncovered (tuy chon): don vi duong khong co slice; khi do bang e2e coi MOI slice
    la 1 don vi (chi dung khi don vi = slice; GOLD dung bang dong vang)."""
    y, p, pred = np.asarray(y).astype(np.int64), np.asarray(p, float), np.asarray(pred).astype(bool)
    cls, clusters = np.asarray(cls).astype(str), np.asarray(clusters).astype(str)
    refs = refs or {}
    pt = core_sys(y, {'model': (p, pred), **refs}, cls, classes)
    ci, pv = bootstrap(y, p, pred, cls, clusters, classes, n_boot, refs=refs, return_p=True) if n_boot else ({}, {})
    res = {'n': int(len(y)), 'n_pos': int(y.sum()), 'classes': {}}
    for c in classes + ['micro', 'macro']:
        m = (cls == c) if c in classes else np.ones(len(y), bool)
        if c in classes and not m.any():
            continue
        row = {k.split('|', 1)[1]: v for k, v in pt.items() if k.startswith(c + '|')}
        row.update({k.split('|', 1)[1] + '_ci95': v for k, v in ci.items() if k.startswith(c + '|')})
        if c != 'macro':
            row['n'] = int(m.sum())
            row['n_pos'] = int(y[m].sum())
            row['n_pos_clusters'] = int(len(np.unique(clusters[m & (y == 1)])))
            row['base_rate'] = float(y[m].mean()) if m.any() else NAN
            cn = m & np.asarray(certain_neg).astype(bool)
            row['FPR_certain_neg'] = float(pred[cn].mean()) if cn.any() else NAN
            row['n_certain_neg'] = int(cn.sum())
            row['descriptive_only'] = row['n_pos_clusters'] < min_pos_groups
        res['classes'][c] = row
    if refs:
        vs_strongest(res, pv)
    if REPORT['nap'] or REPORT['classes']:
        extra_slice_reports(res, y, p, cls, clusters, refs)
    if uncovered is not None and len(uncovered):
        n_u = len(uncovered)
        U = {'y': np.r_[y, np.ones(n_u, np.int64)], 'score': np.r_[p, np.full(n_u, -np.inf)],
             'pred': np.r_[pred, np.zeros(n_u, bool)], 'cov': np.r_[np.ones(len(y), bool), np.zeros(n_u, bool)],
             'cls': np.r_[cls, uncovered['cls'].astype(str).values], 'clu': np.r_[clusters, uncovered['_cluster'].astype(str).values]}
        P = {'y': y, 'score': p, 'pred': pred, 'cls': cls, 'clu': clusters}
        e2e = unit_table({'model': (U, P)}, classes, None, n_boot)
        res['end_to_end'] = e2e
        for c in classes:
            if c in res['classes'] and c in e2e['classes']:
                res['classes'][c]['coverage'] = e2e['classes'][c]['coverage']
    return res


# ================================================================== chi so theo DON VI (dau-cuoi)
def ap_e2e(cov_pos_scores, n_pos_total, pool_y, pool_s):
    """AP = sum_t dR(t) * P(t). dR chi tu don vi duong DUOC PHU, mau so = TONG duong (ke ca bo sot);
    P(t) = do chinh xac cua bo bao dong o nguong t. Bo sot khong bao gio duoc diem (M6)."""
    if n_pos_total == 0:
        return NAN
    if len(cov_pos_scores) == 0:
        return 0.0
    o = np.argsort(-pool_s, kind='mergesort')
    ps, cy = pool_s[o], np.cumsum(pool_y[o])
    ts, cnt = np.unique(cov_pos_scores, return_counts=True)
    k = np.searchsorted(-ps, -ts, side='right')
    prec = np.where(k > 0, cy[np.maximum(k, 1) - 1] / np.maximum(k, 1), 0.0)
    return float(np.sum(cnt * prec) / n_pos_total)


def unit_core(U, P, classes, accept):
    """U: don vi (y, score, pred, cov, cls); P: bo bao dong (y, score, pred, cls).
    accept[c] = cac loai slice cua lop c trong P; None -> P la chinh cac don vi (so theo cls)."""
    out, aps, rs = {}, [], []

    def one(mu, mp):
        y, cov, s, q = U['y'][mu], U['cov'][mu], U['score'][mu], U['pred'][mu]
        npos = int(y.sum())
        cp = (y == 1) & cov
        hit = int((cp & q).sum())
        py, pq = P['y'][mp], P['pred'][mp]
        nal = int(pq.sum())
        prec = float(py[pq].mean()) if nal else NAN
        rec = hit / npos if npos else NAN
        f1 = 2 * prec * rec / (prec + rec) if (nal and npos and prec + rec > 0) else (0.0 if npos else NAN)
        neg = y == 0
        ncov = int(cp.sum())
        # CRITIQUE 6.13.6: R_e2e = do phu anchor x recall cua mo hinh tren don vi duoc phu (dong nhat: hit/npos)
        return {'AP': ap_e2e(s[cp], npos, py.astype(float), P['score'][mp]), 'R': rec, 'P': prec, 'F1': f1,
                'coverage': ncov / npos if npos else NAN, 'R_on_covered': hit / ncov if ncov else NAN,
                'FPR_neg_units': float(q[neg].mean()) if neg.any() else NAN}
    for c in classes:
        mu = U['cls'] == c
        if not mu.any():
            continue
        mp = np.isin(P['cls'], list(accept[c])) if accept is not None else (P['cls'] == c)
        r = one(mu, mp)
        out.update({f'{c}|{k}': v for k, v in r.items()})
        if not _isnan(r['AP']):
            aps.append(r['AP'])
            rs.append(r['R'])
    out.update({f'micro|{k}': v for k, v in one(np.ones(len(U['y']), bool), np.ones(len(P['y']), bool)).items()})
    out['macro|AP'] = float(np.mean(aps)) if aps else NAN
    out['macro|R'] = float(np.mean(rs)) if rs else NAN
    return out


def _take(D, ix):
    return {k: v[ix] for k, v in D.items()}


def _cluster_lists(clu, uc_pos):
    g = [[] for _ in range(len(uc_pos))]
    for i, c in enumerate(clu):
        g[uc_pos[c]].append(i)
    return [np.array(x, int) for x in g]


def unit_table(systems, classes, accept, n_boot, seed=0, min_pos_groups=30):
    """systems = {'model': (U, P), 'blind': (U, P), ...} (cung don vi, cung cum). Diem + KTC95 bootstrap theo cum
    (cum chung cua don vi va bo bao dong), kem hieu so ghep cap model - baseline."""
    names = list(systems)
    pt = _with_refs({k: unit_core(U, P, classes, accept) for k, (U, P) in systems.items()}, ('AP', 'R', 'F1'))
    U0, P0 = systems['model']
    ci, pv = {}, {}
    if n_boot:
        uc = np.union1d(np.unique(U0['clu'].astype(str)), np.unique(P0['clu'].astype(str)))
        pos = {c: i for i, c in enumerate(uc)}
        gl = {k: (_cluster_lists(U['clu'].astype(str), pos), _cluster_lists(P['clu'].astype(str), pos)) for k, (U, P) in systems.items()}
        rng = np.random.default_rng(seed)
        acc = collections.defaultdict(list)
        cat = lambda g, s: np.concatenate([g[i] for i in s]) if len(s) else np.zeros(0, int)
        for _ in range(n_boot):
            s = rng.integers(0, len(uc), len(uc))
            r = _with_refs({k: unit_core(_take(systems[k][0], cat(gl[k][0], s)), _take(systems[k][1], cat(gl[k][1], s)), classes, accept)
                            for k in names}, ('AP', 'R', 'F1'))
            for k, v in r.items():
                if not _isnan(v):
                    acc[k].append(v)
        ci, pv = _percentiles(acc, n_boot), _pvals(acc, n_boot)
    res = {'n_units': int(len(U0['y'])), 'n_pos_units': int(U0['y'].sum()), 'n_alarm_pool': int(len(P0['y'])), 'classes': {}}
    for c in classes + ['micro', 'macro']:
        mu = (U0['cls'] == c) if c in classes else np.ones(len(U0['y']), bool)
        if c in classes and not mu.any():
            continue
        row = {k.split('|', 1)[1]: v for k, v in pt.items() if k.startswith(c + '|')}
        row.update({k.split('|', 1)[1] + '_ci95': v for k, v in ci.items() if k.startswith(c + '|')})
        if c != 'macro':
            yy = U0['y'][mu]
            row['n_units'] = int(mu.sum())
            row['n_pos'] = int(yy.sum())
            row['n_pos_covered'] = int((yy.astype(bool) & U0['cov'][mu]).sum())
            row['n_pos_miss'] = row['n_pos'] - row['n_pos_covered']
            row['n_pos_clusters'] = int(len(np.unique(U0['clu'][mu][yy == 1])))
            row['descriptive_only'] = row['n_pos_clusters'] < min_pos_groups
        res['classes'][c] = row
    if len(systems) > 1:
        vs_strongest(res, pv)
    if REPORT['nap'] or REPORT['classes']:
        extra_unit_reports(res, U0, P0, classes, accept)
    return res


# ================================================================== GOLD: nhom, fold, dong vang
def load_ref(ref_dir):
    """Doc dau ra build_dataset_v6 (--gold-ref)."""
    R = {'dir': ref_dir}
    man = os.path.join(ref_dir, 'MANIFEST.json')
    R['manifest'] = json.load(open(man)) if os.path.exists(man) else {}
    # REVIEW_PIPELINE 17 MINOR 2: ban dung PLUMBING (cong blockspan bi noi long) KHONG bao gio duoc train/cham
    if 'PLUMBING' in str(R['manifest'].get('purpose', '')).upper():
        raise SystemExit(f"--gold-ref {ref_dir}: MANIFEST purpose = '{R['manifest'].get('purpose')}' -> ban PLUMBING, tu choi")
    R['tol'] = R['manifest'].get('params', {}).get('timestamp_tolerance', {'Timestamp': 1})
    R['file_group'], R['file_fold'], R['kept_as'], R['dropped'] = {}, {}, {}, set()
    fg = os.path.join(ref_dir, 'file_groups.csv')
    if os.path.exists(fg):                     # >= 6.2: moi file dau vao
        for r in pd.read_csv(fg).itertuples(index=False):
            if str(r.status).startswith('excluded'):
                R['dropped'].add(r.file_name)
                continue
            if str(r.status) == 'duplicate':
                R['dropped'].add(r.file_name)
                R['kept_as'][r.file_name] = r.kept_as
            if isinstance(r.group_id, str) and r.group_id:
                R['file_group'][r.file_name] = r.group_id
                R['file_fold'][r.file_name] = int(r.fold)
        R['groups_source'] = 'file_groups.csv'
    else:
        sp = os.path.join(ref_dir, 'split.json')
        if not os.path.exists(sp):
            raise SystemExit(f'--gold-ref {ref_dir}: thieu file_groups.csv va split.json')
        R['file_group'] = json.load(open(sp)).get('file_group', {})
        fd = os.path.join(ref_dir, 'file_dedup.csv')
        if os.path.exists(fd):
            for r in pd.read_csv(fd).itertuples():
                R['dropped'].add(r.file_name)
                if isinstance(r.kept_as, str) and r.kept_as:
                    R['kept_as'][r.file_name] = r.kept_as
        R['groups_source'] = 'split.json+file_dedup.csv'
    d = pd.read_csv(os.path.join(ref_dir, 'dataset_v6.csv'), usecols=lambda c: c in ('group_id', 'fold', 'source'), low_memory=False)
    if 'source' in d:
        d = d[d['source'] == 'gold_handlabel']
    cvd = d[d['fold'] >= 0]
    R['group_fold'] = cvd.groupby('group_id')['fold'].agg(lambda s: int(s.mode().iloc[0])).to_dict()
    R['group_multi_fold'] = int((cvd.groupby('group_id')['fold'].nunique() > 1).sum())
    gl = os.path.join(ref_dir, 'gold_lines.csv')
    R['gold_lines'] = pd.read_csv(gl, low_memory=False) if os.path.exists(gl) else None
    dm = os.path.join(ref_dir, 'dedup_members.csv')
    R['members'] = pd.read_csv(dm, low_memory=False) if os.path.exists(dm) else None
    R['md5'] = {f: md5(os.path.join(ref_dir, f)) for f in ('split.json', 'file_groups.csv', 'gold_lines.csv', 'dedup_members.csv',
                                                           'file_dedup.csv', 'dataset_v6.csv', 'MANIFEST.json')}
    return R


def group_of_file(R, n):
    if n in R['file_group']:
        return R['file_group'][n]
    return R['file_group'].get(R['kept_as'].get(n, n))


def legacy_folds(file_names, R):
    """B4: fold file cu = fold CV cua NHOM (qua kept_as). Khong nhom -> None (bo). Nhom khong co dong CV -> -1."""
    grp, fold = [], []
    for n in file_names:
        g = group_of_file(R, n)
        grp.append(g)
        fold.append(None if g is None else R['group_fold'].get(g, -1))
    return grp, fold


def covers(slice_lines, line, slice_type, tol):
    t = tol.get(slice_type, 0)
    return any((line + d) in slice_lines for d in range(-t, t + 1))


def _agg(sc):
    """sc: list of {sys: (score, pred)} -> {sys_score: max, sys_pred: any}."""
    out = {}
    for s in SYS:
        if sc and s not in sc[0]:
            continue
        if sc:
            out[f'{s}_score'] = max(x[s][0] for x in sc)
            out[f'{s}_pred'] = int(any(x[s][1] for x in sc))
        else:
            out[f'{s}_score'], out[f'{s}_pred'] = -np.inf, 0
    return out


def gold_line_units(R, scored, legacy_rows=None):
    """Moi dong vang (file giu lai) -> dung 1 o. scored: {row_id: {sys: (score, pred)}} cua dong CV da cham.
    v6: gold_lines.csv (group_row_ids, status cua builder). legacy: tu tinh phu tren chinh slice cu (cung vang)."""
    gl = R['gold_lines']
    if gl is None:
        return None, {'error': 'gold_lines.csv khong co trong --gold-ref (can build_dataset_v6 >= 6.1)'}
    n_skip = int(gl['status'].isin(SKIP_LINE_STATUS).sum())
    gl = gl[~gl['status'].isin(SKIP_LINE_STATUS)].reset_index(drop=True)
    by_file = collections.defaultdict(list)
    if legacy_rows is not None:
        for r in legacy_rows[['row_id', 'file_name', 'anchor_vuln_type', '_lines', 'fold']].to_dict('records'):
            by_file[r['file_name']].append(r)
    rows = []
    for g in gl.to_dict('records'):
        acc = set(str(g['accept']).split('|'))
        line = int(g['line'])
        if CLASS_POLICY['drop'] and acc <= CLASS_POLICY['drop']:
            rows.append({'unit_id': f"{g['file_name']}|{line}", 'file_name': g['file_name'], 'line': line, 'cls': str(g['class']),
                         'accept': str(g['accept']), 'cluster': str(g['unit_group_id']), 'unit_fold': int(g['unit_fold']),
                         'ref_status': g['status'], 'stratum': str(g.get('stratum', 'eval')) if not pd.isna(g.get('stratum', 'eval')) else 'eval',
                         'reason': 'class_dropped', 'status': 'excluded_dropped_class', **_agg([])})
            continue
        if legacy_rows is None:
            ids = [x for x in str(g['group_row_ids']).split('|') if x and x != 'nan']
            sc = [scored[i] for i in ids if i in scored]
            # REVIEW_EVAL 6.1 (builder 6.4.4): trong tang 'eval', dong conflict / label0 khong co diem -> bo sot (diem 0), dem rieng
            in_eval = str(g.get('stratum', 'eval')) == 'eval'
            st = ('covered' if sc else
                  ('miss_conflict' if in_eval else 'conflict_only') if g['status'] == 'conflict' else
                  'miss_label0' if g['status'] == 'covered_by_label0_group' else
                  'excluded_train_only' if g['status'] == 'covered_train_only' else 'miss' if g['status'] == 'uncovered' else 'excluded_not_scored')
        else:
            cand = [r for r in by_file.get(g['file_name'], []) if r['anchor_vuln_type'] in acc and covers(r['_lines'], line, r['anchor_vuln_type'], R['tol'])]
            sc = [scored[r['row_id']] for r in cand if r['row_id'] in scored]
            st = 'covered' if sc else ('excluded_train_only' if cand and all(r['fold'] == -1 for r in cand) else
                                       'excluded_not_scored' if cand else 'miss')
        rec = {'unit_id': f"{g['file_name']}|{line}", 'file_name': g['file_name'], 'line': line, 'cls': str(g['class']),
               'accept': str(g['accept']), 'cluster': str(g['unit_group_id']), 'unit_fold': int(g['unit_fold']),
               'ref_status': g['status'], 'stratum': str(g.get('stratum', 'eval')) if not pd.isna(g.get('stratum', 'eval')) else 'eval', 'reason': '' if pd.isna(g['reason']) else str(g['reason']), 'status': st, **_agg(sc)}
        rows.append(rec)
    U = pd.DataFrame(rows)
    cnt = {'total_lines': int(len(U)), 'skipped_ref_status': n_skip,
           'by_status': {k: int(v) for k, v in U['status'].value_counts().items()} if len(U) else {},
           'by_class_status': {c: {k: int(v) for k, v in g['status'].value_counts().items()} for c, g in U.groupby('cls')} if len(U) else {}}
    if sum(cnt['by_status'].values()) != cnt['total_lines']:     # moi dong vang dung 1 o
        raise SystemExit('B3: tong o dong vang != tong dong vang')
    return U, cnt


def gold_alarm_pool(R, scored, row_cluster, legacy_rows=None):
    """Bo bao dong = MOI slice pipeline (thanh vien dedup) trong file giu lai, da cham. Nhan = slice chua dong vang
    cung lop (dinh nghia v6) - cung cho cu va moi."""
    out = []
    if legacy_rows is None:
        M = R['members']
        if M is None:
            return None, 'dedup_members.csv khong co -> khong tinh duoc P cua bo bao dong'
        lab = 'member_gold_in_slice_v6' if 'member_gold_in_slice_v6' in M else 'member_label'
        for r in M.to_dict('records'):
            s = scored.get(r['group_row_id'])
            if s is None or r['file_name'] in R['dropped']:
                continue
            out.append({'cls': r['anchor_vuln_type'], 'y': int(r[lab]), 'cluster': row_cluster.get(r['group_row_id'], ''),
                        **{f'{k}_score': s[k][0] for k in s}, **{f'{k}_pred': int(s[k][1]) for k in s}})
        return pd.DataFrame(out), None
    gold = collections.defaultdict(list)
    gl = R['gold_lines']
    for g in gl[~gl['status'].isin(SKIP_LINE_STATUS)].to_dict('records'):
        gold[g['file_name']].append((int(g['line']), set(str(g['accept']).split('|'))))
    for r in legacy_rows[['row_id', 'file_name', 'anchor_vuln_type', '_lines', '_cluster']].to_dict('records'):
        s = scored.get(r['row_id'])
        if s is None or r['file_name'] in R['dropped']:
            continue
        t = r['anchor_vuln_type']
        y = int(any(t in a and covers(r['_lines'], ln, t, R['tol']) for ln, a in gold.get(r['file_name'], [])))
        out.append({'cls': t, 'y': y, 'cluster': r['_cluster'],
                    **{f'{k}_score': s[k][0] for k in s}, **{f'{k}_pred': int(s[k][1]) for k in s}})
    return pd.DataFrame(out), None


def _UP(Ud, Pd, s):
    U = {'y': Ud['y'].values.astype(np.int64), 'score': Ud[f'{s}_score'].values.astype(float), 'pred': Ud[f'{s}_pred'].values.astype(bool),
         'cov': Ud['cov'].values.astype(bool), 'cls': Ud['cls'].astype(str).values, 'clu': Ud['cluster'].astype(str).values}
    P = {'y': Pd['y'].values.astype(np.int64), 'score': Pd[f'{s}_score'].values.astype(float), 'pred': Pd[f'{s}_pred'].values.astype(bool),
         'cls': Pd['cls'].astype(str).values, 'clu': Pd['cluster'].astype(str).values}
    return U, P


EVAL_STATUS = ('covered', 'miss', 'miss_conflict', 'miss_label0')


def gold_eval_units(U, stratum='eval'):
    """Don vi duoc cham: trang thai covered/miss* VA (neu co cot stratum) dung tang. Cung bo loc cho cu va moi."""
    m = U['status'].isin(EVAL_STATUS)
    if 'stratum' in U:
        m &= U['stratum'].astype(str) == stratum
    E = U[m].copy()
    E['y'] = 1
    E['cov'] = E['status'] == 'covered'
    accept = {}
    for c, a in zip(E['cls'], E['accept']):
        accept.setdefault(c, set()).update(str(a).split('|'))
    return E, accept


def gold_coverage_notes(U):
    """So dong vang KHONG duoc cham theo lop (vd IntegerUO 43% o nhom chi-train) - phai in kem moi con so."""
    out = {}
    real = U[U.get('stratum', pd.Series('eval', index=U.index)).astype(str) != 'not_a_unit'] if 'stratum' in U else U
    for c, g in real.groupby('cls'):
        ev = g[g['status'].isin(EVAL_STATUS) & ((g['stratum'] == 'eval') if 'stratum' in g else True)]
        out[c] = {'gold_lines': int(len(g)), 'evaluated_eval_stratum': int(len(ev)), 'not_evaluated': int(len(g) - len(ev)),
                  'not_evaluated_share': float(1 - len(ev) / len(g)) if len(g) else NAN,
                  'by_stratum_status': {f'{a}/{b}': int(v) for (a, b), v in g.groupby(['stratum' if 'stratum' in g else 'cls', 'status']).size().items()},
                  'miss_conflict': int((ev['status'] == 'miss_conflict').sum()), 'miss_label0': int((ev['status'] == 'miss_label0').sum())}
    return out


def gold_e2e_table(U, P, n_boot, stratum='eval'):
    E, accept = gold_eval_units(U, stratum)
    if not len(E):
        return None
    t = unit_table({s: _UP(E, P, s) for s in SYS if f'{s}_score' in E and f'{s}_score' in P}, sorted(accept), accept, n_boot)
    t['accept'] = {c: sorted(v) for c, v in accept.items()}
    return t


# ================================================================== du lieu
def load_gold(a, R):
    df = pd.read_csv(a.data, low_memory=False)
    n0 = len(df)
    info = {}
    if 'tokenization_source' in df:
        df = df[df['tokenization_source'] == 'anchor_slice']
    if 'source' in df and not a.legacy:
        # dataset_v6 chinh thuc chua ca dong nhan yeu (source=bccc_weak, fold -1, khong group_id): CHI vao qua --weak
        # (D55 + cong L101), KHONG bao gio lot vao train gold
        other = df['source'].astype(str) != 'gold_handlabel'
        if getattr(a, 'two_tier', False):       # D171: dong che do ham chi vao khi nguon duoc liet ke TUONG MINH
            fn_src = [x for x in str(getattr(a, 'two_tier_fn_sources', 'gold_fn,dappscan_fn,acv_fn')).split(',') if x]
            other &= ~(df['source'].astype(str).isin(fn_src) & (df.get('anchor_mode', pd.Series('', index=df.index)) == 'function'))
            info['two_tier_fn_sources'] = fn_src
        if other.any():
            info['non_gold_rows_dropped'] = {k: int(v) for k, v in df.loc[other, 'source'].value_counts().items()}
            print(f"[gold] bo {int(other.sum())} dong khong phai gold_handlabel {info['non_gold_rows_dropped']} (nhan yeu chi qua --weak)")
            df = df[~other]
    if a.legacy:
        if 'gold_scope' in df:
            df = df[df['gold_scope'] == 'function']
        df = df[df['gold_match'].notna()].copy()
        df['label'] = df['gold_match'].astype(float)
        df['weight'] = 1.0
        df['conflict'] = 0
        grp, fold = legacy_folds(df['file_name'], R)
        df['group_id'], df['fold'] = grp, fold
        nog = df['group_id'].isna()
        info['legacy_rows_without_group_dropped'] = int(nog.sum())
        info['legacy_files_without_group_dropped'] = int(df.loc[nog, 'file_name'].nunique())
        df = df[~nog].copy()
        df['fold'] = df['fold'].astype(int)
        df['row_id'] = [f'L{i}' for i in range(len(df))]
        print(f"[legacy] fold theo NHOM ({R['groups_source']}): bo {info['legacy_rows_without_group_dropped']} dong / "
              f"{info['legacy_files_without_group_dropped']} file khong co nhom; fold {df['fold'].value_counts().sort_index().to_dict()}")
    n_conf = int((df['conflict'].fillna(0).astype(int) == 1).sum()) if 'conflict' in df else 0
    if 'conflict' in df:
        df = df[df['conflict'].fillna(0).astype(int) == 0]
    df = df[df['fold'] != -2]
    if CLASS_POLICY['drop']:
        dm = df['anchor_vuln_type'].astype(str).isin(CLASS_POLICY['drop'])
        info['dropped_class_rows'] = {c: int(v) for c, v in df.loc[dm, 'anchor_vuln_type'].value_counts().items()}
        df = df[~dm]
        print(f"[LOAI lop] bo dong gold: {info['dropped_class_rows']}")
    if a.drop_gold_outside_slice and 'gold_outside_slice' in df:
        info['gold_outside_slice_dropped'] = int((df['gold_outside_slice'] == 1).sum())
        df = df[df['gold_outside_slice'] != 1]
    df = df[df['label'].notna() & (df['label'].astype(float) >= 0)].copy()
    df['weight'] = df['weight'].fillna(1.0).astype(float) if 'weight' in df else 1.0
    df['fold'] = df['fold'].astype(int)
    df = df[df['weight'] > 0].reset_index(drop=True)
    if 'row_id' not in df:
        df['row_id'] = [f'R{i}' for i in range(len(df))]
    if 'group_id' not in df or df['group_id'].isna().any():
        raise SystemExit('dataset thieu group_id -> khong co cum bootstrap / fold theo nhom (B4/M5)')
    df['_cluster'] = df['group_id'].astype(str)
    df['_lines'] = [lines_of(s) for s in df['slice_lines']]
    info.update({'rows_in': n0, 'rows_used': int(len(df)), 'conflict_dropped': n_conf, 'clusters': int(df['_cluster'].nunique())})
    print(f"[gold] {a.data}: {n0} dong -> {len(df)} dong (bo {n_conf} conflict) | cum = group_id ({df['_cluster'].nunique()}) | "
          f"duong {(df['label'] >= 0.5).mean():.3f} | fold {df['fold'].value_counts().sort_index().to_dict()}")
    return df, info


def legacy_leak(df, K):
    """Ti le dong test co ban trung y het (loai, token) trong phan train cua cung fold (phan bien: legacy_fold_leak.py)."""
    key = list(zip(df['anchor_vuln_type'], df['indices'].astype(str)))
    fold = df['fold'].values
    out = {}
    for k in range(K):
        tr = {key[i] for i in np.flatnonzero((fold != k) & (fold != (k + 1) % K))}
        te = np.flatnonzero(fold == k)
        out[k] = float(np.mean([key[i] in tr for i in te])) if len(te) else NAN
    return out


def load_weak(a, dst_tok, anchor_id, end_id, types_):
    cols = set(pd.read_csv(a.weak, nrows=0).columns)
    if not ({'indices', 'weight', 'anchor_vuln_type'} <= cols and cols & {'label', 'weak_label'}):
        raise SystemExit(f'{a.weak}: can cot indices, weight, anchor_vuln_type va label/weak_label (TRAINING_RECIPE: nhan yeu PHAI co trong so)')
    w = pd.read_csv(a.weak, low_memory=False)
    if 'label' not in w:
        w = w.rename(columns={'weak_label': 'label'})
    if 'tokenization_source' in w:
        w = w[w['tokenization_source'] == 'anchor_slice']
    if 'conflict' in w:
        w = w[w['conflict'].fillna(0).astype(int) == 0]
    w = w[pd.to_numeric(w['label'], errors='coerce').notna()]
    w = w[w['label'].astype(float) >= 0]
    w = w.assign(cls=w['anchor_vuln_type'].astype(str).str.replace('^Safe_', '', regex=True))
    w = w[w['cls'].isin(types_) & ~w['cls'].isin(CLASS_POLICY['drop'])]
    n_other = 0
    if a.weak_classes:           # D55: giai doan A chi gom cac lop chi dinh (mac dinh dang ky: IntegerUO)
        keep_c = [c.strip() for c in a.weak_classes.split(',') if c.strip()]
        n_other = int((~w['cls'].isin(keep_c)).sum())
        w = w[w['cls'].isin(keep_c)]
    # C104: lop chi co 1 loai nhan + one-hot loai o aux -> mo hinh hoc "loai X => duong". Mac dinh BO lop do.
    st = w.assign(pos=w['label'].astype(float) >= 0.5).groupby('cls')['pos'].agg(['sum', 'count'])
    single = [c for c, r in st.iterrows() if r['sum'] < a.weak_min_per_label or r['count'] - r['sum'] < a.weak_min_per_label]
    if single and not a.weak_keep_single_label:
        w = w[~w['cls'].isin(single)]
    w = w.reset_index(drop=True)
    X, mx, unk, _ = encode(w['indices'], a.max_len, anchor_id, end_id, remapper(load_tokens(a.weak_vocab or a.vocab), dst_tok))
    aux = onehot(w['cls'], types_)
    if a.weak_zero_aux:          # C104 / TRAINING_RECIPE 6.2: giai doan A khong thay loai anchor
        aux[:] = 0.0
    y = w['label'].astype(np.float32).values
    wt = w['weight'].fillna(1.0).astype(np.float32).values if 'weight' in w else np.ones(len(w), np.float32)
    rb = None
    if a.weak_target_rates:      # D55: can lai trong so theo lop ve ty le duong gold TUNE (dang ky truoc)
        wt, rb = rebalance_weights(w['cls'].values, y, wt, json.load(open(a.weak_target_rates)))
    elif not a.weak_no_rebalance:
        raise SystemExit('D55: giai doan A can --weak-target-rates <json ty le duong gold TUNE theo lop> (hoac --weak-no-rebalance co ly do)')
    info = {'n': int(len(y)), 'weak_classes': a.weak_classes, 'rows_other_classes_dropped': n_other, 'rebalance': rb, 'target_rates_md5': md5(a.weak_target_rates), 'per_class_pos_neg_before': {c: [int(r['sum']), int(r['count'] - r['sum'])] for c, r in st.iterrows()},
            'classes_missing_a_label': single, 'zero_aux': bool(a.weak_zero_aux), 'dropped': bool(single and not a.weak_keep_single_label),
            'per_class_after': {c: [int(((w['cls'] == c) & (y >= .5)).sum()), int(((w['cls'] == c) & (y < .5)).sum())] for c in sorted(set(w['cls']))}}
    print(f"[weak] {len(y)} slice | duong {int((y >= 0.5).sum())} | <unk> {100 * unk:.2f}% | lop thieu duong/am {single} "
          f"{'-> DA BO (C104)' if info['dropped'] else '-> GIU (canh bao C104)'}")
    return X, aux, y, wt, mx, info


def rebalance_weights(cls, y, wt, target):
    """D55: nhan trong so de ty le duong CO TRONG SO cua moi lop = target[lop], giu nguyen tong trong so cua lop.
    w_pos *= t/p, w_neg *= (1-t)/(1-p), voi p = ty le duong co trong so hien tai. Lop khong co trong target -> loi."""
    wt = wt.astype(np.float64).copy()
    pos = y >= 0.5
    out = {}
    for c in sorted(set(cls)):
        if c not in target:
            raise SystemExit(f'--weak-target-rates thieu lop {c}')
        m = cls == c
        tot = wt[m].sum()
        p = wt[m & pos].sum() / tot if tot else NAN
        t = float(target[c])
        if not (0 < p < 1) or not (0 < t < 1):
            raise SystemExit(f'lop {c}: ty le duong yeu {p} / dich {t} phai trong (0,1)')
        wt[m & pos] *= t / p
        wt[m & ~pos] *= (1 - t) / (1 - p)
        out[c] = {'weak_pos_rate_before': float(p), 'target': t, 'weak_pos_rate_after': float(wt[m & pos].sum() / wt[m].sum()),
                  'mult_pos': t / p, 'mult_neg': (1 - t) / (1 - p)}
    return wt.astype(np.float32), out


def cgt_sources():
    p = os.path.join(HERE, 'external_benchmarks', 'cgt', 'consolidated.csv')
    src = collections.defaultdict(set)
    if os.path.exists(p):
        for r in csv.DictReader(open(p, encoding='utf-8', errors='replace'), delimiter=';'):
            if r.get('fp_sol'):
                src[os.path.normpath(os.path.join('external_benchmarks/cgt/source', r['fp_sol'] + '.sol'))].add(r['dataset'])
    return src


# ------------------------------------------------------------------ bo test: chot LOCK / niem phong (B5)
def load_sealed_hashes(path):
    H = collections.defaultdict(set)
    if path and os.path.exists(path):
        for ln in open(path, encoding='utf-8'):
            p = ln.rstrip('\n').split('\t')
            if len(p) >= 3 and not ln.startswith('#') and p[2] == 'sealed':
                H[p[0]].add(p[1])
    return H


def lock_guard(te, a):
    """-> (te da loc, manifest {ten: dong}, nhan don vi, info). Dung han khi LOCK/niem phong lot vao (tru --final-eval)."""
    lock = json.load(open(a.lock_manifest))
    lock_names = {f['name'] for f in lock['files']}
    lock_sha = ({f.get('orig_sha256') for f in lock['files']} | {f.get('sha256') for f in lock['files']}) - {None}
    sealed = load_sealed_hashes(getattr(a, 'sealed_hashes', None))
    info = {'sealed_hashes': getattr(a, 'sealed_hashes', None), 'sealed_hash_kinds': {k: len(v) for k, v in sealed.items()}}
    d = os.path.dirname(a.lock_manifest)
    if a.final_eval:
        lines = open(os.path.join(d, 'LOCK.sha256')).read().splitlines()
        for ln in lines:
            if ln.strip() and not ln.startswith('#'):
                h, f = ln.split(None, 1)
                if sha256_file(os.path.join(d, f.strip())) != h:
                    raise SystemExit(f'SEAL hong: {f} khong khop LOCK.sha256')
        seal = [ln.split()[-1] for ln in lines if ln.startswith('# SEAL')]
        log = open(os.path.join(d, 'EVAL_LOG.md'), encoding='utf-8').read()
        if not seal or seal[0] not in log:
            raise SystemExit('SEAL trong LOCK.sha256 khong co trong EVAL_LOG.md')
        if a.run_name not in log:
            raise SystemExit(f'--final-eval: EVAL_LOG.md chua co dong cho run "{a.run_name}" (phai ghi TRUOC khi cham)')
        man, labels_path, info['mode'] = lock, a.test_labels or os.path.join(d, 'LOCK_labels.json'), 'FINAL_EVAL_LOCK'
    else:
        man = json.load(open(a.test_manifest))
        if {f['name'] for f in man['files']} & lock_names:
            raise SystemExit('--test-manifest chua file LOCK')
        labels_path = a.test_labels or os.path.join(os.path.dirname(a.test_manifest), 'DEV_labels.json')
        if 'LOCK' in os.path.basename(labels_path).upper():
            raise SystemExit('nhan LOCK chi duoc doc voi --final-eval')
        info['mode'] = 'DEV'
    names = {f['name']: f for f in man['files']}
    info['rows_lock_dropped_before_scoring'] = 0 if a.final_eval else int(te['file_name'].isin(lock_names).sum())
    info['rows_not_in_manifest_dropped'] = int((~te['file_name'].isin(names)).sum())
    te = te[te['file_name'].isin(names)].reset_index(drop=True)
    if not a.final_eval:
        pool = man.get('pool_src', 'external_benchmarks/independent_slices/src/NonVulnerable')
        bad, n_sha_mismatch = [], 0
        for n in te['file_name'].unique():
            paths = [os.path.join(HERE, pool, n)] + ([os.path.join(HERE, names[n]['orig_path'])] if names[n].get('orig_path') else [])
            hs, nm = set(), set()
            for pth in paths:
                if os.path.exists(pth):
                    hs.add(sha256_file(pth))
                    nm.add(norm_md5(pth))
            want = {names[n].get('sha256'), names[n].get('orig_sha256')} - {None}
            if want and not (want & hs):
                n_sha_mismatch += 1
            if (hs & lock_sha) or (hs & (sealed.get('file_sha256', set()) | sealed.get('file_sha256_original', set()))) \
                    or (nm & sealed.get('file_norm_md5', set())):
                bad.append(n)
        if bad:
            raise SystemExit(f'{len(bad)} file test trung sha256 voi LOCK/bo niem phong (vd {bad[:3]}) -> DUNG (B5)')
        info['sha256_checked_files'] = int(te['file_name'].nunique())
        info['manifest_sha256_mismatch_files'] = n_sha_mismatch
    info.update({'labels': labels_path, 'labels_md5': md5(labels_path), 'manifest': a.lock_manifest if a.final_eval else a.test_manifest})
    info['manifest_md5'] = md5(info['manifest'])
    return te, names, json.load(open(labels_path)), info


def drop_unlabeled_safe(te):
    """C114(c): dong anchor Safe_* (anchor an toan, KHONG co nhan) bi bo khoi MOI chi so cua bo test. -> (te, so dong bo)."""
    m = te['anchor_vuln_type'].astype(str).str.startswith('Safe_')
    return te[~m].reset_index(drop=True), int(m.sum())


def load_test(a, dst_tok, anchor_id, end_id, types_):
    te = pd.read_csv(a.test, low_memory=False)
    if 'tokenization_source' in te:
        te = te[te['tokenization_source'] == 'anchor_slice']
    te, names, labels, info = lock_guard(te, a)
    te, n_safe = drop_unlabeled_safe(te)
    info['safe_rows_dropped'] = n_safe
    if n_safe:
        print(f'[test] bo {n_safe} dong anchor Safe_* (khong nhan) khoi moi chi so (C114)')
    if CLASS_POLICY['drop']:
        n_d = int(te['anchor_vuln_type'].astype(str).isin(CLASS_POLICY['drop']).sum())
        te = te[~te['anchor_vuln_type'].astype(str).isin(CLASS_POLICY['drop'])].reset_index(drop=True)
        print(f'[LOAI lop] bo {n_d} slice test cua lop bi loai (khong cham: aux chua tung train)')
    if not a.keep_solidifi:
        te = te[~te['cgt_source'].fillna('').str.contains('SolidiFI')].reset_index(drop=True)
    tv = a.test_vocab or os.path.join(os.path.dirname(a.test), 'vocab_run.json')
    a.test_vocab = tv if os.path.exists(tv) else a.vocab
    X, mx, unk, F = encode(te['indices'], a.max_len, anchor_id, end_id, remapper(load_tokens(a.test_vocab), dst_tok))
    aux = onehot(te['anchor_vuln_type'], types_)
    src = cgt_sources()
    te['_subset'] = [subset_of_sources(src.get(os.path.normpath(p), set())) if b == 'cgt' else b
                     for b, p in zip(te['bench'].astype(str), te['src_path'].astype(str))]
    te['_cluster'] = [str(names[n]['cluster']) for n in te['file_name']]
    te['_row'] = np.arange(len(te))
    info.update({'rows': int(len(te)), 'unk': unk, 'subsets_slice': dict(collections.Counter(te['_subset'])),
                 'clusters': int(te['_cluster'].nunique()), 'files': int(te['file_name'].nunique())})
    print(f"[test {info['mode']}] {len(te)} slice / {info['files']} file / {info['clusters']} cum | bo {info['rows_lock_dropped_before_scoring']} "
          f"dong LOCK truoc khi cham | tap con {info['subsets_slice']}")
    return te, X, aux, F, mx, names, labels, info


def test_units(te, names, labels, keep_solidifi):
    """Don vi tu *_labels.json: CGT (file, lop DASP), SCRUBD (file, ham, RE/UX). Tap con = subset_of_sources (M7)."""
    by_file = collections.defaultdict(list)
    for i, (n, t, gf) in enumerate(zip(te['file_name'], te['anchor_vuln_type'].astype(str), te['gold_function'].fillna('').astype(str))):
        by_file[n].append((i, t, gf))
    rows = []
    for n, L in labels.items():
        if n not in names:
            continue
        clu = str(names[n]['cluster'])
        for c, u in L.get('cgt', {}).items():
            if c not in DASP_ACCEPT:
                continue
            sub = subset_of_sources(u.get('sources', []))
            if sub == 'cgt_solidifi' and not keep_solidifi:
                continue
            acc_c = [t for t in DASP_ACCEPT[c] if t not in CLASS_POLICY['drop']]
            if not acc_c:                # moi loai BCCC cua lop DASP nay deu bi LOAI -> khong cham don vi
                continue
            rows.append({'unit_id': f'{n}|{c}', 'subset': sub, 'tier_stored': {'human': 'cgt_human', 'tool': 'cgt_tool', 'solidifi': 'cgt_solidifi'}.get(u.get('tier')),
                         'cls': c, 'y': int(u['y']), 'cluster': clu, 'slices': [i for i, t, _ in by_file.get(n, []) if t in acc_c]})
        for fn, cols in L.get('scrubd', {}).items():
            for col, yv in cols.items():
                if not [t for t in SCRUBD_ACCEPT[col] if t not in CLASS_POLICY['drop']]:
                    continue
                rows.append({'unit_id': f'{n}|{fn}|{col}', 'subset': 'scrubd', 'tier_stored': 'scrubd', 'cls': col, 'y': int(yv), 'cluster': clu,
                             'slices': [i for i, t, gf in by_file.get(n, []) if gf == fn and t in SCRUBD_ACCEPT[col] and t not in CLASS_POLICY['drop']]})
    return pd.DataFrame(rows)


def test_unit_tables(TU, sysvals, n_boot):
    """sysvals = {sys: (prob, pred)} cap slice -> diem don vi = max, du doan = any. Bo bao dong = don vi co slice."""
    cov = np.array([len(ix) > 0 for ix in TU['slices']])
    D = TU.drop(columns=['slices']).assign(cov=cov, slice_rows=['|'.join(map(str, ix)) for ix in TU['slices']])
    for s, (pr, q) in sysvals.items():
        D[f'{s}_score'] = [float(np.max(pr[ix])) if len(ix) else -np.inf for ix in TU['slices']]
        D[f'{s}_pred'] = [int(np.any(q[ix])) if len(ix) else 0 for ix in TU['slices']]
    out, tot = {}, 0
    for sub in ['all'] + sorted(D['subset'].unique()):
        S = D if sub == 'all' else D[D['subset'] == sub]
        tot += len(S) if sub != 'all' else 0
        out[sub] = unit_table({s: _UP(S, S[S['cov']], s) for s in sysvals}, sorted(set(S['cls'])), None, n_boot)
    if tot != len(D):
        raise SystemExit('tong don vi cac tap con != tong (M7)')
    return out, D


# ================================================================== duong co so (M3, D8)
def fit_blind(Ftr, Ttr, ytr, wtr):
    from sklearn.linear_model import LogisticRegression
    from sklearn.preprocessing import StandardScaler
    Z = lambda F, T: np.hstack([F, T, T * F[:, [0]], T * F[:, [1]]])
    sc = StandardScaler().fit(Z(Ftr, Ttr))
    m = LogisticRegression(max_iter=3000, C=1.0).fit(sc.transform(Z(Ftr, Ttr)), ytr, sample_weight=wtr)
    return lambda F, T: m.predict_proba(sc.transform(Z(F, T)))[:, 1]


def fit_tfidf(txt_tr, T_tr, ytr, wtr):
    """TF-IDF 1-3gram tren token + loai anchor, LR (giong train_gold_slices.train_tfidf). Chi la thuoc do."""
    from scipy.sparse import csr_matrix, hstack
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.linear_model import LogisticRegression
    vec = TfidfVectorizer(token_pattern=r'\S+', ngram_range=(1, 3), min_df=2, sublinear_tf=True, max_features=300000)
    Xtr = hstack([vec.fit_transform(txt_tr), csr_matrix(T_tr * 3.0)]).tocsr()
    clf = LogisticRegression(C=3, max_iter=2000, class_weight='balanced').fit(Xtr, ytr, sample_weight=wtr)
    return lambda txt, T: clf.predict_proba(hstack([vec.transform(txt), csr_matrix(T * 3.0)]).tocsr())[:, 1]


def seq_text(X):
    return np.array([' '.join(map(str, r[r > 0])) for r in X], dtype=object)


def fit_prior(cls_tr, ytr, wtr):
    rate = {c: float((ytr[cls_tr == c] * wtr[cls_tr == c]).sum() / max(wtr[cls_tr == c].sum(), 1e-9)) for c in set(cls_tr)}
    return lambda cc: np.array([rate.get(c, 0.0) for c in cc])


# ================================================================== huan luyen
# ================================================================== D171: nhan 2 tang
FINE_CLASSES = ['BadRandomness', 'CallToUnknown', 'DenialOfService', 'ExternalBug', 'GasException', 'IntegerUO',
                'MishandledException', 'Reentrancy', 'Timestamp', 'TransactionOrderDependence', 'UnusedReturn', 'WeakAccessMod']
TWO_TIER_GROUPS = ['SC01', 'SC02', 'SC04', 'SC05', 'SC06', 'SC08', 'SC09', 'SC10']      # SC02, SC04: thu nghiem
FINE_TO_GROUP = {   # OWASP_TAXONOMY_PLAN.md (12f5c8c5) §1; TOD theo quy uoc lab (doi duoc bang --two-tier-tod-group)
    'WeakAccessMod': 'SC01', 'TransactionOrderDependence': 'SC01', 'Reentrancy': 'SC05', 'IntegerUO': 'SC08',
    'DenialOfService': 'SC10', 'GasException': 'SC10', 'MishandledException': 'SC06', 'UnusedReturn': 'SC06',
    'CallToUnknown': 'SC06', 'ExternalBug': 'SC06', 'BadRandomness': 'SC09',
    'Timestamp': None}  # SC09 (randomness) hay SC03 (logic thoi gian): khong suy duoc tu nhan fine -> mat na nhom


def two_tier_maps(types_, tod_group='SC01'):
    """-> (group_map theo lop fine, aux_to_fine theo cot aux). Cot aux khong phai lop fine (FunctionEntry) -> -1."""
    f2g = dict(FINE_TO_GROUP)
    if tod_group == 'none':
        f2g['TransactionOrderDependence'] = None
    gm = [TWO_TIER_GROUPS.index(f2g[c]) if f2g.get(c) else -1 for c in FINE_CLASSES]
    af = [FINE_CLASSES.index(t) if t in FINE_CLASSES else -1 for t in types_]
    return gm, af


def _split(v):
    return [x for x in str(v).split('|') if x and x != 'nan'] if isinstance(v, str) else []


def two_tier_targets(anchor_types, y_soft, w, group_map, fn_labels=None, fn_negatives=None, anchor_mode=None, train_weight=None):
    """-> T, M (n, C+G) float32 va W (n,) trong so loss.
    analyzer: lop anchor = y (biet), cac lop khac CHUA BIET; nhom cua lop anchor = y (neu nhom co).
    ham (anchor_mode == 'function'): fn_labels -> 1, fn_negatives -> 0, con lai mat na; nhom = 1 neu co lop duong
      trong nhom, = 0 neu MOI lop cua nhom deu la am da biet, con lai mat na. Trong so = train_weight."""
    n, C, G = len(anchor_types), len(FINE_CLASSES), len(TWO_TIER_GROUPS)
    T = np.zeros((n, C + G), np.float32)
    M = np.zeros((n, C + G), np.float32)
    W = np.asarray(w, np.float32).copy()
    gm = np.asarray(group_map)
    members = [np.flatnonzero(gm == g) for g in range(G)]
    for i in range(n):
        if anchor_mode is not None and str(anchor_mode[i]) == 'function':
            pos = {FINE_CLASSES.index(c) for c in _split(fn_labels[i]) if c in FINE_CLASSES}
            neg = {FINE_CLASSES.index(c) for c in _split(fn_negatives[i]) if c in FINE_CLASSES} - pos
            for c in pos:
                T[i, c], M[i, c] = 1, 1
            for c in neg:
                M[i, c] = 1
            for g, mem in enumerate(members):
                if len(mem) and pos & set(mem.tolist()):
                    T[i, C + g], M[i, C + g] = 1, 1
                elif len(mem) and set(mem.tolist()) <= neg:
                    M[i, C + g] = 1
            if train_weight is not None:
                W[i] = float(train_weight[i]) if train_weight[i] == train_weight[i] else 0.0
        else:
            t = str(anchor_types[i])
            if t in FINE_CLASSES:
                c = FINE_CLASSES.index(t)
                T[i, c], M[i, c] = y_soft[i], 1
                if gm[c] >= 0:
                    T[i, C + gm[c]], M[i, C + gm[c]] = y_soft[i], 1
    return T, M, W


def two_tier_pos_weight(T, M, W):
    """pos_weight = sqrt(am/duong) RIENG moi cot (lop fine / nhom), tren tap train (cung cong thuc B0)."""
    sw = (M * W[:, None]).sum(0)
    pos = (T * M * W[:, None]).sum(0) / np.maximum(sw, 1e-9)
    ok = (sw > 0) & (pos > 0) & (pos < 1)
    return np.where(ok, np.sqrt((1 - pos) / np.maximum(pos, 1e-6)), 1.0).astype(np.float32)


def two_tier_loss(model, tt, mm, ww, pw, n_fine, group_weight):
    """BCE co mat na tren moi cot; trung binh co trong so rieng cho tang fine va tang nhom."""
    import torch
    import torch.nn.functional as F
    fine_all, group_all = model.two_tier_out
    z = torch.cat([fine_all, group_all], 1).float()
    l = -(pw * tt * F.logsigmoid(z) + (1 - tt) * F.logsigmoid(-z)) * mm * ww.unsqueeze(1)
    den = (mm * ww.unsqueeze(1))
    lf = l[:, :n_fine].sum() / den[:, :n_fine].sum().clamp_min(1e-9)
    lg = l[:, n_fine:].sum() / den[:, n_fine:].sum().clamp_min(1e-9)
    return lf + group_weight * lg


def predict_two_tier(model, X, aux, device, batch_size):
    """-> xac suat (n, C+G) cua moi lop fine va moi nhom (chi dung khi co --two-tier)."""
    import torch
    model.eval()
    out = []
    with torch.no_grad():
        for i in range(0, len(X), batch_size * 2):
            seq = torch.as_tensor(X[i:i + batch_size * 2]).to(device)
            ax = torch.as_tensor(aux[i:i + batch_size * 2]).to(device)
            with torch.autocast(device_type=device.type, dtype=torch.float16, enabled=device.type == 'cuda'):
                model(seq, ax)
            f, g = model.two_tier_out
            out.append(torch.sigmoid(torch.cat([f, g], 1).float()).cpu())
    return torch.cat(out).numpy() if out else np.zeros((0, 0))


def two_tier_report(P, T, M, Th, rows, tod_in_sc01_cols=None):
    """Danh gia theo HAM (chi dong che do ham): AP/F1 moi lop fine va moi nhom tren dong da biet, nguong da chon tren val
    (Th, theo cot). SC01 bao ca CO va KHONG TOD. 'co lo hong bat ky' = max xac suat tren lop fine; nhan = 1 neu co lop
    duong, = 0 neu moi lop deu am da biet."""
    C = len(FINE_CLASSES)
    names = FINE_CLASSES + TWO_TIER_GROUPS
    rep = {'n_rows': int(len(rows)), 'classes': {}, 'groups': {}}
    def cell(p, t, q):
        if len(t) == 0 or t.min() == t.max():
            return {'n': int(len(t)), 'n_pos': int(t.sum()), 'AP': NAN, 'F1': NAN}
        P_, R_, F_ = prf(t.astype(int), np.asarray(q, bool))
        return {'n': int(len(t)), 'n_pos': int(t.sum()), 'base_rate': float(t.mean()), 'AP': fast_ap(t, p), 'P': P_, 'R': R_, 'F1': F_}
    for j, nm in enumerate(names):
        k = rows[M[rows, j] > 0]
        d = cell(P[k, j], T[k, j], P[k, j] >= Th[j])
        (rep['classes'] if j < C else rep['groups'])[nm] = d
    # SC01 khong co TOD: chi WeakAccessMod
    wam = FINE_CLASSES.index('WeakAccessMod')
    k = rows[M[rows, wam] > 0]
    rep['groups']['SC01_without_TOD'] = dict(cell(P[k, C + TWO_TIER_GROUPS.index('SC01')], T[k, wam],
                                                  P[k, C + TWO_TIER_GROUPS.index('SC01')] >= Th[C + TWO_TIER_GROUPS.index('SC01')]),
                                             note='nhan = WeakAccessMod, diem = dau SC01')
    anyp = P[rows, :C].max(1)
    anyt = np.where(T[rows, :C].max(1) > 0, 1, np.where(M[rows, :C].min(1) > 0, 0, -1))
    ok = anyt >= 0
    rep['any_vuln'] = cell(anyp[ok], anyt[ok].astype(np.float32), anyp[ok] >= 0.5)
    rep['any_vuln'].update(threshold=0.5, note='diem = max xac suat lop fine; F1 tai 0,5 chi mo ta')
    return rep


def two_tier_thresholds(P, T, M, rows):
    """Nguong moi cot = toi da F1 tren dong val da biet (khong du duong/am -> 0,5)."""
    th = np.full(P.shape[1], 0.5, np.float32)
    for j in range(P.shape[1]):
        k = rows[M[rows, j] > 0]
        if len(k) and 0 < T[k, j].sum() < len(k):
            th[j] = best_f1_threshold(T[k, j].astype(int), P[k, j])
    return th


def two_tier_val_ap(model, X, aux, vi, tt, device, batch_size, min_pos=1):
    """D268 (MODEL_CODE_REVIEW #3): macro masked-AP over fine+group columns on the val rows, each column scored only on
    rows where it is known (M > 0) and only if it has >= min_pos positives and >= 1 negative there. NaN if no column."""
    P = predict_two_tier(model, X[vi], aux[vi], device, batch_size)
    T, Mk = tt[0][vi], tt[1][vi]
    aps = []
    for j in range(P.shape[1]):
        k = np.flatnonzero(Mk[:, j] > 0)
        t = (T[k, j] >= .5).astype(int)
        if len(k) and min_pos <= t.sum() < len(k):
            aps.append(fast_ap(t, P[k, j]))
    return float(np.mean(aps)) if aps else NAN


def run_epochs(model, X, aux, y, w, idx, epochs, seed, a, device, val=None, sampler_w=None, params=None, tt=None):
    import torch
    import torch.nn as nn
    from torch.utils.data import DataLoader, TensorDataset, WeightedRandomSampler
    if len(idx) and float(np.min(y[idx])) < 0:      # khong dung assert: phai con hieu luc ca khi chay python -O (C111)
        raise SystemExit('targets.min() < 0 (CLASS_DROP_PREREG B1: khong dung nhan am/-100)')
    ds = TensorDataset(torch.as_tensor(X[idx]), torch.as_tensor(aux[idx]), torch.as_tensor(y[idx]).float(), torch.as_tensor(w[idx]).float())
    if tt is not None:           # D171: them muc tieu/mat na/trong so 2 tang
        ds = TensorDataset(*ds.tensors, torch.as_tensor(tt[0][idx]), torch.as_tensor(tt[1][idx]), torch.as_tensor(tt[2][idx]))
        pw_tt = torch.tensor(two_tier_pos_weight(tt[0][idx], tt[1][idx], tt[2][idx]), device=device)
    if sampler_w is None:        # nguyen ban
        loader = DataLoader(ds, batch_size=a.batch_size, shuffle=True, generator=torch.Generator().manual_seed(seed))
    else:                        # F4/F5: WeightedRandomSampler (pos_weight giu nhu B0: tinh tren phan phoi tu nhien)
        smp = WeightedRandomSampler(torch.as_tensor(sampler_w, dtype=torch.double), num_samples=len(idx), replacement=True,
                                    generator=torch.Generator().manual_seed(seed))
        loader = DataLoader(ds, batch_size=a.batch_size, sampler=smp)
    opt = torch.optim.AdamW(model.parameters() if params is None else params, lr=a.lr, weight_decay=1e-2)
    total = max(1, epochs * len(loader))
    warm = max(1, min(200, total // 10))
    sched = torch.optim.lr_scheduler.LambdaLR(
        opt, lambda s: (s + 1) / warm if s < warm else 0.5 * (1 + math.cos(math.pi * (s - warm) / max(1, total - warm))))
    scaler = torch.amp.GradScaler(enabled=device.type == 'cuda')
    pos = float((y[idx] * w[idx]).sum() / max(w[idx].sum(), 1e-9))
    crit = nn.BCEWithLogitsLoss(reduction='none', pos_weight=torch.tensor(math.sqrt((1 - pos) / max(pos, 1e-6)), device=device))
    best, hist = (-1.0, None, 0), []
    for ep in range(1, epochs + 1):
        t0 = time.time()
        model.train()
        tot = n = 0.0
        for bt in loader:
            seq, ax, t, wt = (v.to(device) for v in bt[:4])
            with torch.autocast(device_type=device.type, dtype=torch.float16, enabled=device.type == 'cuda'):
                logit = model(seq, ax).float().squeeze(-1)
            if tt is None:
                loss = (crit(logit, t) * wt).sum() / wt.sum().clamp_min(1e-9)
            else:
                loss = two_tier_loss(model, bt[4].to(device), bt[5].to(device), bt[6].to(device), pw_tt, len(FINE_CLASSES),
                                     getattr(a, 'two_tier_group_weight', 1.0))
            opt.zero_grad(set_to_none=True)
            scaler.scale(loss).backward()
            scaler.unscale_(opt)
            nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            scaler.step(opt)
            scaler.update()
            sched.step()
            tot += float(loss) * len(seq)
            n += len(seq)
        rec = {'epoch': ep, 'loss': tot / max(n, 1), 'sec': time.time() - t0}
        if val is not None:
            vi, yv = val
            ap = fast_ap(yv, predict(model, X[vi], aux[vi], device, a.batch_size))
            if tt is not None and getattr(a, 'select_per_class', False):     # D268 #3: select on masked per-column AP
                rec['val_ap_pooled'] = ap
                ap = two_tier_val_ap(model, X, aux, vi, tt, device, a.batch_size)
                ap = -1.0 if ap != ap else ap
            rec['val_ap'] = ap
            if ap > best[0]:
                best = (ap, {k: v.detach().cpu().clone() for k, v in model.state_dict().items()}, ep)
        hist.append(rec)
    if val is not None and best[1] is not None:
        model.load_state_dict(best[1])
    return {'best_epoch': best[2], 'val_ap': best[0], 'history': hist}


def check_model_inputs(aux, types_, cfg, allow_zero_rows=False):
    """D111/D108-1: dau vao aux cua Model 2 PHAI la one-hot loai anchor, khong gi khac. Cac cot *_code_length /
    struct_code_length (dem ca ky tu chu thich) va cau hinh cu (ModelAdapted...v5_22.py:212-215, feature_configs.py:
    sliced_code_length ...) KHONG bao gio duoc dua vao model. Vi pham -> dung han."""
    a_ = np.asarray(aux)
    if not (a_.ndim == 2 and a_.shape[1] == len(types_)):
        raise SystemExit(f'aux co {a_.shape[1]} cot != {len(types_)} loai anchor')
    if not (np.isin(a_, (0.0, 1.0)).all()):
        raise SystemExit('aux khong phai 0/1 (co dac trung lien tuc lot vao)')
    rs = a_.sum(1)
    if not (((rs == 1) | (allow_zero_rows & (rs == 0))).all()):
        raise SystemExit('aux khong phai one-hot dung 1 cot moi dong')
    if not (int(cfg.num_aux_features) == len(types_)):
        raise SystemExit('cfg.num_aux_features != so loai anchor')
    names = [str(x) for x in getattr(cfg, 'selected_aux_names', [])]
    bad = [x for x in names if 'code_length' in x or x in ('sequence_length', 'struct_num_tokens')]
    if not (not bad):
        raise SystemExit(f'cau hinh aux chua dac trung cam: {bad}')
    return True


def cbs_weights(cls, groups, class_power=0.5, group_power=0.5):
    """F4 (imb_exp.sampler_weights tong quat): khoi luong lop ~ N_c^p, trong lop ~ 1/n_g^q (g = cum). Tong = 1."""
    sw = np.zeros(len(cls), np.float64)
    for c in np.unique(cls):
        m = cls == c
        _, inv, cnt = np.unique(np.asarray(groups)[m].astype(str), return_inverse=True, return_counts=True)
        r = 1.0 / cnt[inv].astype(float) ** group_power
        sw[np.flatnonzero(m)] = (m.sum() ** class_power) * r / r.sum()
    return sw / sw.sum()


SUBSOURCE_MAP = {('smartbugs', '*'): 'SB-curated', ('salzano', 'sb_results_contracts'): 'smartbugs_results',
                 ('salzano', 'smartbugs_curated'): 'smartbugs_curated', ('salzano', 'zeus_safe_contracts'): 'zeus_safe',
                 ('salzano', 'zeus_vulnerable_contracts'): 'zeus_vulnerable'}


def label_subsource(df):
    """Nguon con cua nhan, ten theo score_r1h.json (D78): cot label_subsource neu co (vd audit_llm2, gold_v2);
    neu khong: SmartBugs -> SB-curated; Salzano theo thu muc dau cua src_path (sb_results_contracts -> smartbugs_results, ...)."""
    b = df['bench'].fillna('').astype(str).values if 'bench' in df else np.array([''] * len(df))
    s = df['src_path'].fillna('').astype(str).str.split('/').str[0].values if 'src_path' in df else np.array([''] * len(df))
    out = np.array([SUBSOURCE_MAP.get((bb, '*'), SUBSOURCE_MAP.get((bb, ss), f'{bb}:{ss}')) for bb, ss in zip(b, s)], dtype=object)
    if 'label_subsource' in df:
        given = df['label_subsource'].fillna('').astype(str).values
        out = np.where(given != '', given, out)
    return out


def apply_label_source_weights(w, y, cls, sub, table):
    """F3: nhan trong so cua DUONG theo do chinh xac nguon nhan (khoa 'Lop|nguon' hoac '*|nguon'); am giu nguyen.
    pos_weight cua loss duoc tinh SAU buoc nay (run_epochs tinh tu y*w)."""
    w = w.astype(np.float32).copy()
    used, miss = collections.Counter(), collections.Counter()
    for i in np.flatnonzero(y >= 0.5):
        k1, k2 = f'{cls[i]}|{sub[i]}', f'*|{sub[i]}'
        if k1 in table:
            w[i] *= float(table[k1]); used[k1] += 1
        elif k2 in table:
            w[i] *= float(table[k2]); used[k2] += 1
        else:
            miss[f'{cls[i]}|{sub[i]}'] += 1
    return w, {'applied': dict(used), 'positives_without_key': dict(miss)}


def head_params(model, prefixes=('aux_processor', 'gate', 'classifier')):
    """F5 cRT (Kang et al. 2020, ICLR): chi dau phan loai + nhanh aux + cong ket hop; encoder dong bang."""
    ps = []
    for n, prm in model.named_parameters():
        keep = n.split('.')[0] in prefixes
        prm.requires_grad_(keep)
        if keep:
            ps.append(prm)
    return ps


def predict(model, X, aux, device, batch_size):
    import torch
    model.eval()
    out = []
    with torch.no_grad():
        for i in range(0, len(X), batch_size * 2):
            seq = torch.as_tensor(X[i:i + batch_size * 2]).to(device)
            ax = torch.as_tensor(aux[i:i + batch_size * 2]).to(device)
            with torch.autocast(device_type=device.type, dtype=torch.float16, enabled=device.type == 'cuda'):
                out.append(torch.sigmoid(model(seq, ax).float().squeeze(-1)).cpu())
    return torch.cat(out).numpy() if out else np.zeros(0)


def load_init(model, init):
    own = model.state_dict()
    ok = {k: v for k, v in init.items() if k in own and own[k].shape == v.shape}
    model.load_state_dict(ok, strict=False)
    return sorted(set(init) - set(ok))


# ================================================================== in bang
def _f(v):
    return f'{v:5.3f}' if isinstance(v, (float, np.floating, int)) and not _isnan(v) else '  -  '


def _g(v):
    return f'[{v[0]:+.2f},{v[1]:+.2f}]' if v else '      -      '


def _bases(r):
    return ' '.join(f"{n[:3]}{_f(r.get(f'AP@{n}', NAN))}" for n in REFS)


def _strong(r):
    v = r.get('vs_strongest')
    if not v:
        return ''
    ph = v.get('p_holm')
    return (f"{v['baseline'][:6]:6s} d{_f(v.get('delta', NAN))} {_g(v.get('ci95')):>13s} p_holm {_f(ph) if ph is not None else '  -  '} "
            f"{'TOT HON' if v.get('better') else ('(mo ta)' if v.get('descriptive') else '-')}")


def print_slice_table(title, ev):
    print(f'\n== {title}  (n={ev["n"]}, duong={ev["n_pos"]})')
    print(f"  {'lop':26s} {'n':>6s} {'+':>5s} {'+cum':>5s} {'base':>5s} | {'AP':>5s} {'KTC95':>13s} {'F1':>5s} | moc: ana/pri/bli/tfi AP | "
          f"so voi moc MANH NHAT (KTC95 ghep cap, Holm)")
    for c, r in ev['classes'].items():
        star = '*' if r.get('descriptive_only') else ' '
        print(f"  {c[:25]:25s}{star} {r.get('n', 0):6d} {r.get('n_pos', 0):5d} {r.get('n_pos_clusters', 0):5d} {_f(r.get('base_rate', NAN))} | "
              f"{_f(r.get('AP', NAN))} {_g(r.get('AP_ci95')):>13s} {_f(r.get('F1', NAN))} | {_bases(r)} | {_strong(r)}")
    print('  (* = < 30 cum duong: chi mo ta, khong vao Holm. ana = moi anchor duong; pri = chi loai; bli = loai+do dai+vi tri; tfi = TF-IDF+LR)')
    print_extra(ev)


def print_unit_table(title, t):
    print(f"\n== {title}  ({t['n_units']} don vi, {t['n_pos_units']} duong, bo bao dong {t['n_alarm_pool']})")
    print(f"  {'lop':26s} {'+':>5s} {'phu':>5s} {'sot':>5s} {'+cum':>5s} | {'cover':>5s} {'R|cov':>5s} {'R_e2e':>5s} {'P':>5s} {'F1':>5s} | "
          f"{'AP_e2e':>6s} {'KTC95':>13s} | moc AP_e2e | so voi moc MANH NHAT")
    for c, r in t['classes'].items():
        star = '*' if r.get('descriptive_only') else ' '
        print(f"  {c[:25]:25s}{star} {r.get('n_pos', 0):5d} {r.get('n_pos_covered', 0):5d} {r.get('n_pos_miss', 0):5d} {r.get('n_pos_clusters', 0):5d} | "
              f"{_f(r.get('coverage', NAN))} {_f(r.get('R_on_covered', NAN))} {_f(r.get('R', NAN))} {_f(r.get('P', NAN))} {_f(r.get('F1', NAN))} | "
              f"{_f(r.get('AP', NAN)):>6s} {_g(r.get('AP_ci95')):>13s} | {_bases(r)} | {_strong(r)}")
    print('  (R_e2e = cover x R|cov; don vi vang khong co slice = diem 0, bo sot)')
    print_extra(t)


# ================================================================== so sanh ghep cap (B4)
def _verdicts(acc, pt_a, pt_b, n_boot, keep):
    out = {}
    for k in sorted(acc):
        if k.split('|')[1] not in keep or len(acc[k]) < 0.5 * n_boot:
            continue
        lo, hi = np.percentile(acc[k], [2.5, 97.5])
        out[k] = {'A': pt_a.get(k), 'B': pt_b.get(k), 'delta': pt_b.get(k, NAN) - pt_a.get(k, NAN), 'ci95': [float(lo), float(hi)],
                  'verdict': 'B tot hon' if lo > 0 else ('A tot hon' if hi < 0 else 'khong ket luan')}
    return out


def paired_delta(A, B, classes, n_boot, seed=0):
    """So sanh SLICE cung du lieu: A, B = DataFrame(y, prob, pred, cls, _cluster). Bootstrap ghep cap theo cum chung."""
    shared = np.intersect1d(A['_cluster'].astype(str).unique(), B['_cluster'].astype(str).unique())
    ga, gb = A.groupby(A['_cluster'].astype(str)).indices, B.groupby(B['_cluster'].astype(str)).indices
    arr = lambda D: (D['y'].values.astype(np.int64), D['prob'].values.astype(float), D['pred'].values.astype(bool), D['cls'].astype(str).values)
    ya, pa, qa, ca = arr(A)
    yb, pb, qb, cb = arr(B)
    cat = lambda g, ks: np.concatenate([g[k] for k in ks]) if len(ks) else np.zeros(0, int)
    ia, ib = cat(ga, shared), cat(gb, shared)
    pt_a, pt_b = core(ya[ia], pa[ia], qa[ia], ca[ia], classes), core(yb[ib], pb[ib], qb[ib], cb[ib], classes)
    rng = np.random.default_rng(seed)
    acc = collections.defaultdict(list)
    for _ in range(n_boot):
        s = shared[rng.integers(0, len(shared), len(shared))]
        ja, jb = cat(ga, s), cat(gb, s)
        ma, mb = core(ya[ja], pa[ja], qa[ja], ca[ja], classes), core(yb[jb], pb[jb], qb[jb], cb[jb], classes)
        for k in ma:
            if k in mb and not (_isnan(ma[k]) or _isnan(mb[k])):
                acc[k].append(mb[k] - ma[k])
    return {'n_shared_clusters': int(len(shared)), 'n_rows_A': int(len(ia)), 'n_rows_B': int(len(ib)),
            'metrics': _verdicts(acc, pt_a, pt_b, n_boot, ('AP', 'F1'))}


def paired_units(UA, PA, UB, PB, accept, n_boot, sys_a='model', sys_b='model', seed=0):
    """So sanh DAU-CUOI: CHI don vi chung (unit_id), cum chung; bo bao dong rieng cua moi lan chay."""
    shared = sorted(set(UA['unit_id']) & set(UB['unit_id']))
    UA = UA[UA['unit_id'].isin(shared)].sort_values('unit_id').reset_index(drop=True)
    UB = UB[UB['unit_id'].isin(shared)].sort_values('unit_id').reset_index(drop=True)
    classes = sorted(set(UA['cls'].astype(str)))
    (ua, pa), (ub, pb) = _UP(UA, PA, sys_a), _UP(UB, PB, sys_b)
    pt_a, pt_b = unit_core(ua, pa, classes, accept), unit_core(ub, pb, classes, accept)
    uc = np.unique(np.r_[ua['clu'], ub['clu'], pa['clu'], pb['clu']].astype(str))
    pos = {c: i for i, c in enumerate(uc)}
    g = [_cluster_lists(x['clu'].astype(str), pos) for x in (ua, pa, ub, pb)]
    cat = lambda gg, s: np.concatenate([gg[i] for i in s]) if len(s) else np.zeros(0, int)
    rng = np.random.default_rng(seed)
    acc = collections.defaultdict(list)
    for _ in range(n_boot):
        s = rng.integers(0, len(uc), len(uc))
        ma = unit_core(_take(ua, cat(g[0], s)), _take(pa, cat(g[1], s)), classes, accept)
        mb = unit_core(_take(ub, cat(g[2], s)), _take(pb, cat(g[3], s)), classes, accept)
        for k in ma:
            if k in mb and not (_isnan(ma[k]) or _isnan(mb[k])):
                acc[k].append(mb[k] - ma[k])
    return {'n_shared_units': len(shared), 'n_clusters': int(len(uc)), 'metrics': _verdicts(acc, pt_a, pt_b, n_boot, ('AP', 'R', 'F1', 'coverage'))}


def per_seed_e2e(ja, ra, rb, classes=None):
    """Reviewer 8.3(5): hieu so dau-cuoi (dong vang, tang eval) cua TUNG seed, tinh lai tu oof_pred.csv (khong bootstrap)."""
    R = load_ref(ja['gold_ref'])
    out = {}
    pa, pb = pd.read_csv(os.path.join(ra, 'oof_pred.csv')), pd.read_csv(os.path.join(rb, 'oof_pred.csv'))
    for sd in sorted(set(pa['seed'].astype(str)) - {'ens'}):
        v = {}
        for tag, P_ in (('A', pa), ('B', pb)):
            q = P_[P_['seed'].astype(str) == sd]
            scored = {r: {'model': (float(pp), bool(qq))} for r, pp, qq in zip(q['row_id'], q['prob'], q['pred'])}
            U, _ = gold_line_units(R, scored)
            Pool, _ = gold_alarm_pool(R, scored, dict(zip(q['row_id'], q['_cluster'].astype(str))))
            E, acc = gold_eval_units(U)
            cl = sorted(acc) if classes is None else [c for c in classes if c in acc]
            Um, Pm = _UP(E, Pool, 'model')
            r = unit_core(Um, Pm, cl, acc)
            v[f'{tag}_macro_AP'] = float(np.nanmean([r.get(f'{c}|AP', NAN) for c in cl])) if cl else NAN
            v[f'{tag}_micro_AP'] = r['micro|AP']
        v['delta_macro_AP'] = v['B_macro_AP'] - v['A_macro_AP']
        v['delta_micro_AP'] = v['B_micro_AP'] - v['A_micro_AP']
        out[sd] = v
    signs = {np.sign(v['delta_macro_AP']) for v in out.values()}
    out['_same_sign_all_seeds'] = len(signs) == 1 and 0 not in signs
    return out


def compare(a):
    ra, rb = a.compare
    ja, jb = (json.load(open(os.path.join(r, 'results.json'))) for r in (ra, rb))
    res = {'A': ra, 'B': rb, 'n_boot': a.n_boot, 'created': time.strftime('%Y-%m-%d %H:%M:%S'), 'git_head': git_head()}
    rd = lambda r, f: pd.read_csv(os.path.join(r, f)) if os.path.exists(os.path.join(r, f)) else None
    if rd(ra, 'gold_units.csv') is not None and rd(rb, 'gold_units.csv') is not None:
        for f in ('gold_lines.csv', 'file_groups.csv', 'split.json'):
            if ja.get('gold_ref_md5', {}).get(f) != jb.get('gold_ref_md5', {}).get(f):
                raise SystemExit(f'--compare: 2 lan chay dung {f} khac nhau -> khong cung don vi/nhom (B4)')
        (EA, acc), (EB, _) = gold_eval_units(rd(ra, 'gold_units.csv')), gold_eval_units(rd(rb, 'gold_units.csv'))
        res['e2e_gold_lines'] = paired_units(EA, rd(ra, 'gold_pool.csv'), EB, rd(rb, 'gold_pool.csv'), acc, a.n_boot)
        _print_cmp('dau-cuoi GOLD (dong vang chung)', res['e2e_gold_lines'])
        cc = a.compare_classes.strip()
        h2 = (json.load(open(cc)) if cc.endswith('.json') else [c.strip() for c in cc.split(',') if c.strip()]) if cc else []
        if h2:                       # PREREG_EVAL 1b H2: macro CHI tren lop da chot truoc (>= 30 cum duong)
            fa, fb = EA[EA['cls'].isin(h2)], EB[EB['cls'].isin(h2)]
            res['e2e_gold_lines_h2'] = {'classes': h2, **paired_units(fa, rd(ra, 'gold_pool.csv'), fb, rd(rb, 'gold_pool.csv'),
                                                                     {c: acc[c] for c in h2 if c in acc}, a.n_boot)}
            _print_cmp(f'H2 dau-cuoi GOLD, macro tren {h2}', res['e2e_gold_lines_h2'])
        if a.per_seed and ja['md5'].get('data') == jb['md5'].get('data') and not ja['args'].get('legacy') and not jb['args'].get('legacy'):
            res['e2e_per_seed'] = per_seed_e2e(ja, ra, rb, h2 or None)
            print(f"  [per-seed] cung dau o moi seed: {res['e2e_per_seed']['_same_sign_all_seeds']} (dieu kien CAN, khong du)")
            for sd, v in res['e2e_per_seed'].items():
                if sd.startswith('_'):
                    continue
                print(f"  [seed {sd}] macro AP_e2e A {_f(v['A_macro_AP'])} B {_f(v['B_macro_AP'])} delta {v['delta_macro_AP']:+.3f} | "
                      f"micro A {_f(v['A_micro_AP'])} B {_f(v['B_micro_AP'])} delta {v['delta_micro_AP']:+.3f}")
    if ja['md5'].get('data') == jb['md5'].get('data') and rd(ra, 'oof_pred.csv') is not None:
        A, B = rd(ra, 'oof_pred.csv'), rd(rb, 'oof_pred.csv')
        A, B = A[A['seed'] == 'ens'], B[B['seed'] == 'ens']
        res['oof_slice'] = paired_delta(A, B, sorted(set(A['cls'].astype(str))), a.n_boot)
        _print_cmp('slice OOF (cung du lieu)', res['oof_slice'])
    else:
        res['oof_slice'] = 'bo qua: khac du lieu/nhan -> so sanh slice vo nghia (B4); dung bang dau-cuoi'
        print('\n[so sanh] slice OOF:', res['oof_slice'])
    if rd(ra, 'test_units.csv') is not None and rd(rb, 'test_units.csv') is not None:
        ta, tb = ja.get('test_info') or {}, jb.get('test_info') or {}
        for k in ('manifest_md5', 'labels_md5', 'mode'):
            if ta.get(k) != tb.get(k):
                raise SystemExit(f'--compare: test {k} khac nhau -> DUNG (B4)')
        if ja['md5'].get('test') != jb['md5'].get('test'):
            raise SystemExit('--compare: test csv khac md5 -> DUNG (B4)')
        UA, UB = rd(ra, 'test_units.csv'), rd(rb, 'test_units.csv')
        res['test_units'] = {}
        for sub in ['all'] + sorted(set(UA['subset'])):
            sa, sb = (UA, UB) if sub == 'all' else (UA[UA['subset'] == sub], UB[UB['subset'] == sub])
            res['test_units'][sub] = paired_units(sa, sa[sa['cov']], sb, sb[sb['cov']], None, a.n_boot)
            _print_cmp(f'test don vi / {sub}', res['test_units'][sub])
    out = a.output or os.path.join(OUT_ROOT, f"compare__{os.path.basename(ra.rstrip('/'))}__vs__{os.path.basename(rb.rstrip('/'))}.json")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    json.dump(res, open(out, 'w'), indent=1, default=float)
    print('Da ghi', out)


def _print_cmp(title, d):
    print(f"\n== so sanh {title}: B - A | " + ', '.join(f'{k}={v}' for k, v in d.items() if k != 'metrics'))
    for k, v in d['metrics'].items():
        print(f"  {k:36s} A {_f(v['A'])}  B {_f(v['B'])}  delta {v['delta']:+.3f}  KTC95 [{v['ci95'][0]:+.3f},{v['ci95'][1]:+.3f}]  {v['verdict']}")


# ================================================================== chinh
def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--data')
    ap.add_argument('--vocab')
    ap.add_argument('--gold-ref', default=None)
    ap.add_argument('--legacy', action='store_true')
    ap.add_argument('--drop-gold-outside-slice', action='store_true', help='bo dong gold_outside_slice khoi train+CV (M2, do nhay)')
    ap.add_argument('--weak', default=None)
    ap.add_argument('--weak-vocab', default=None)
    ap.add_argument('--weak-min-per-label', type=int, default=1, help='C104: lop yeu can >= N duong VA >= N am, neu khong bi bo')
    ap.add_argument('--weak-keep-single-label', action='store_true', help='TAT bo loc C104 (khong khuyen)')
    ap.add_argument('--weak-both-labels', action='store_true', help='(mac dinh da bat) lop yeu phai co ca duong va am - giu de tuong thich TRAINING_RECIPE')
    ap.add_argument('--weak-zero-aux', action='store_true', help='C104: zero one-hot loai anchor o giai doan A')
    ap.add_argument('--weak-target-rates', default=None, help='D55: JSON {lop: ty le duong gold TUNE} (dang ky truoc) -> can lai trong so yeu')
    ap.add_argument('--weak-no-rebalance', action='store_true', help='bo can lai trong so (phai ghi ly do trong PREREG)')
    ap.add_argument('--weak-classes', default=None, help="D55: chi giu cac lop nay o giai doan A, vd 'IntegerUO'")
    # IMBALANCE.md 6 (D65): moi co MAC DINH TAT; tat het -> ket qua giong het ban 3137905c
    ap.add_argument('--report-nap', action='store_true', help='F1: in/ghi nAP, pi, R@P50, FNR@FPR1%%, Kish n_eff, duong PR')
    ap.add_argument('--report-classes', default='', help='F2: lop chung nhan (phay hoac file JSON list) -> macro/micro chi tren cac lop nay')
    ap.add_argument('--label-source-weights', default=None, help="F3: JSON {'Lop|nguon_con' hoac '*|nguon_con': he so} cho DUONG")
    ap.add_argument('--sampler', choices=['natural', 'cbs'], default='natural', help='F4: lay mau giai doan B (khong bat cung F3 trong 1 so sanh)')
    ap.add_argument('--cbs-class-power', type=float, default=0.5)
    ap.add_argument('--cbs-group-power', type=float, default=0.5)
    ap.add_argument('--crt-epochs', type=int, default=0, help='F5: sau giai doan B, train lai dau (encoder dong bang) N epoch, chon theo val')
    ap.add_argument('--crt-sampler', choices=['cbs', 'balanced'], default='cbs')
    ap.add_argument('--crt-group-head', action='store_true',
                    help='D268 (review #9): cRT cung train group_head (mac dinh tat = nguyen ban, group_head dong bang)')
    ap.add_argument('--select-per-class', action='store_true',
                    help='D268 (review #3): voi --two-tier, chon epoch + giu/bo cRT theo macro masked-AP tung cot (fine+nhom) '
                         'tren val thay vi AP gop; tat = nguyen ban')
    ap.add_argument('--drop-classes', default='', help='CLASS_DROP_PREREG: LOAI lop (phay) - bo khoi train, OOF, test_pred, test_units')
    ap.add_argument('--demote-classes', default='', help='CLASS_DROP_PREREG: HA lop (phay) - train binh thuong, khong vao Holm/macro chinh')
    ap.add_argument('--allow-partial-init', action='store_true', help='cho nap init khong khop hinh (mac dinh: DUNG khi lech)')
    ap.add_argument('--ft-lr', type=float, default=None, help='lr giai doan B khi co --weak (mac dinh = --lr)')
    ap.add_argument('--val-mode', choices=['nextfold'], default='nextfold', help='val = fold (k+1)%%K (duy nhat ho tro)')
    ap.add_argument('--threads', type=int, default=4, help='so luong CPU torch (BOARD: <= 4)')
    ap.add_argument('--pretrain-epochs', type=int, default=3)
    ap.add_argument('--test', default=None, help='KHONG co mac dinh (B5)')
    ap.add_argument('--no-test', action='store_true', help='(mac dinh da khong cham test) tuong thich; cam di kem --test')
    ap.add_argument('--test-manifest', default=os.path.join(INDEP, 'DEV.json'))
    ap.add_argument('--lock-manifest', default=os.path.join(INDEP, 'LOCK.json'))
    ap.add_argument('--sealed-hashes', default=os.path.join('external_benchmarks', 'sealed_test_v1', 'sealed_hashes.txt'))
    ap.add_argument('--test-labels', default=None)
    ap.add_argument('--final-eval', action='store_true', help='mo LOCK; can dong EVAL_LOG.md chua --run-name')
    ap.add_argument('--test-vocab', default=None)
    ap.add_argument('--keep-solidifi', action='store_true')
    ap.add_argument('--seeds', default='42,43,44')
    ap.add_argument('--folds', type=int, default=5)
    ap.add_argument('--max-folds', type=int, default=0)
    ap.add_argument('--epochs', type=int, default=12)
    ap.add_argument('--batch-size', type=int, default=32)
    ap.add_argument('--lr', type=float, default=2e-4)
    ap.add_argument('--max-len', type=int, default=512)
    ap.add_argument('--tapt', choices=['off', 'mlm', 'rtd'], default='off',
                    help='P11: hoc truoc tai cho encoder Model 2 tren phia TRAIN cua tung fold (tapt.py); off = nguyen ban')
    ap.add_argument('--tapt-epochs', type=int, default=10)
    ap.add_argument('--tapt-lr', type=float, default=5e-4)
    ap.add_argument('--tapt-mask-prob', type=float, default=0.15)
    ap.add_argument('--tapt-exclude-files', default=None, help='txt 1 file_name/dong: KHONG vao corpus TAPT (TEST/DEV/LOCK)')
    ap.add_argument('--tapt-save', action='store_true', help='luu state_dict sau TAPT (nap strict=True)')
    # MODEL_BREAKTHROUGH_PREREG (D): hoc truoc MOT LAN moi seed tren kho slice khong nhan (vd P6 161k), dung chung moi fold
    ap.add_argument('--tapt-corpus-csv', default=None, help='CSV slice khong nhan (cot indices, file_name); tat = nguyen ban')
    ap.add_argument('--tapt-corpus-vocab', default=None, help='vocab sinh cot indices cua corpus (mac dinh = --vocab); khac thi remap')
    ap.add_argument('--tapt-corpus-exclude', default=None, help='txt file_name bi loai (dapt_exclude.py: trung gold/DEV/LOCK/sealed)')
    ap.add_argument('--tapt-corpus-epochs', type=int, default=3)
    ap.add_argument('--tapt-corpus-mode', choices=['mlm', 'rtd'], default='mlm')
    ap.add_argument('--two-tier', action='store_true',
                    help='D171: nhan 2 tang (lop fine da nhan + nhom OWASP-SC-2025), BCE co mat na; tat = nguyen ban')
    ap.add_argument('--two-tier-group-weight', type=float, default=1.0, help='he so loss tang nhom')
    ap.add_argument('--two-tier-fn-sources', default='gold_fn,dappscan_fn,acv_fn',
                    help='nguon dong che do ham duoc vao gold khi --two-tier (phan cach dau phay). dappscan_fn/acv_fn = phia TRAIN '
                         '(D154/D156; sealed_test_v2 tach rieng, G5 = 0). v7.1: them nguon audit-contest/weak_class')
    ap.add_argument('--two-tier-tod-group', choices=['SC01', 'none'], default='SC01',
                    help='quy uoc lab: TOD -> SC01 (bao SC01 ca CO va KHONG co TOD); none = mat na')
    ap.add_argument('--m2-flags', default='{}', help="JSON co Model 2 (MODEL_ALGO.md), setattr len config; '{}' = nguyen ban")
    ap.add_argument('--min-val-pos', type=int, default=5)
    ap.add_argument('--n-boot', type=int, default=2000)
    ap.add_argument('--run-name', default=None)
    ap.add_argument('--output', default=None)
    ap.add_argument('--compare', nargs=2, metavar=('RUN_A', 'RUN_B'))
    ap.add_argument('--compare-classes', default='', help='(--compare) H2: macro dau-cuoi chi tren cac lop nay (phay / JSON list)')
    ap.add_argument('--per-seed', action='store_true', help='(--compare) in hieu so dau-cuoi cua tung seed (REVIEW_EVAL 8.3)')
    ap.add_argument('--selftest', action='store_true')
    ap.add_argument('--cpu', action='store_true')
    a = ap.parse_args()
    os.chdir(HERE)
    sys.path.insert(0, HERE)
    if a.selftest:
        return selftest()
    if a.compare:
        return compare(a)
    if not (a.data and a.vocab):
        ap.error('can --data va --vocab (hoac --compare / --selftest)')
    if a.no_test and a.test:
        ap.error('--no-test va --test mau thuan')
    if a.legacy and not a.gold_ref:
        ap.error('--legacy can --gold-ref <thu muc dataset_v6>')
    a.run_name = a.run_name or time.strftime('run_%Y%m%d_%H%M%S')
    REPORT['nap'] = bool(a.report_nap)
    CLASS_POLICY['drop'] = {c.strip() for c in a.drop_classes.split(',') if c.strip()}
    CLASS_POLICY['demote'] = {c.strip() for c in a.demote_classes.split(',') if c.strip()}
    if CLASS_POLICY['drop'] & CLASS_POLICY['demote']:
        ap.error('mot lop khong the vua LOAI vua HA')
    rc = a.report_classes.strip()
    REPORT['classes'] = (json.load(open(rc)) if rc.endswith('.json') else [c.strip() for c in rc.split(',') if c.strip()]) if rc else []
    if a.label_source_weights and a.sampler == 'cbs':
        ap.error('IMBALANCE 6: khong bat --label-source-weights cung --sampler cbs trong mot so sanh')
    m2_flags = json.loads(a.m2_flags)

    import torch
    import train_gold_slices as G
    device = torch.device('cuda' if torch.cuda.is_available() and not a.cpu else 'cpu')
    torch.set_num_threads(a.threads)
    out_dir = os.path.join(OUT_ROOT, a.run_name)
    os.makedirs(out_dir, exist_ok=True)
    seeds = [int(s) for s in a.seeds.split(',')]
    T0 = time.time()

    R = load_ref(a.gold_ref or os.path.dirname(os.path.abspath(a.data)))
    tok = load_tokens(a.vocab)
    anchor_id = tok.get('VULN_START', tok.get('<VULN_START>'))
    end_id = tok.get('VULN_END', tok.get('<VULN_END>'))
    df, data_info = load_gold(a, R)
    K = a.folds
    if a.legacy:
        data_info['legacy_exact_dup_test_in_train_per_fold'] = legacy_leak(df, K)
        print('[legacy] ti le dong test co ban trung y het trong train:', {k: round(v, 3) for k, v in data_info['legacy_exact_dup_test_in_train_per_fold'].items()})
    X, mx, _, Fg = encode(df['indices'], a.max_len, anchor_id, end_id)
    Tg = seq_text(X)
    types_ = sorted(df['anchor_vuln_type'].fillna('').astype(str).unique())
    aux = onehot(df['anchor_vuln_type'], types_)
    y_soft = df['label'].astype(np.float32).values
    y = (y_soft >= 0.5).astype(np.int64)
    w = df['weight'].astype(np.float32).values
    cls = df['anchor_vuln_type'].fillna('').astype(str).values
    clusters = df['_cluster'].values
    certain_neg = (y == 0) & (w >= 1.0)
    # D71: dong train_excluded_no_ast=1 giu fold de CHAM nhung KHONG vao TRAIN (ke ca val chon epoch van giu de cham)
    no_ast = df['train_excluded_no_ast'].fillna(0).astype(int).values == 1 if 'train_excluded_no_ast' in df else np.zeros(len(df), bool)
    if no_ast.any():
        print(f'[D71] {int(no_ast.sum())} dong train_excluded_no_ast=1: bo khoi TRAIN, van cham OOF')
    lsw_info = None
    if a.label_source_weights:
        w, lsw_info = apply_label_source_weights(w, y_soft, cls, label_subsource(df), json.load(open(a.label_source_weights)))
        print(f"[F3] trong so nguon nhan: ap dung {lsw_info['applied']} | duong khong co khoa {sum(lsw_info['positives_without_key'].values())}")
    fold = df['fold'].values
    weak = load_weak(a, tok, anchor_id, end_id, types_) if a.weak else None
    test = load_test(a, tok, anchor_id, end_id, types_) if a.test else None
    vocab_size = max([mx, max(int(v) for v in tok.values())] + ([weak[4]] if weak else []) + ([test[4]] if test else [])) + 1
    cfg = G.make_config(vocab_size, anchor_id, aux.shape[1], a.max_len)
    cfg.anchor_end_token_id = end_id
    check_model_inputs(aux, types_, cfg)                                 # D111: aux = DUNG one-hot loai anchor
    src_model = open(MODEL_FILE, encoding='utf-8', errors='replace').read()
    TT, TTO = None, {}
    if getattr(a, 'two_tier', False):        # D171
        if 'm2_two_tier_groups' not in src_model:
            raise SystemExit('--two-tier: file mo hinh chua co co m2_two_tier_groups (chua gop two_tier_model.diff)')
        if getattr(a, 'weak_zero_aux', False):
            raise SystemExit('--two-tier khong dung cung --weak-zero-aux (aux = 0 -> khong biet lop anchor)')
        gm2, af2 = two_tier_maps(types_, a.two_tier_tod_group)
        cfg.num_classes, cfg.m2_two_tier_groups, cfg.m2_group_map, cfg.m2_aux_to_fine = len(FINE_CLASSES), len(TWO_TIER_GROUPS), gm2, af2
        col = lambda c: df[c].values if c in df.columns else None
        TT = two_tier_targets(cls, y_soft, w, gm2, col('fn_labels'), col('fn_negatives'), col('anchor_mode'), col('train_weight'))
        fn_rows_all = np.flatnonzero(col('anchor_mode') == 'function') if col('anchor_mode') is not None else np.zeros(0, int)
        print(f"[two-tier] {len(FINE_CLASSES)} lop fine, nhom {TWO_TIER_GROUPS}; TOD -> {a.two_tier_tod_group}; "
              f"dong che do ham {len(fn_rows_all)}; o nhan da biet {int(TT[1].sum())}", flush=True)
    for k, v in m2_flags.items():
        if not hasattr(cfg, k) and k not in src_model:      # co ma file mo hinh khong doc -> vo tac dung, dung han
            raise SystemExit(f'--m2-flags: "{k}" khong co trong {os.path.basename(MODEL_FILE)} (chua gop ban va MODEL_ALGO?)')
        setattr(cfg, k, v)

    # co IMBALANCE (D65) chi ghi vao args khi KHAC mac dinh -> tat het thi results.json giong het ban 3137905c
    _imb_def = {'report_nap': False, 'report_classes': '', 'label_source_weights': None, 'sampler': 'natural', 'cbs_class_power': 0.5,
                'cbs_group_power': 0.5, 'crt_epochs': 0, 'crt_sampler': 'cbs', 'drop_classes': '', 'demote_classes': '', 'compare_classes': '', 'per_seed': False,
                'tapt_corpus_csv': None, 'tapt_corpus_vocab': None, 'tapt_corpus_exclude': None, 'tapt_corpus_epochs': 3, 'tapt_corpus_mode': 'mlm',
                'two_tier': False, 'two_tier_group_weight': 1.0, 'two_tier_tod_group': 'SC01', 'two_tier_fn_sources': 'gold_fn,dappscan_fn,acv_fn'}
    args_rec = {k: v for k, v in vars(a).items() if not (k in _imb_def and v == _imb_def[k])}
    res = {'run': a.run_name, 'created': time.strftime('%Y-%m-%d %H:%M:%S'), 'args': args_rec, 'seeds': seeds, 'm2_flags': m2_flags,
           'git_head': git_head(), 'git_status_tracked': (_git('status', '--porcelain', '--untracked-files=no') or '').splitlines(),
           'md5': {'data': md5(a.data), 'vocab': md5(a.vocab), 'weak': md5(a.weak), 'weak_vocab': md5(a.weak_vocab), 'test': md5(a.test),
                   'test_vocab': md5(a.test_vocab), 'model_file': md5(MODEL_FILE),
                   'train_gold_slices': md5(os.path.join(HERE, 'train_gold_slices.py')), 'script': md5(os.path.abspath(__file__))},
           'gold_ref': R['dir'], 'gold_ref_md5': R['md5'], 'gold_ref_groups_source': R['groups_source'],
           'gold_ref_groups_in_multiple_folds': R['group_multi_fold'],
           'env': {'python': sys.version.split()[0], 'torch': torch.__version__, 'device': str(device),
                   'gpu': torch.cuda.get_device_name(0) if device.type == 'cuda' else None, 'host': platform.node()},
           'data': {**data_info, 'n': int(len(y)), 'n_pos': int(y.sum()), 'types': types_, 'vocab_size': vocab_size,
                    'per_class': {c: [int((cls == c).sum()), int(y[cls == c].sum())] for c in types_}},
           'weak_info': weak[5] if weak else None, 'test_info': test[7] if test else None, 'runs': [], 'timing': {}}
    if no_ast.any():
        res['data']['train_excluded_no_ast_rows'] = int(no_ast.sum())
    imb = {k: v for k, v in {'label_source_weights': lsw_info, 'label_source_weights_md5': md5(a.label_source_weights),
                             'sampler': a.sampler if a.sampler != 'natural' else None,
                             'crt': {'epochs': a.crt_epochs, 'sampler': a.crt_sampler} if a.crt_epochs else None,
                             'class_policy': {k: sorted(v) for k, v in CLASS_POLICY.items()} if any(CLASS_POLICY.values()) else None}.items() if v}
    if imb:
        res['imbalance'] = imb

    fold_ids = list(range(K))[: a.max_folds or K]
    P_oof = {s: np.full(len(y), np.nan) for s in seeds}
    Q_oof = {s: np.zeros(len(y), bool) for s in seeds}
    BL = {r: [np.full(len(y), np.nan), np.zeros(len(y), bool)] for r in REFS}         # baseline OOF
    BT = {r: ([], []) for r in REFS}                                                    # baseline tren test
    P_te, Q_te, fold_secs = {}, {}, []
    if test is not None:
        te_df, Xt, auxt, Ft = test[0], test[1], test[2], test[3]
        Tt = seq_text(Xt)
        tcls = te_df['anchor_vuln_type'].fillna('').astype(str).values
    Xc = load_tapt_corpus(a, tok, anchor_id, end_id, res) if getattr(a, 'tapt_corpus_csv', None) else None
    for seed in seeds:
        init = None
        if Xc is not None:                  # (D) DAPT moi seed tren corpus khong nhan -> init cho giai doan A / tinh chinh
            import tapt as TP
            t0 = time.time()
            torch.manual_seed(seed)
            m = G.build_model('baseline', cfg).to(device)
            dinfo = TP.tapt_pretrain(m, Xc, a.tapt_corpus_mode, a.tapt_corpus_epochs, seed, device, TP.special_ids_from_vocab(tok),
                                     int(tok['<mask>']), aux.shape[1], batch_size=a.batch_size, lr=a.tapt_lr,
                                     mask_prob=a.tapt_mask_prob, log=lambda mm: print(mm, flush=True))
            init = {k: v.detach().cpu().clone() for k, v in m.state_dict().items()}
            del m
            torch.cuda.empty_cache()
            dinfo['seconds'] = time.time() - t0
            res.setdefault('tapt_corpus', {})[str(seed)] = dinfo
            print(f"[seed {seed}] DAPT {a.tapt_corpus_mode} tren corpus {dinfo['n_seq']} chuoi, {dinfo['optimizer_steps']} buoc, "
                  f"{dinfo['seconds']:.0f}s", flush=True)
        if weak is not None:
            t0 = time.time()
            torch.manual_seed(seed)
            m = G.build_model('baseline', cfg).to(device)
            if init is not None:            # giai doan A bat dau tu trong so DAPT
                load_init(m, init)
            tt_w = None
            if TT is not None:       # nhan yeu = che do analyzer
                tt_w = two_tier_targets(np.array(types_)[np.asarray(weak[1]).argmax(1)], weak[2], weak[3], cfg.m2_group_map)
            meta = run_epochs(m, weak[0], weak[1], weak[2], weak[3], np.arange(len(weak[2])), a.pretrain_epochs, seed, a, device, tt=tt_w)
            init = {k: v.detach().cpu().clone() for k, v in m.state_dict().items()}
            del m
            torch.cuda.empty_cache()
            res['timing'][f'pretrain_seed{seed}'] = time.time() - t0
            print(f"[seed {seed}] hoc truoc nhan yeu: {[round(h['loss'], 4) for h in meta['history']]} ({time.time() - t0:.0f}s)", flush=True)
        te_votes, te_probs = [], []
        for k in fold_ids:
            t0 = time.time()
            te_idx = np.flatnonzero(fold == k)
            va_idx = np.flatnonzero(fold == (k + 1) % K)
            tr_idx = np.flatnonzero((fold != k) & (fold != (k + 1) % K) & ~no_ast)
            torch.manual_seed(seed)
            np.random.seed(seed)
            torch.cuda.manual_seed_all(seed)
            model = G.build_model('baseline', cfg).to(device)
            skipped = load_init(model, init) if init is not None else []
            if skipped and not a.allow_partial_init:
                raise SystemExit(f'init tu giai doan A lech hinh {len(skipped)} khoa (vd {skipped[:3]}): max_len/--m2-flags phai giong nhau')
            model, tapt_info = maybe_tapt(a, model, G, cfg, X, df['file_name'].values, tok, aux.shape[1],
                                          tr_idx, va_idx, te_idx, seed, k, device, out_dir,
                                          roles=df['split_role'].values if 'split_role' in df.columns else None)
            lr0 = a.lr
            if init is not None and a.ft_lr:
                a.lr = a.ft_lr
            sw_b = cbs_weights(cls[tr_idx], clusters[tr_idx], a.cbs_class_power, a.cbs_group_power) if a.sampler == 'cbs' else None
            meta = run_epochs(model, X, aux, y_soft, w, tr_idx, a.epochs, seed, a, device, val=(va_idx, y[va_idx]), sampler_w=sw_b, tt=TT)
            a.lr = lr0
            if a.crt_epochs:             # F5 cRT: chi dau, sampler can bang, chon theo val (giu ban truoc cRT neu khong tot hon)
                ap0 = fast_ap(y[va_idx], predict(model, X[va_idx], aux[va_idx], device, a.batch_size))
                if TT is not None and getattr(a, 'select_per_class', False):     # D268 #3: same criterion as run_epochs
                    ap0 = two_tier_val_ap(model, X, aux, va_idx, TT, device, a.batch_size)
                    ap0 = -1.0 if ap0 != ap0 else ap0
                st0 = {kk: v.detach().cpu().clone() for kk, v in model.state_dict().items()}
                if a.crt_sampler == 'cbs':
                    sw_c = cbs_weights(cls[tr_idx], clusters[tr_idx], a.cbs_class_power, a.cbs_group_power)
                else:
                    cell = np.array([f'{c}:{int(v >= .5)}' for c, v in zip(cls[tr_idx], y_soft[tr_idx])])
                    _, inv, cnt = np.unique(cell, return_inverse=True, return_counts=True)
                    sw_c = 1.0 / cnt[inv]
                mc = run_epochs(model, X, aux, y_soft, w, tr_idx, a.crt_epochs, seed + 7919, a, device, val=(va_idx, y[va_idx]),
                                sampler_w=sw_c, tt=TT,
                                params=head_params(model, ('aux_processor', 'gate', 'classifier')
                                                   + (('group_head',) if getattr(a, 'crt_group_head', False) else ())))
                for prm in model.parameters():
                    prm.requires_grad_(True)
                if mc['val_ap'] <= ap0:
                    model.load_state_dict(st0)
                meta['crt'] = {'val_ap_before': ap0, 'val_ap_after': mc['val_ap'], 'kept': bool(mc['val_ap'] > ap0),
                               'best_epoch': mc['best_epoch'], 'history': mc['history']}
            p_va = predict(model, X[va_idx], aux[va_idx], device, a.batch_size)
            p_te = predict(model, X[te_idx], aux[te_idx], device, a.batch_size)
            th, th_glob = class_thresholds(y[va_idx], p_va, cls[va_idx], types_, a.min_val_pos)
            thr = lambda cc, T=th, gl=th_glob: np.array([T.get(c, gl) for c in cc])
            P_oof[seed][te_idx] = p_te
            Q_oof[seed][te_idx] = p_te >= thr(cls[te_idx])
            if TT is not None:       # D171: xac suat day du 2 tang; nguong moi cot chon tren val (dong che do ham)
                TTP = TTO.setdefault(seed, [np.full((len(y), TT[0].shape[1]), np.nan, np.float32),
                                                                     np.zeros((len(y), TT[0].shape[1]), bool)])
                pv_all = predict_two_tier(model, X[va_idx], aux[va_idx], device, a.batch_size)
                pt_all = predict_two_tier(model, X[te_idx], aux[te_idx], device, a.batch_size)
                PV = np.zeros_like(TTP[0]); PV[va_idx] = pv_all
                fv = np.intersect1d(va_idx, fn_rows_all)
                thv = two_tier_thresholds(PV, TT[0], TT[1], fv)
                TTP[0][te_idx] = pt_all
                TTP[1][te_idx] = pt_all >= thv
            if seed == seeds[0]:      # duong co so: khong phu thuoc seed, cung fold, nguong chon tren val
                fb = fit_blind(Fg[tr_idx], aux[tr_idx], y[tr_idx], w[tr_idx])
                fp = fit_prior(cls[tr_idx], y[tr_idx], w[tr_idx])
                ft = fit_tfidf(Tg[tr_idx], aux[tr_idx], y[tr_idx], w[tr_idx])
                fns = {'analyzer': (lambda idx: np.ones(len(idx)), lambda: np.ones(len(tcls)) if test is not None else None),
                       'tfidf': (lambda idx: ft(Tg[idx], aux[idx]), lambda: ft(Tt, auxt) if test is not None else None),
                       'blind': (lambda idx: fb(Fg[idx], aux[idx]), lambda: fb(Ft, auxt) if test is not None else None),
                       'prior': (lambda idx: fp(cls[idx]), lambda: fp(tcls) if test is not None else None)}
                for r, (f_g, f_t) in fns.items():
                    bth, bgl = class_thresholds(y[va_idx], f_g(va_idx), cls[va_idx], types_, a.min_val_pos)
                    s_te = f_g(te_idx)
                    BL[r][0][te_idx] = s_te
                    BL[r][1][te_idx] = s_te >= np.array([bth.get(c, bgl) for c in cls[te_idx]])
                    if test is not None:
                        st_ = f_t()
                        BT[r][0].append(st_)
                        BT[r][1].append(st_ >= np.array([bth.get(c, bgl) for c in tcls]))
            if test is not None:
                pt = predict(model, Xt, auxt, device, a.batch_size)
                te_probs.append(pt)
                te_votes.append(pt >= thr(tcls))
            sec = time.time() - t0
            fold_secs.append(sec)
            res['runs'].append({'tapt': tapt_info, 'seed': seed, 'fold': k, 'n_train': int(len(tr_idx)), 'n_val': int(len(va_idx)), 'n_test': int(len(te_idx)),
                                'best_epoch': meta['best_epoch'], 'val_ap': meta['val_ap'], 'history': meta['history'],
                                'init_skipped_keys': skipped, 'threshold_global': th_glob, 'thresholds': th,
                                'fold_test_ap': fast_ap(y[te_idx], p_te), 'seconds': sec})
            if 'crt' in meta:
                res['runs'][-1]['crt'] = meta['crt']
            print(f"[seed {seed} fold {k}] train={len(tr_idx)} val={len(va_idx)} test={len(te_idx)} | val AP {meta['val_ap']:.3f} "
                  f"(epoch {meta['best_epoch']}) | fold AP {res['runs'][-1]['fold_test_ap']:.3f} | blind {fast_ap(y[te_idx], BL['blind'][0][te_idx]):.3f} "
                  f"prior {fast_ap(y[te_idx], BL['prior'][0][te_idx]):.3f} | {sec:.0f}s" + (f' | init bo {len(skipped)} khoa' if skipped else ''), flush=True)
            del model
            torch.cuda.empty_cache()
        if test is not None:
            P_te[seed] = np.mean(te_probs, 0)
            Q_te[seed] = np.sum(te_votes, 0) >= (len(te_votes) // 2 + 1)
        json.dump(res, open(os.path.join(out_dir, 'results.json'), 'w'), indent=1, default=float)

    if TT is not None:                       # D171: bang theo ham / lop / nhom (mo ta), gop seed bang trung binh xac suat
        oo = TTO
        PP = np.mean([oo[s][0] for s in seeds], 0)
        QQ = np.sum([oo[s][1] for s in seeds], 0) >= (len(seeds) // 2 + 1)
        fr = fn_rows_all[~np.isnan(PP[fn_rows_all, 0])] if len(fn_rows_all) else fn_rows_all
        rep2 = two_tier_report(PP, TT[0], TT[1], np.full(PP.shape[1], 0.5, np.float32), fr)
        for j, nm in enumerate(FINE_CLASSES + TWO_TIER_GROUPS):      # F1 tai nguong val theo fold (da so phieu seed)
            k_ = fr[TT[1][fr, j] > 0]
            if len(k_) and 0 < TT[0][k_, j].sum() < len(k_):
                (rep2['classes'] if j < len(FINE_CLASSES) else rep2['groups'])[nm].update(
                    dict(zip(('P_valthr', 'R_valthr', 'F1_valthr'), prf(TT[0][k_, j].astype(int), QQ[k_, j]))))
        rep2['tod_group'] = a.two_tier_tod_group
        res['two_tier_function_eval'] = rep2
        print('[two-tier] theo ham (OOF, mo ta):', json.dumps({g: round(v.get('AP', NAN), 3) if v.get('AP') == v.get('AP') else None
                                                             for g, v in rep2['groups'].items()}), flush=True)

    # ---------------- slice OOF
    done = ~np.isnan(P_oof[seeds[0]])
    ens_p = np.mean([P_oof[s] for s in seeds], 0)
    ens_q = np.sum([Q_oof[s] for s in seeds], 0) >= (len(seeds) // 2 + 1)
    S = lambda arr: arr[done]
    refs = {r: (S(BL[r][0]), S(BL[r][1])) for r in REFS}
    M = res['metrics'] = {'oof_slice': {}, 'gold_e2e': None, 'test_slice': {}, 'test_units': None}
    per_seed = {s: evaluate(S(y), S(P_oof[s]), S(Q_oof[s]), S(cls), S(clusters), S(certain_neg), types_, 0) for s in seeds}
    M['oof_slice'].update(per_seed=per_seed, seed_summary=seed_summary(per_seed),
                          ensemble=evaluate(S(y), S(ens_p), S(ens_q), S(cls), S(clusters), S(certain_neg), types_, a.n_boot, refs=refs),
                          note='AP theo xac suat trung binh seed; F1 theo da so phieu')
    print_slice_table(f'GOLD slice OOF, gop {len(seeds)} seed (cum = group_id)', M['oof_slice']['ensemble'])
    # tang do nhay (builder 6.4): bo tung co -> 'without_<co>' (seen_fn_template==0 = tang CHUA THAY, PLAN 4.2)
    M['oof_slice']['strata_counts'] = {}
    for col in STRATA:
        if col not in df or not (df[col].fillna(0).astype(int) == 1).any():
            continue
        fl = df[col].fillna(0).astype(int).values == 1
        M['oof_slice']['strata_counts'][col] = {'rows_flag1_all': int(fl.sum()), 'rows_flag1_oof': int((fl & done).sum()),
                                                'pos_flag1_oof': int((fl & done & (y == 1)).sum())}
        k2 = done & ~fl
        if (fl & done).any():
            M['oof_slice'][f'ensemble_without_{col}'] = evaluate(
                y[k2], ens_p[k2], ens_q[k2], cls[k2], clusters[k2], certain_neg[k2], types_, a.n_boot, refs={r: (BL[r][0][k2], BL[r][1][k2]) for r in REFS})
            print_slice_table(f'GOLD slice OOF KHONG co dong {col}=1 ({int((fl & done).sum())} dong bo)', M['oof_slice'][f'ensemble_without_{col}'])
    if 'split_role' in df:
        M['oof_slice']['split_role_counts'] = {k: int(v) for k, v in df['split_role'].value_counts().items()}
        dom = df['split_role'].astype(str).values == 'train_only_dominant_group'
        if dom.any():
            M['oof_slice']['dominant_group_train_only'] = {'rows': int(dom.sum()), 'pos': int((dom & (y == 1)).sum()),
                                                           'note': 'fold -1: khong co diem OOF, chi bao so dem'}
            print(f"[dominant_group] {int(dom.sum())} dong / {int((dom & (y == 1)).sum())} duong chi train (fold -1) - bao rieng, khong cham")
    oof = pd.DataFrame({'row_id': df['row_id'].values[done], 'y': S(y), 'cls': S(cls), '_cluster': S(clusters),
                        'file_name': df['file_name'].values[done], 'weight': S(w), 'fold': S(fold)})
    parts = [oof.assign(seed=str(s), prob=S(P_oof[s]), pred=S(Q_oof[s]).astype(int)) for s in seeds]
    parts.append(oof.assign(seed='ens', prob=S(ens_p), pred=S(ens_q).astype(int),
                            **{f'{r}_prob': S(BL[r][0]) for r in REFS}, **{f'{r}_pred': S(BL[r][1]).astype(int) for r in REFS}))
    pd.concat(parts).to_csv(os.path.join(out_dir, 'oof_pred.csv'), index=False)

    # ---------------- dau-cuoi GOLD theo dong vang (B3)
    if done[fold >= 0].all():
        scored = {rid: {'model': (float(ens_p[i]), bool(ens_q[i])), **{r: (float(BL[r][0][i]), bool(BL[r][1][i])) for r in REFS}}
                  for i, rid in enumerate(df['row_id']) if done[i]}
        U, cnt = gold_line_units(R, scored, legacy_rows=df if a.legacy else None)
        if U is None:
            print('\n[dau-cuoi GOLD] KHONG TINH:', cnt['error'])
            M['gold_e2e'] = cnt
        else:
            P, err = gold_alarm_pool(R, scored, dict(zip(df['row_id'], df['_cluster'])), legacy_rows=df if a.legacy else None)
            M['gold_e2e'] = {'accounting': cnt}
            print(f"\n[dau-cuoi GOLD] moi dong vang dung 1 o: {cnt['by_status']} (bo {cnt['skipped_ref_status']} dong file trung/loai)")
            if err:
                print('[dau-cuoi GOLD] KHONG TINH P:', err)
                M['gold_e2e']['error'] = err
            else:
                notes = M['gold_e2e']['coverage_notes'] = gold_coverage_notes(U)
                M['gold_e2e']['table'] = gold_e2e_table(U, P, a.n_boot, 'eval')
                print_unit_table("DAU-CUOI GOLD theo dong vang, tang 'eval' (miss gom ca conflict/label0 khong diem)", M['gold_e2e']['table'])
                for c, v in notes.items():
                    print(f"  [ghi chu {c}] {v['not_evaluated']}/{v['gold_lines']} dong vang ({100 * v['not_evaluated_share']:.0f}%) KHONG duoc cham "
                          f"(nhom chi-train/seen/...); trong tang eval: miss_conflict {v['miss_conflict']}, miss_label0 {v['miss_label0']}")
                if 'stratum' in U and (U['stratum'] == 'seen').any():
                    M['gold_e2e']['table_seen'] = gold_e2e_table(U, P, a.n_boot, 'seen')
                    if M['gold_e2e']['table_seen']:
                        print_unit_table("DAU-CUOI GOLD tang 'seen' (da thay khuon ham; bao rieng)", M['gold_e2e']['table_seen'])
                P.to_csv(os.path.join(out_dir, 'gold_pool.csv'), index=False)
            U.to_csv(os.path.join(out_dir, 'gold_units.csv'), index=False)
    else:
        print('\n[dau-cuoi GOLD] bo qua: --max-folds -> chua cham du fold CV')

    # ---------------- bo test (DEV mac dinh)
    if test is not None:
        names, labels = test[5], test[6]
        tclu, tsub = te_df['_cluster'].values, te_df['_subset'].values
        yt = te_df['gold_match'].values.astype(float)
        has = ~np.isnan(yt)
        ens_pt = np.mean([P_te[s] for s in seeds], 0)
        ens_qt = np.sum([Q_te[s] for s in seeds], 0) >= (len(seeds) // 2 + 1)
        tb = {r: (np.mean(BT[r][0], 0), np.sum(BT[r][1], 0) >= (len(BT[r][1]) // 2 + 1)) for r in REFS}
        for sub in ['all'] + sorted(set(tsub)):
            m = has & (np.ones(len(yt), bool) if sub == 'all' else tsub == sub)
            if m.any():
                M['test_slice'][sub] = evaluate(yt[m].astype(int), ens_pt[m], ens_qt[m], tcls[m], tclu[m], has[m] & (yt[m] == 0),
                                                sorted(set(tcls[m])), a.n_boot, refs={r: (v[0][m], v[1][m]) for r, v in tb.items()})
        if 'all' in M['test_slice']:
            print_slice_table('TEST slice (nhan gold_match cap contract/ham; bang phu)', M['test_slice']['all'])
        TU = test_units(te_df, names, labels, a.keep_solidifi)
        tabs, D = test_unit_tables(TU, {'model': (ens_pt, ens_qt), **tb}, a.n_boot)
        M['test_units'] = {'tables': tabs, 'units_per_subset': {k: int(v) for k, v in TU['subset'].value_counts().items()},
                           'subset_vs_stored_tier_mismatch': int((TU['subset'] != TU['tier_stored']).sum())}
        for sub, t in tabs.items():
            tag = ' (CON SO KET LUAN)' if sub in ('cgt_human', 'scrubd') else (' (NHAN TAO)' if sub == 'cgt_solidifi' else '')
            print_unit_table(f"TEST {test[7]['mode']} theo DON VI / {sub}{tag}", t)
        D.insert(0, 'schema', SCHEMA_VERSION)
        D[TEST_UNITS_COLS].to_csv(os.path.join(out_dir, 'test_units.csv'), index=False)
        # schema on dinh de Van phong Kiem dinh tu tinh lai (CRITIQUE 6.13.7): 1 dong / (slice, seed|ens)
        tdf = pd.DataFrame({'schema': SCHEMA_VERSION, 'run': a.run_name, 'row': te_df['_row'].values, 'file_name': te_df['file_name'].values,
                            'src_path': te_df['src_path'].values, 'cluster': tclu, 'subset': tsub, 'anchor_vuln_type': tcls,
                            'anchor_line': te_df['anchor_line'].values, 'gold_function': te_df['gold_function'].fillna('').values,
                            'gold_match': yt})
        parts = []
        for sd in [str(x) for x in seeds] + ['ens']:
            pm, qm = (P_te[int(sd)], Q_te[int(sd)]) if sd != 'ens' else (ens_pt, ens_qt)
            cols = {'seed': sd, 'model_prob': pm, 'model_pred': qm.astype(int)}
            for r in REFS:
                cols[f'{r}_prob'] = tb[r][0] if sd == 'ens' else np.nan
                cols[f'{r}_pred'] = tb[r][1].astype(int) if sd == 'ens' else -1
            parts.append(tdf.assign(**cols))
        pd.concat(parts)[TEST_PRED_COLS].to_csv(os.path.join(out_dir, 'test_pred.csv'), index=False)
        json.dump(SCHEMA, open(os.path.join(out_dir, 'SCHEMA.json'), 'w'), indent=1)

    res['timing'].update({'total_sec': time.time() - T0, 'fold_sec_mean': float(np.mean(fold_secs)), 'fold_sec_all': fold_secs,
                          'epoch_sec_mean': float(np.mean([h['sec'] for r in res['runs'] for h in r['history']]))})
    json.dump(res, open(os.path.join(out_dir, 'results.json'), 'w'), indent=1, default=float)
    print(f"\nThoi gian: tong {res['timing']['total_sec']:.0f}s | {res['timing']['fold_sec_mean']:.0f}s/fold | "
          f"{res['timing']['epoch_sec_mean']:.1f}s/epoch\nDa ghi {out_dir}/")


def seed_summary(per_seed):
    out = {}
    first = next(iter(per_seed.values()))
    for c in first['classes']:
        for k in ('AP', 'F1'):
            v = [x for x in (ev['classes'].get(c, {}).get(k, NAN) for ev in per_seed.values()) if not _isnan(x)]
            if v:
                out[f'{c}|{k}'] = {'mean': float(np.mean(v)), 'std': float(np.std(v)), 'worst': float(np.min(v))}
    return out


# ================================================================== kiem don vi (CPU)
def load_tapt_corpus(a, tok, anchor_id, end_id, res):
    """(D) doc corpus khong nhan: chi cot indices + file_name, bo file trong --tapt-corpus-exclude, encode nhu gold
    (cat quanh VULN_START ve max_len). Khong doc nhan. Ghi md5/so dong vao res['tapt_corpus_info']."""
    cdf = pd.read_csv(a.tapt_corpus_csv, usecols=lambda c: c in ('indices', 'file_name', 'tokenization_source'), low_memory=False)
    n0 = len(cdf)
    if 'tokenization_source' in cdf.columns:
        cdf = cdf[cdf['tokenization_source'] == 'anchor_slice']
    excl = {l.strip() for l in open(a.tapt_corpus_exclude) if l.strip()} if a.tapt_corpus_exclude else set()
    n1 = len(cdf)
    cdf = cdf[~cdf['file_name'].astype(str).isin(excl)]
    remap = None
    if a.tapt_corpus_vocab and md5(a.tapt_corpus_vocab) != md5(a.vocab):
        remap = remapper(load_tokens(a.tapt_corpus_vocab), tok)
    Xc, mx, unk = encode(cdf['indices'], a.max_len, anchor_id, end_id, remap)[:3]
    import tapt as TP
    res['tapt_corpus_info'] = {'csv': a.tapt_corpus_csv, 'csv_md5': md5(a.tapt_corpus_csv), 'exclude_md5': md5(a.tapt_corpus_exclude),
                               'vocab_md5': md5(a.tapt_corpus_vocab or a.vocab), 'rows_in': int(n0), 'rows_anchor_slice': int(n1),
                               'rows_used': int(len(cdf)), 'files_excluded': len(excl), 'unk_rate': float(unk),
                               'corpus_md5': TP.corpus_md5(Xc)}
    print('[tapt-corpus]', res['tapt_corpus_info'], flush=True)
    return Xc


def maybe_tapt(a, model, G, cfg, X, file_names, tok, n_aux, tr_idx, va_idx, te_idx, seed, k, device, out_dir, roles=None):
    """P11. a.tapt == 'off' -> tra lai DUNG doi tuong model, khong cham RNG, khong import (nguyen ban).
    Khac: MLM/RTD tren CHI dong train cua fold k (tru --tapt-exclude-files), dung lai model, nap strict=True,
    roi KHOI PHUC trang thai RNG (torch CPU/CUDA, numpy) cua truoc TAPT -> off va mlm chi khac nhau o chinh TAPT.
    -> (model, info|None)"""
    if getattr(a, 'tapt', 'off') == 'off':
        return model, None
    import torch
    import tapt as TP
    excl = {l.strip() for l in open(a.tapt_exclude_files) if l.strip()} if a.tapt_exclude_files else set()
    fn = np.asarray(file_names).astype(str)
    c_idx = np.array([i for i in tr_idx if fn[i] not in excl], dtype=np.int64)
    if set(c_idx.tolist()) & set(np.asarray(te_idx).tolist()):
        raise SystemExit('corpus TAPT cham fold test')
    if set(c_idx.tolist()) & set(np.asarray(va_idx).tolist()):
        raise SystemExit('corpus TAPT cham fold val')
    rng_cpu = torch.get_rng_state()
    rng_cuda = torch.cuda.get_rng_state_all() if torch.cuda.is_available() else None
    rng_np = np.random.get_state()
    t1 = time.time()
    info = TP.tapt_pretrain(model, X[c_idx], a.tapt, a.tapt_epochs, seed, device, TP.special_ids_from_vocab(tok),
                            int(tok['<mask>']), n_aux, batch_size=a.batch_size, lr=a.tapt_lr,
                            mask_prob=a.tapt_mask_prob, log=lambda m: print(m, flush=True))
    info.update({'n_excluded_rows': int(len(tr_idx) - len(c_idx)), 'seconds': time.time() - t1,
                 'exclude_md5': md5(a.tapt_exclude_files)})
    if roles is not None:                   # corpus theo split_role (cv / train_only_library / train_only_dominant_group ...)
        rr = np.asarray(roles).astype(str)[c_idx]
        info['n_seq_by_split_role'] = {str(r): int((rr == r).sum()) for r in sorted(set(rr.tolist()))}
    state = {kk: v.detach().cpu().clone() for kk, v in model.state_dict().items()}
    if a.tapt_save and out_dir:
        torch.save(state, os.path.join(out_dir, f'tapt_{a.tapt}_seed{seed}_fold{k}.pt'))
    model = G.build_model('baseline', cfg).to(device)
    model.load_state_dict(state, strict=True)
    torch.set_rng_state(rng_cpu)            # khoi phuc SAU khi dung lai model (build_model cung tieu RNG)
    if rng_cuda is not None:
        torch.cuda.set_rng_state_all(rng_cuda)
    np.random.set_state(rng_np)
    print(f"[tapt] seed {seed} fold {k}: corpus {info['n_seq']} chuoi / {info['n_tok']} token, md5 {info['corpus_md5']}, "
          f"loai tru {info['n_excluded_rows']} dong, {info['optimizer_steps']} buoc / {info['epochs']} epoch, "
          f"theo split_role {info.get('n_seq_by_split_role')}, {info['seconds']:.0f}s", flush=True)
    return model, info


def selftest():
    import tempfile
    from sklearn.metrics import average_precision_score
    ok = []

    def check(name, cond, detail=''):
        ok.append(bool(cond))
        print(f"  [{'OK ' if cond else 'SAI'}] {name} {detail}")
    print('== selftest train_model2_v6 (CPU)')
    rng = np.random.default_rng(0)
    mx = 0
    for t in range(2000):
        n = int(rng.integers(2, 60))
        yy = rng.integers(0, 2, n)
        if yy.sum() in (0, n):
            continue
        pp = rng.integers(0, 5, n) / 4.0 if t % 2 else rng.random(n)
        mx = max(mx, abs(fast_ap(yy, pp) - average_precision_score(yy, pp)))
    check('fast_ap == sklearn (ca diem bang nhau)', mx < 1e-12, f'max |diff| {mx:.1e}')
    # M6 (toy cua phan bien): 2 duong duoc phu, 2 am, 2 duong bo sot
    y = np.array([1, 1, 0, 0])
    p = np.array([.9, .8, .1, .2])
    u = pd.DataFrame({'cls': ['A', 'A'], '_cluster': ['u1', 'u2']})
    ev = evaluate(y, p, p >= .5, np.array(['A'] * 4), np.array(list('abcd')), np.zeros(4, bool), ['A'], 0, u)
    e = ev['end_to_end']['classes']['A']
    check('M6 toy: AP_e2e = 0.5 (truoc 0.833), R_e2e = 0.5', abs(e['AP'] - 0.5) < 1e-12 and abs(e['R'] - 0.5) < 1e-12,
          f"(AP {e['AP']:.3f}, R {e['R']:.3f}, coverage {ev['classes']['A']['coverage']:.3f})")
    yy, pp = rng.integers(0, 2, 200), rng.random(200)
    U = {'y': yy, 'score': pp, 'pred': pp > .5, 'cov': np.ones(200, bool), 'cls': np.array(['A'] * 200), 'clu': np.arange(200).astype(str)}
    check('AP_e2e khong bo sot == AP sklearn', abs(unit_core(U, _take(U, np.arange(200)), ['A'], None)['A|AP'] - average_precision_score(yy, pp)) < 1e-12)
    # B3 / B4 tren du lieu tu dung dinh dang 6.2
    with tempfile.TemporaryDirectory() as d:
        pd.DataFrame({'file_name': ['f1', 'f2', 'f2dup', 'f3', 'fbad', 'f4'], 'status': ['kept', 'kept', 'duplicate', 'kept', 'excluded:injected', 'kept'],
                      'kept_as': ['', '', 'f2', '', '', ''], 'group_id': ['g1', 'g1', 'g1', 'g3', '', 'g4'],
                      'fold': [0, 0, 0, 1, -2, -1], 'clean_file': 0}).to_csv(os.path.join(d, 'file_groups.csv'), index=False)
        pd.DataFrame({'row_id': ['r1', 'r2', 'r3'], 'group_id': ['g1', 'g1', 'g3'], 'fold': [0, -2, 1], 'source': 'gold_handlabel'}).to_csv(
            os.path.join(d, 'dataset_v6.csv'), index=False)
        pd.DataFrame({'file_name': ['f1', 'f2', 'f2', 'f3', 'f3', 'f2dup'], 'bench': 'x', 'line': [10, 20, 30, 5, 6, 20],
                      'class': ['IntegerUO', 'IntegerUO', 'IntegerUO', 'Timestamp', 'Timestamp', 'IntegerUO'],
                      'accept': ['IntegerUO', 'IntegerUO', 'IntegerUO', 'Timestamp', 'Timestamp', 'IntegerUO'], 'dasp': '',
                      'status': ['covered', 'covered', 'conflict', 'uncovered', 'covered_train_only', 'duplicate_file'], 'reason': '',
                      'group_row_ids': ['r1', 'r1', 'r2', '', '', ''], 'group_folds': '', 'unit_group_id': ['g1', 'g1', 'g1', 'g3', 'g3', 'g1'],
                      'unit_fold': [0, 0, 0, 1, 1, 0], 'kept_as': ''}).to_csv(os.path.join(d, 'gold_lines.csv'), index=False)
        pd.DataFrame({'group_row_id': ['r1', 'r1', 'r3'], 'file_name': ['f1', 'f2', 'f3'], 'anchor_line': [10, 20, 7],
                      'anchor_vuln_type': ['IntegerUO', 'IntegerUO', 'Timestamp'], 'slice_lines': ['10', '20', '7'],
                      'member_label': [1, 1, 0], 'member_gold_in_slice_v6': [1, 1, 0], 'member_fold': [0, 0, 1]}).to_csv(os.path.join(d, 'dedup_members.csv'), index=False)
        R = load_ref(d)
        json.dump({'purpose': 'PLUMBING CHECK ONLY - NOT FOR TRAINING'}, open(os.path.join(d, 'MANIFEST.json'), 'w'))
        try:
            load_ref(d)
            plumb_stop = False
        except SystemExit:
            plumb_stop = True
        os.remove(os.path.join(d, 'MANIFEST.json'))
        check('REVIEW_PIPELINE 17: ban dung MANIFEST purpose PLUMBING -> tu choi (SystemExit)', plumb_stop)
        sc = {'r1': {'model': (0.7, True), 'blind': (0.4, False), 'prior': (0.3, False)},
              'r3': {'model': (0.2, False), 'blind': (0.5, True), 'prior': (0.3, False)}}
        Ug, cnt = gold_line_units(R, sc)
        st = dict(zip(Ug['unit_id'], Ug['status']))
        check('B3: f2:20 duoc tinh phu qua dai dien nhom r1 (ban trung da gop)', st['f2|20'] == 'covered' and Ug.set_index('unit_id').loc['f2|20', 'model_score'] == 0.7)
        check('B3/6.1: conflict khong diem trong tang eval -> miss_conflict (diem 0, dem rieng); uncovered -> miss; train-only -> excluded',
              st['f2|30'] == 'miss_conflict' and st['f3|5'] == 'miss' and st['f3|6'] == 'excluded_train_only')
        check('B3: moi dong vang dung 1 o; dong file trung khong dem 2 lan', cnt['total_lines'] == 5 and sum(cnt['by_status'].values()) == 5
              and cnt['skipped_ref_status'] == 1, str(cnt['by_status']))
        P, _ = gold_alarm_pool(R, sc, {'r1': 'g1', 'r3': 'g3'})
        t = gold_e2e_table(Ug, P, 50)
        r_ = t['classes']['IntegerUO']
        check('B3: R_e2e theo dong vang (IntegerUO 2/3: f2:30 conflict = bo sot; Timestamp 0/1)',
              abs(r_['R'] - 2 / 3) < 1e-12 and t['classes']['Timestamp']['n_pos_miss'] == 1, f"(R IntegerUO {r_['R']:.3f})")
        nt = gold_coverage_notes(Ug)
        check('6.1: ghi chu so dong vang khong duoc cham theo lop (Timestamp 1/2 train-only)', nt['Timestamp']['not_evaluated'] == 1 and nt['IntegerUO']['miss_conflict'] == 1)
        grp, fo = legacy_folds(['f1', 'f2dup', 'f3', 'f4', 'zz', 'fbad'], R)
        check('B4: fold legacy = fold NHOM (qua kept_as); khong nhom/loai -> bo; nhom khong CV -> -1',
              grp == ['g1', 'g1', 'g3', 'g4', None, None] and fo == [0, 0, 1, -1, None, None], str(list(zip(grp, fo))))
        L = pd.DataFrame({'row_id': ['L1', 'L2'], 'file_name': ['f1', 'f3'], 'anchor_vuln_type': ['IntegerUO', 'Timestamp'],
                          '_lines': [{10, 11}, {7}], 'fold': [0, 1], '_cluster': ['g1', 'g3']})
        sl = {'L1': {'model': (0.9, True), 'blind': (0.1, False), 'prior': (0.3, False)},
              'L2': {'model': (0.3, False), 'blind': (0.2, False), 'prior': (0.3, False)}}
        Ul, _ = gold_line_units(R, sl, legacy_rows=L)
        s2 = dict(zip(Ul['unit_id'], Ul['status']))
        check('B4: legacy cham tren CUNG don vi dong vang; Timestamp +-1 (f3:6 phu boi dong 7)',
              set(s2) == set(st) and s2['f1|10'] == 'covered' and s2['f3|6'] == 'covered' and s2['f2|20'] == 'miss', str(s2))
        Pl, _ = gold_alarm_pool(R, sl, {}, legacy_rows=L)
        check('B4: nhan bo bao dong legacy tinh lai theo dinh nghia v6 (L2 dong 7 chua vang Timestamp 6 -> 1)', list(Pl['y']) == [1, 1])
        EA, acc = gold_eval_units(Ul)
        pr = paired_units(EA, Pl, EA.copy(), Pl.copy(), acc, 50)
        check('B4: paired_units 2 ban giong het -> delta 0', all(v['delta'] == 0 and v['ci95'] == [0.0, 0.0] for v in pr['metrics'].values()))
    # M7 + M5
    te = pd.DataFrame({'file_name': ['cgt__a', 'cgt__a', 'scrubd__b'], 'anchor_vuln_type': ['Reentrancy', 'IntegerUO', 'Reentrancy'], 'gold_function': ['', '', 'C.f']})
    names = {'cgt__a': {'cluster': 'K1'}, 'scrubd__b': {'cluster': 'K2'}, 'cgt__c': {'cluster': 'K1'}}
    labels = {'cgt__a': {'cgt': {'reentrancy': {'sources': ['CodeSmells'], 'tier': 'human', 'y': 1}, 'arithmetic': {'sources': ['Zeus'], 'tier': 'tool', 'y': 0}}},
              'cgt__c': {'cgt': {'reentrancy': {'sources': ['CodeSmells', 'Zeus'], 'tier': 'tool', 'y': 1}}},
              'scrubd__b': {'scrubd': {'C.f': {'RE': 1, 'UX': 0}}}}
    TU = test_units(te, names, labels, False)
    z = np.zeros(3, bool)
    tabs, D = test_unit_tables(TU, {'model': (np.array([.9, .2, .6]), np.array([True, False, True])), 'blind': (np.full(3, .5), z), 'prior': (np.full(3, .5), z)}, 0)
    check('M7: don vi CGT khong slice (cgt__c) = bo sot trong tap con cgt_tool', tabs['cgt_tool']['classes']['reentrancy']['n_pos_miss'] == 1)
    check('M7: tap con theo dinh nghia HUMAN (CodeSmells+Zeus -> tool) khop tier luu', (TU['subset'] == TU['tier_stored']).all())
    check('M7: tong don vi cac tap con == tong', sum(t['n_units'] for s, t in tabs.items() if s != 'all') == tabs['all']['n_units'])
    check('M5: cum test = cluster cua manifest (2 file chung K1 -> 1 cum duong)', tabs['all']['classes']['reentrancy']['n_pos_clusters'] == 1)
    # B5
    with tempfile.TemporaryDirectory() as d:
        json.dump({'files': [{'name': 'cgt__L', 'cluster': 'L', 'orig_sha256': 'deadbeef', 'sha256': 'beef'}]}, open(os.path.join(d, 'LOCK.json'), 'w'))
        json.dump({'files': [{'name': 'cgt__D', 'cluster': 'D'}], 'pool_src': d}, open(os.path.join(d, 'DEV.json'), 'w'))
        json.dump({}, open(os.path.join(d, 'DEV_labels.json'), 'w'))
        open(os.path.join(d, 'cgt__D'), 'w').write('contract X {}')
        ns = argparse.Namespace(lock_manifest=os.path.join(d, 'LOCK.json'), test_manifest=os.path.join(d, 'DEV.json'), test_labels=None,
                                final_eval=False, run_name='t', sealed_hashes=None)
        t2, _, _, info = lock_guard(pd.DataFrame({'file_name': ['cgt__L', 'cgt__D', 'cgt__L']}), ns)
        check('B5: dong LOCK bi bo truoc khi cham', list(t2['file_name']) == ['cgt__D'] and info['rows_lock_dropped_before_scoring'] == 2)

        def refused(df_, ns_):
            try:
                lock_guard(df_, ns_)
                return False
            except SystemExit:
                return True
        x = sha256_file(os.path.join(d, 'cgt__D'))
        json.dump({'files': [{'name': 'cgt__L', 'cluster': 'L', 'orig_sha256': x}]}, open(os.path.join(d, 'LOCK.json'), 'w'))
        check('B5: file DEV trung sha256 voi LOCK (doi ten) -> dung', refused(pd.DataFrame({'file_name': ['cgt__D']}), ns))
        json.dump({'files': [{'name': 'cgt__L', 'cluster': 'L'}]}, open(os.path.join(d, 'LOCK.json'), 'w'))
        open(os.path.join(d, 'sealed_hashes.txt'), 'w').write(f"# h\nfile_norm_md5\t{norm_md5(os.path.join(d, 'cgt__D'))}\tsealed\n")
        ns.sealed_hashes = os.path.join(d, 'sealed_hashes.txt')
        check('B5: file trung bo niem phong (sealed_hashes.txt) -> dung', refused(pd.DataFrame({'file_name': ['cgt__D']}), ns))
        ns.sealed_hashes = None
        json.dump({'files': [{'name': 'cgt__D', 'cluster': 'D'}]}, open(os.path.join(d, 'LOCK.json'), 'w'))
        check('B5: --test-manifest chua file LOCK -> dung', refused(pd.DataFrame({'file_name': ['cgt__D']}), ns))
        ns.final_eval = True
        open(os.path.join(d, 'LOCK.sha256'), 'w').write(f"{sha256_file(os.path.join(d, 'LOCK.json'))}  LOCK.json\n# SEAL abc\n")
        open(os.path.join(d, 'EVAL_LOG.md'), 'w').write('SEAL abc\n')
        check('B5: --final-eval khi EVAL_LOG chua co dong cua run -> dung', refused(pd.DataFrame({'file_name': ['cgt__D']}), ns))
    ns2 = argparse.Namespace(test=None)
    check('B5: --test khong co mac dinh', ns2.test is None and '--test' in open(os.path.abspath(__file__)).read())
    A = pd.DataFrame({'y': y, 'prob': p, 'pred': (p >= .5).astype(int), 'cls': 'A', '_cluster': list('abcd')})
    d0 = paired_delta(A, A.copy(), ['A'], 100)['metrics'].get('micro|AP', {})
    check('paired slice: 2 lan chay giong het -> delta 0, KTC [0,0]', d0.get('delta') == 0 and d0.get('ci95') == [0.0, 0.0])
    # C104: lop yeu chi co duong bi bo
    with tempfile.TemporaryDirectory() as d:
        pd.DataFrame({'indices': ['1,2,3'] * 4, 'anchor_vuln_type': ['A', 'A', 'B', 'B'], 'label': [1, 1, 1, 0], 'weight': 1.0}).to_csv(os.path.join(d, 'w.csv'), index=False)
        json.dump({'TOKEN': {'<pad>': 0, '<unk>': 1, 'VULN_START': 2}}, open(os.path.join(d, 'v.json'), 'w'))
        aw = argparse.Namespace(weak=os.path.join(d, 'w.csv'), weak_vocab=None, vocab=os.path.join(d, 'v.json'), max_len=8,
                                weak_min_per_label=1, weak_keep_single_label=False, weak_zero_aux=False,
                                weak_target_rates=None, weak_no_rebalance=True, weak_classes=None)
        wk = load_weak(aw, load_tokens(aw.vocab), 2, None, ['A', 'B'])
        check('C104: lop yeu A (chi co duong) bi bo, B giu', wk[5]['classes_missing_a_label'] == ['A'] and wk[5]['n'] == 2)
        aw.weak_classes = 'A'
        aw.weak_keep_single_label = True
        wk2 = load_weak(aw, load_tokens(aw.vocab), 2, None, ['A', 'B'])
        check('D55: --weak-classes chi giu lop chi dinh', wk2[5]['n'] == 2 and wk2[5]['rows_other_classes_dropped'] == 2)
    cl_ = np.array(['A'] * 10 + ['B'] * 4)
    y_ = np.array([1] * 9 + [0] + [1, 0, 0, 0], np.float32)
    w2, rb = rebalance_weights(cl_, y_, np.ones(14, np.float32), {'A': 0.2, 'B': 0.5})
    check('D55: can lai trong so -> ty le duong co trong so = dich, tong trong so lop giu nguyen',
          abs(rb['A']['weak_pos_rate_after'] - 0.2) < 1e-6 and abs(rb['B']['weak_pos_rate_after'] - 0.5) < 1e-6
          and abs(w2[:10].sum() - 10) < 1e-4 and abs(w2[10:].sum() - 4) < 1e-4, f"(A 0.9 -> {rb['A']['weak_pos_rate_after']:.2f})")
    # IMBALANCE 6 (D65): F1-F5
    yy_ = np.array([1, 0, 1, 0, 0, 0, 0, 0, 0, 1])
    pp_ = np.array([.9, .8, .7, .6, .5, .4, .3, .2, .1, .05])
    rp, fn = op_points(pp_[yy_ == 1], 3, yy_, pp_)
    check('F1: R@P50 = 2/3 (nguong 0.7: P 2/3), FNR@FPR1% = 2/3 (chi nguong 0.9 co FPR 0)', abs(rp - 2 / 3) < 1e-12 and abs(fn - 2 / 3) < 1e-12)
    check('F1: Kish n_eff (cum 3,1 duong) = 16/10', abs(kish_neff(['a', 'a', 'a', 'b']) - 1.6) < 1e-12)
    rowt = {'AP': 0.6, 'AP@prior': 0.2}
    _nap(rowt)
    rown = {'AP': 0.1, 'AP@prior': 0.2}
    _nap(rown)
    check('F1: nAP = (0.6-0.2)/(1-0.2) = 0.5; nAP am giu nguyen (-0.125)', abs(rowt['nAP'] - 0.5) < 1e-12 and abs(rown['nAP'] + 0.125) < 1e-12)
    cw = cbs_weights(np.array(['A'] * 4 + ['B']), np.array(['g1', 'g1', 'g1', 'g2', 'g3']), 0.5, 0.5)
    check('F4: cbs khoi luong lop ~ sqrt(N_c) (A 2/3, B 1/3)', abs(cw[:4].sum() - 2 / 3) < 1e-12 and abs(cw[4] - 1 / 3) < 1e-12)
    wl, inf_ = apply_label_source_weights(np.ones(4, np.float32), np.array([1, 1, 0, 1.]), np.array(['A', 'B', 'A', 'A']),
                                          np.array(['s1', 's1', 's1', 's2']), {'A|s1': 0.08, '*|s2': 0.5})
    check('F3: chi nhan duong theo khoa lop|nguon (am giu nguyen; khoa thieu -> bao cao)',
          np.allclose(wl, [0.08, 1, 1, 0.5]) and inf_['positives_without_key'] == {'B|s1': 1})
    REPORT['nap'], REPORT['classes'] = True, ['A']
    evx = evaluate(yy_, pp_, pp_ > .5, np.array(['A'] * 10), np.arange(10).astype(str), np.zeros(10, bool), ['A'], 0,
                   refs={'prior': (np.full(10, .3), np.zeros(10, bool)), 'blind': (pp_[::-1].copy(), np.zeros(10, bool))})
    REPORT['nap'], REPORT['classes'] = False, []
    check('F1/F2: bang co nAP, R@P50, n_eff, PR va khoi certified (macro, micro, micro chuan hoa thu hang, micro prior)',
          all(k in evx['classes']['A'] for k in ('nAP', 'R@P50', 'FNR@FPR1', 'n_pos_eff_kish', 'pr_curve'))
          and all(k in evx['certified'] for k in ('macro_AP', 'micro_AP', 'micro_AP_rank_norm', 'micro_AP_prior')))
    evy = evaluate(yy_, pp_, pp_ > .5, np.array(['A'] * 10), np.arange(10).astype(str), np.zeros(10, bool), ['A'], 0,
                   refs={'prior': (np.full(10, .3), np.zeros(10, bool)), 'blind': (pp_[::-1].copy(), np.zeros(10, bool))})
    check('co tat: bang KHONG co khoa moi (giong ban cu)', 'nAP' not in evy['classes']['A'] and 'certified' not in evy)
    # CLASS_DROP_PREREG_v2 5.2: LOAI / HA
    with tempfile.TemporaryDirectory() as d:
        pd.DataFrame({'source': ['gold_handlabel', 'bccc_weak'], 'tokenization_source': 'anchor_slice', 'label': [1, 1], 'weight': 1.0,
                      'fold': [0, -1], 'group_id': ['g', None], 'slice_lines': ['1', '2'], 'anchor_vuln_type': 'A', 'indices': '1,2',
                      'file_name': ['f', 'w']}).to_csv(os.path.join(d, 'ds.csv'), index=False)
        gdf, ginfo = load_gold(argparse.Namespace(data=os.path.join(d, 'ds.csv'), legacy=False, drop_gold_outside_slice=False), {})
        check('dong nhan yeu (source != gold_handlabel) trong dataset_v6 KHONG vao train gold', len(gdf) == 1 and ginfo.get('non_gold_rows_dropped') == {'bccc_weak': 1})
    t_s, n_s = drop_unlabeled_safe(pd.DataFrame({'anchor_vuln_type': ['IntegerUO', 'Safe_IntegerUO', 'Safe_Reentrancy', 'Reentrancy']}))
    check('C114(c): dong Safe_* cua bo test bi bo va dem', n_s == 2 and list(t_s['anchor_vuln_type']) == ['IntegerUO', 'Reentrancy'])
    sub_df = pd.DataFrame({'bench': ['smartbugs', 'salzano', 'salzano', 'salzano'], 'src_path': ['reentrancy/x.sol', 'sb_results_contracts/a.sol',
                           'zeus_safe_contracts/b.sol', 'zeus_vulnerable_contracts/c.sol'], 'label_subsource': ['', '', 'audit_llm2', '']})
    check('F3: ten nguon con khop score_r1h (SB-curated, smartbugs_results, audit_llm2 ghi de, zeus_vulnerable)',
          list(label_subsource(sub_df)) == ['SB-curated', 'smartbugs_results', 'audit_llm2', 'zeus_vulnerable'])
    CLASS_POLICY['drop'] = {'TransactionOrderDependence', 'GasException'}
    te_d = pd.DataFrame({'file_name': ['cgt__a', 'cgt__a', 'cgt__a'], 'anchor_vuln_type': ['TransactionOrderDependence', 'DenialOfService', 'GasException'],
                         'gold_function': ['', '', '']})
    lab_d = {'cgt__a': {'cgt': {'front_running': {'sources': ['Zeus'], 'tier': 'tool', 'y': 1},
                                'denial_of_service': {'sources': ['Zeus'], 'tier': 'tool', 'y': 1}}}}
    TUd = test_units(te_d, {'cgt__a': {'cluster': 'K'}}, lab_d, False)
    CLASS_POLICY['drop'] = set()
    check('LOAI: don vi front_running (chi TOD) bi bo; DoS giu nhung khong dung slice GasException',
          list(TUd['unit_id']) == ['cgt__a|denial_of_service'] and list(TUd['slices']) == [[1]])
    try:
        run_epochs(None, np.zeros((2, 4), np.int64), np.zeros((2, 1), np.float32), np.array([0., -1.]), np.ones(2, np.float32),
                   np.arange(2), 1, 0, argparse.Namespace(batch_size=2, lr=1e-3), None)
        neg_stop = False
    except (AssertionError, SystemExit):
        neg_stop = True
    check('B1: run_epochs dung han khi targets.min() < 0', neg_stop)
    CLASS_POLICY['demote'] = {'A'}
    evd = evaluate(yy_, pp_, pp_ > .5, np.array(['A'] * 10), np.arange(10).astype(str), np.zeros(10, bool), ['A'], 30,
                   refs={'prior': (np.full(10, .3), np.zeros(10, bool)), 'blind': (pp_[::-1].copy(), np.zeros(10, bool))})
    CLASS_POLICY['demote'] = set()
    check('HA: lop bi ha duoc danh dau va khong vao Holm', evd['classes']['A'].get('demoted') and 'A' not in evd.get('holm_classes', []))
    # D111/D108-1: aux chi la one-hot loai; cot *_code_length khong bao gio vao model
    import types as _tyc
    cfg_ok = _tyc.SimpleNamespace(num_aux_features=2, selected_aux_names=['aux0', 'aux1'])
    oh = onehot(pd.Series(['A', 'B', 'A']), ['A', 'B'])
    ok1 = check_model_inputs(oh, ['A', 'B'], cfg_ok)

    def _stops(f):
        try:
            f()
            return False
        except (AssertionError, SystemExit):
            return True
    leak = np.hstack([oh, np.array([[812.0], [95.0], [40.0]])])          # vd sliced_code_length lot vao
    s1 = _stops(lambda: check_model_inputs(leak, ['A', 'B'], _tyc.SimpleNamespace(num_aux_features=3, selected_aux_names=['aux0', 'aux1', 'aux2'])))
    s2 = _stops(lambda: check_model_inputs(oh, ['A', 'B'], _tyc.SimpleNamespace(num_aux_features=2, selected_aux_names=['aux0', 'sliced_code_length'])))
    s3 = _stops(lambda: check_model_inputs(oh * 0.5, ['A', 'B'], cfg_ok))
    import train_gold_slices as G_
    cfg_h = G_.make_config(100, 29, 2, 32)
    check('D111: aux = one-hot loai; cot *_code_length / dac trung lien tuc / ten cau hinh cu -> dung han; make_config cua harness sach',
          ok1 and s1 and s2 and s3 and check_model_inputs(oh, ['A', 'B'], cfg_h))
    try:
        import torch
        import train_gold_slices as G
        cfg_ = G.make_config(60, 29, 3, 32)
        cfg_.embedding_dim, cfg_.num_layers, cfg_.aux_projection_dim = 24, 1, 8
        m_ = G.build_model('baseline', cfg_)
        hp = head_params(m_)
        n_all = sum(p_.numel() for p_ in m_.parameters())
        n_head = sum(p_.numel() for p_ in hp)
        frozen = all(not p_.requires_grad for n_, p_ in m_.named_parameters() if n_.split('.')[0] not in ('aux_processor', 'gate', 'classifier'))
        for p_ in m_.parameters():
            p_.requires_grad_(True)
        check('F5: head_params chi lay classifier/aux/gate, encoder dong bang', 0 < n_head < n_all and frozen, f'({n_head}/{n_all} tham so)')
    except Exception as e:      # pragma: no cover
        check('F5 head_params', False, repr(e))
    # M3 / D8: blind va prior co mat trong bang
    cc = np.array(['A', 'B'] * 50)
    yy = rng.integers(0, 2, 100)
    pp = rng.random(100)
    ev = evaluate(yy, pp, pp > .5, cc, np.arange(100).astype(str), np.zeros(100, bool), ['A', 'B'], 50,
                  refs={'blind': (rng.random(100), z.repeat(34)[:100]), 'prior': (np.full(100, .5), np.zeros(100, bool))})
    check('D8: bang slice co AP@blind, AP@prior va KTC hieu so', all(k in ev['classes']['A'] for k in ('AP@blind', 'AP@prior', 'dAP@blind_ci95', 'dAP@prior_ci95')))
    # CRITIQUE 6.13.5: Holm + moc manh nhat
    hp = holm({'a': 0.01, 'b': 0.04, 'c': 0.03})
    check('Holm 1979: p (0.01,0.03,0.04) -> (0.03,0.06,0.06)', abs(hp['a'] - 0.03) < 1e-12 and abs(hp['c'] - 0.06) < 1e-12 and abs(hp['b'] - 0.06) < 1e-12)
    n = 400
    cc = np.array(['A'] * n)
    yy = rng.integers(0, 2, n)
    strong = yy * 0.6 + rng.random(n) * 0.5           # moc manh
    weak_ = rng.random(n)                               # moc yeu
    model_ = yy * 0.3 + rng.random(n) * 0.5             # mo hinh kem hon moc manh, hon moc yeu
    refs_ = {r: (weak_, weak_ > .5) for r in REFS}
    refs_['tfidf'] = (strong, strong > .5)
    ev = evaluate(yy, model_, model_ > .5, cc, np.arange(n).astype(str), np.zeros(n, bool), ['A'], 300, refs=refs_)
    vs = ev['classes']['A']['vs_strongest']
    check('6.13.5: so voi moc MANH NHAT (tfidf), khong phai moc yeu -> khong "tot hon"', vs['baseline'] == 'tfidf' and not vs['better'] and vs['delta'] < 0,
          f"(moc {vs['baseline']}, delta {vs['delta']:+.3f})")
    U = {'y': np.ones(6, np.int64), 'score': np.array([.9, .8, .2, .7, -np.inf, -np.inf]), 'pred': np.array([1, 1, 0, 1, 0, 0], bool),
         'cov': np.array([1, 1, 1, 1, 0, 0], bool), 'cls': np.array(['A'] * 6), 'clu': np.arange(6).astype(str)}
    r = unit_core(U, _take(U, np.arange(4)), ['A'], None)
    check('6.13.6: R_e2e = coverage x R_on_covered (4/6 x 3/4 = 0.5)', abs(r['A|R'] - r['A|coverage'] * r['A|R_on_covered']) < 1e-12 and abs(r['A|R'] - 0.5) < 1e-12)
    # P11: --tapt off khong doi duong code; mlm nap lai strict=True, khong che token dac biet
    try:
        import types as _ty
        import train_gold_slices as G
        cfg = G.make_config(60, 29, 3, 32)
        cfg.embedding_dim, cfg.num_layers, cfg.aux_projection_dim = 24, 1, 8
        torch.manual_seed(0)
        m0 = G.build_model('baseline', cfg)
        sd0 = {kk: v.clone() for kk, v in m0.state_dict().items()}
        Xs = np.zeros((40, 32), np.int64)
        for i in range(40):
            Xs[i, :20] = 31 + (np.arange(20) + i) % 20
            Xs[i, 3], Xs[i, 8] = 29, 30
        tk = {'<pad>': 0, '<unk>': 1, '<sos>': 2, '<eos>': 3, '<mask>': 4, 'VULN_START': 29, 'VULN_END': 30}
        fnames = np.array([f'f{i}' for i in range(40)])
        torch.manual_seed(123)
        rng_before = torch.get_rng_state().clone()
        aoff = _ty.SimpleNamespace(tapt='off')
        m1, inf = maybe_tapt(aoff, m0, G, cfg, Xs, fnames, tk, 3, np.arange(30), np.arange(30, 35), np.arange(35, 40),
                             0, 0, torch.device('cpu'), None)
        rng_after_off = torch.get_rng_state().clone()
        drop_off = torch.nn.functional.dropout(torch.ones(64), 0.5, training=True)
        same = m1 is m0 and inf is None and torch.equal(rng_before, rng_after_off) and \
            all(torch.equal(sd0[kk], v) for kk, v in m1.state_dict().items())
        check('P11 --tapt off: cung doi tuong model, khong doi RNG, khong doi trong so', same)
        aon = _ty.SimpleNamespace(tapt='mlm', tapt_exclude_files=None, tapt_epochs=1, batch_size=8, tapt_lr=1e-3,
                                  tapt_mask_prob=0.15, tapt_save=False)
        torch.manual_seed(123)
        roles = np.array(['cv'] * 20 + ['train_only_library'] * 20)
        m2, inf = maybe_tapt(aon, m0, G, cfg, Xs, fnames, tk, 3, np.arange(30), np.arange(30, 35), np.arange(35, 40),
                             0, 0, torch.device('cpu'), None, roles=roles)
        drop_on = torch.nn.functional.dropout(torch.ones(64), 0.5, training=True)
        check('P11 dong dropout ngay sau maybe_tapt: off == mlm (RNG duoc khoi phuc)', torch.equal(drop_off, drop_on))
        check('P11 tapt_info: so buoc toi uu, epoch, n_seq theo split_role',
              inf['optimizer_steps'] == 4 and inf['epochs'] == 1 and inf['n_seq_by_split_role'] == {'cv': 20, 'train_only_library': 10},
              f"(buoc {inf['optimizer_steps']}, {inf['n_seq_by_split_role']})")
        check('P11 --tapt mlm: corpus = chi dong train, nap strict=True, khoa state_dict khong doi',
              inf['n_seq'] == 30 and list(m2.state_dict()) == list(sd0) and 29 in inf['special_ids'] and 30 in inf['special_ids'])
    except Exception as e:      # pragma: no cover
        check('P11 selftest TAPT', False, repr(e))
    # (D) MODEL_BREAKTHROUGH: corpus khong nhan - loai file, khong doc nhan, encode cung max_len
    try:
        import types as _ty2
        td = tempfile.mkdtemp()
        cp = os.path.join(td, 'c.csv')
        pd.DataFrame({'file_name': ['x.sol', 'y.sol', 'z.sol'], 'tokenization_source': ['anchor_slice'] * 3,
                      'indices': ['31,29,40,30,41', '32,29,42,30', '33,34,29,35,30'], 'label': [1, 0, 1]}).to_csv(cp, index=False)
        open(os.path.join(td, 'ex.txt'), 'w').write('y.sol\n')
        vp = os.path.join(td, 'v.json')
        json.dump({'<pad>': 0, '<unk>': 1, '<mask>': 4, 'VULN_START': 29, 'VULN_END': 30}, open(vp, 'w'))
        ac = _ty2.SimpleNamespace(tapt_corpus_csv=cp, tapt_corpus_exclude=os.path.join(td, 'ex.txt'), tapt_corpus_vocab=None,
                                  vocab=vp, max_len=8)
        rr = {}
        Xc = load_tapt_corpus(ac, {'<pad>': 0, '<unk>': 1, '<mask>': 4, 'VULN_START': 29, 'VULN_END': 30}, 29, 30, rr)
        check('(D) corpus DAPT: bo file loai tru, khong doc cot nhan, encode max_len',
              Xc.shape == (2, 8) and rr['tapt_corpus_info']['rows_used'] == 2 and 'label' not in str(rr))
    except Exception as e:      # pragma: no cover
        check('(D) corpus DAPT', False, repr(e))
    print(f"== {sum(ok)}/{len(ok)} OK")
    return 0 if all(ok) else 1


if __name__ == '__main__':
    sys.exit(main())

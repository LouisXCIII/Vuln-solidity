#!/usr/bin/env python3
"""Pre-registered comparison: dataset_v12 (data fixes) vs dataset_v11dv (control), identical trainer/config/seed,
identical deduped val and frozen v11 test (1,105 slices / 371 files).
Criterion (fixed before training): class c 'improved' iff the 95% file-clustered PAIRED bootstrap CI of
AUC_v12 - AUC_control on test is entirely > 0. Primary classes: TOD, DoS, DoSGas. Also reported: macro, human-only.
Run: python3 compare_v12_ablation.py RUN_V12 RUN_CONTROL OUT.json
"""
import os, sys, gzip, json
import numpy as np, torch, types
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import slice_graph_v9 as SG
from model_graph_bilinear import GraphBilinearVulnModel
from sklearn.metrics import roc_auc_score
CL = ['IntegerOU','DoS','Reentrancy','CallToUnknown','DoSGas','UncheckedCall','TOD','Timestamp','UnusedReturn','AccessControl']
HUMAN = {'auditor','gold','huanggai_manual','scrubd_human','smartbugs_curated','textbook'}
def model(path):
    cfg = types.SimpleNamespace(vocab_size=4566, embedding_dim=256, num_bilinear_heads=3, num_attn_sub_heads=2, num_layers=4,
        max_length=512, dropout=0.2, fft_gate_init_bias=-2.0, rope_base=10000.0, rope_scaling=None,
        special_tokens={'<pad>':0,'<unk>':1,'<sos>':2,'<eos>':3,'<mask>':4}, aux_projection_dim=0, num_classes=10,
        num_aux_features=2, anchor_token_id=29, end_token_id=30, selected_aux_names=['a0','a1'], gb_anchor_input=False,
        m2_two_tier_groups=0, gb_use_fft=False, gb_sdpa=True, gb_mask_token_ids=[4547,4548,4549,4550,4551,4552,4553], gb_pool='mean+marker')
    ck = torch.load(path, map_location='cpu', weights_only=False)
    m = GraphBilinearVulnModel(cfg); m.load_state_dict({k.replace('_orig_mod.', ''): v for k, v in ck['state_dict'].items()}, strict=False)
    return m.eval(), ck
def infer(m, rows):
    dev = 'cuda' if torch.cuda.is_available() else 'cpu'; m = m.to(dev); P = []
    with torch.no_grad():
        for i in range(0, len(rows), 32):
            its = [SG.build_item(r['indices'] or [29], SG.parse_slice_graph(r, r.get('slice_lines')), 512, 29, r.get('token_lines')) for r in rows[i:i+32]]
            seq, li, rel = SG.collate_graph(its, 512)
            P.append(torch.sigmoid(m(seq.to(dev), torch.zeros(seq.shape[0], 2, device=dev), line_ids=li.to(dev), line_rel=rel.to(dev)).float()).cpu().numpy())
    return np.concatenate(P)
def auc(y, p): return roc_auc_score(y, p) if y.sum() and (y == 0).any() else np.nan
def main(run_a, run_b, outp):
    rows = [json.loads(l) for l in gzip.open(os.path.join(HERE, 'external_benchmarks/dataset_v11/test.jsonl.gz'), 'rt')]
    Y = np.array([r['y'] for r in rows]); files = np.array([r.get('content_sha256') for r in rows])
    hum = np.zeros_like(Y, bool)
    for j, r in enumerate(rows):
        for c in range(10):
            if Y[j, c]:
                src = {str(p).split(':')[0] for p in (r.get('prov') or {}).get(CL[c]) or []}
                b = {str(p).split(':')[1] for p in (r.get('prov') or {}).get(CL[c]) or [] if ':' in str(p)}
                hum[j, c] = bool(src & HUMAN) or ('dataset_author_manual' in src and not (b & {'salzano2025', 'cgt', 'zeus'}))
    (ma, cka), (mb, ckb) = model(os.path.join(run_a, 'best_graph_seed0.pt')), model(os.path.join(run_b, 'best_graph_seed0.pt'))
    PA, PB = infer(ma, rows), infer(mb, rows)
    uf = np.unique(files); byf = {f: np.where(files == f)[0] for f in uf}; rng = np.random.default_rng(0)
    boots = [np.concatenate([byf[f] for f in rng.choice(uf, len(uf), replace=True)]) for _ in range(1000)]
    res = {'run_v12': run_a, 'run_control': run_b, 'epoch_v12': cka.get('epoch'), 'epoch_control': ckb.get('epoch'), 'per_class': {}}
    def diff_ci(fn):
        d = [fn(ix) for ix in boots]; d = [x for x in d if not np.isnan(x)]
        return [float(np.percentile(d, 2.5)), float(np.percentile(d, 97.5))]
    for c, n in enumerate(CL):
        a, b = auc(Y[:, c], PA[:, c]), auc(Y[:, c], PB[:, c])
        ci = diff_ci(lambda ix: auc(Y[ix, c], PA[ix, c]) - auc(Y[ix, c], PB[ix, c]))
        pos = (Y[:, c] == 1) & hum[:, c]; keep = pos | (Y[:, c] == 0)
        ha = auc(pos[keep].astype(int), PA[keep, c]) if pos.sum() >= 3 else np.nan
        hb = auc(pos[keep].astype(int), PB[keep, c]) if pos.sum() >= 3 else np.nan
        res['per_class'][n] = {'auc_v12': round(float(a), 4), 'auc_control': round(float(b), 4), 'diff': round(float(a - b), 4),
                               'diff_ci95_file_paired': [round(x, 4) for x in ci], 'improved': bool(ci[0] > 0), 'worse': bool(ci[1] < 0),
                               'human_only_v12': None if np.isnan(ha) else round(float(ha), 4),
                               'human_only_control': None if np.isnan(hb) else round(float(hb), 4), 'n_pos': int(Y[:, c].sum()), 'n_pos_human': int(pos.sum())}
    mac = lambda P, ix: np.nanmean([auc(Y[ix, c], P[ix, c]) for c in range(10)])
    allix = np.arange(len(rows))
    res['macro'] = {'v12': round(float(mac(PA, allix)), 4), 'control': round(float(mac(PB, allix)), 4),
                    'diff_ci95_file_paired': [round(x, 4) for x in diff_ci(lambda ix: mac(PA, ix) - mac(PB, ix))]}
    res['primary_verdict'] = {n: res['per_class'][n]['improved'] for n in ('TOD', 'DoS', 'DoSGas')}
    json.dump(res, open(outp, 'w'), indent=1)
    print(json.dumps(res['macro'])); print('primary:', res['primary_verdict'])
    for n in CL:
        x = res['per_class'][n]; print('%-14s v12 %.3f  ctrl %.3f  diff %+.3f CI %s %s' % (n, x['auc_v12'], x['auc_control'], x['diff'], x['diff_ci95_file_paired'], 'IMPROVED' if x['improved'] else ('WORSE' if x['worse'] else '')))
if __name__ == '__main__': main(*sys.argv[1:4])

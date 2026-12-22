"""combined_pass.py (formal session, 2026-12-22) - the ONE pre-training pass for a dataset build (both tracks).
Checks, per the locked plan:
  1 containment: every train/val content_sha256 is in release_weak_v1 (clone-closure verdict carries over); none may be new.
  2 unit hygiene: slice track -> every row anchor_slice; file track -> one row per (content_sha256) per split.
  3 label counts per class (strong/weak pos/neg) + max positive weight.
  4 metadata shortcuts on scored cells: single-field AUC (src_kind / anchor pid) + share of positives in
    (src_kind, anchor) groups with no negative.
  5 truncation (--max-len given): share of positive rows whose labelled fn's first token index >= max_len.
Output: RESULT_combined_pass_<tag>.json + PASS/FAIL print. FAIL only on containment or unit-hygiene; the rest is logged.
  python3 pick_by_class/formal_check_release_weak_v1/combined_pass.py --dir pick_by_class/release_weak_v2 --tag v22slices [--max-len 512] [--unit file]
"""
import os, sys, json, gzip, argparse, collections
import numpy as np
from sklearn.metrics import roc_auc_score
D = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset'
CL = ['IntegerOU', 'DoS', 'Reentrancy', 'CallToUnknown', 'DoSGas', 'UncheckedCall', 'TOD', 'Timestamp', 'UnusedReturn', 'AccessControl']


def cat_auc(t, w, x):
    s = collections.defaultdict(lambda: [0.0, 0.0])
    for ti, wi, xi in zip(t, w, x): s[xi][0] += wi * ti; s[xi][1] += wi
    return roc_auc_score(t, [s[xi][0] / s[xi][1] for xi in x], sample_weight=w)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--dir', required=True); ap.add_argument('--tag', required=True)
    ap.add_argument('--unit', default='slice', choices=['slice', 'file']); ap.add_argument('--max-len', type=int, default=0)
    a = ap.parse_args()
    v1c = set()
    for sp in ('train', 'val'):
        for l in gzip.open(D + '/pick_by_class/release_weak_v1/%s.jsonl.gz' % sp, 'rt'):
            v1c.add(json.loads(l)['content_sha256'])
    res = dict(build=a.dir, unit=a.unit, splits={})
    fail = []
    for sp in ('train', 'val'):
        p = os.path.join(D, a.dir, '%s.jsonl.gz' % sp)
        if not os.path.exists(p): fail.append('missing ' + p); continue
        S = collections.defaultdict(collections.Counter); wmax = collections.defaultdict(float)
        F = {c: collections.defaultdict(list) for c in CL}
        n = new = nonas = dupfile = trunc_pos = pos_with_fn = 0
        seen_file = set()
        for l in gzip.open(p, 'rt'):
            r = json.loads(l); n += 1
            if r['content_sha256'] not in v1c: new += 1
            if a.unit == 'slice' and r.get('tokenization_source') != 'anchor_slice': nonas += 1
            if a.unit == 'file':
                if r['content_sha256'] in seen_file: dupfile += 1
                seen_file.add(r['content_sha256'])
            w, ww, y, yw = r['w'], r.get('w_weak') or [0] * 10, r['y'], r.get('y_weak') or [0] * 10
            anypos = False
            for c in range(10):
                if w[c] > 0:
                    S[c]['s+' if y[c] else 's-'] += 1; t, wt = y[c], w[c]
                    if y[c]: wmax[c] = max(wmax[c], w[c]); anypos = True
                elif ww[c] > 0:
                    S[c]['w+' if yw[c] else 'w-'] += 1; t, wt = yw[c], ww[c] * 0.3
                    if yw[c]: wmax[c] = max(wmax[c], ww[c]); anypos = True
                else: continue
                d = F[CL[c]]; d['t'].append(t); d['w'].append(wt)
                anc = r.get('anchor'); d['src'].append(str(r.get('src_kind')))
                d['pid'].append(str(anc.get('pattern_id') if isinstance(anc, dict) else r.get('anchor_pid')))
            if a.max_len and anypos:
                fn = r.get('fn'); tl = r.get('token_lines')
                if fn and tl and isinstance(fn, (list, tuple)) and len(fn) >= 3:
                    pos_with_fn += 1
                    first = next((i for i, ln in enumerate(tl) if fn[1] <= ln <= fn[2]), None)
                    if first is None or first >= a.max_len: trunc_pos += 1
        cls = {}
        for c in range(10):
            cn = CL[c]; d = F[cn]; t = np.array(d['t'])
            e = dict(counts={k: S[c][k] for k in ('s+', 'w+', 's-', 'w-')}, max_pos_w=round(wmax[c], 3))
            if len(t) and t.min() != t.max():
                w_ = np.array(d['w'])
                e['auc_src'] = round(cat_auc(t, w_, d['src']), 3); e['auc_anchor'] = round(cat_auc(t, w_, d['pid']), 3)
                gp = collections.defaultdict(lambda: [0, 0])
                for ti, s_, p_ in zip(t, d['src'], d['pid']): gp[(s_, p_)][0] += ti; gp[(s_, p_)][1] += 1
                P = t.sum(); e['pos_in_no_neg_groups'] = round(100.0 * sum(v[0] for v in gp.values() if v[0] == v[1]) / P, 1)
            cls[cn] = e
        res['splits'][sp] = dict(rows=n, new_contents=new, non_anchor_slice=nonas, duplicate_file_rows=dupfile,
                                 truncated_pos='%d/%d' % (trunc_pos, pos_with_fn) if a.max_len else None, classes=cls)
        if new: fail.append('%s: %d contents not in v1' % (sp, new))
        if a.unit == 'slice' and nonas: fail.append('%s: %d non-anchor_slice rows' % (sp, nonas))
        if a.unit == 'file' and dupfile: fail.append('%s: %d duplicate file rows' % (sp, dupfile))
    res['verdict'] = 'FAIL' if fail else 'PASS'; res['fail'] = fail
    out = os.path.join(D, 'pick_by_class/formal_check_release_weak_v1/RESULT_combined_pass_%s.json' % a.tag)
    json.dump(res, open(out, 'w'), indent=1, sort_keys=True)
    print(json.dumps({k: v for k, v in res.items() if k != 'splits'}, indent=1))
    for sp, v in res['splits'].items():
        print(sp, {k: v[k] for k in ('rows', 'new_contents', 'non_anchor_slice', 'duplicate_file_rows', 'truncated_pos')})
        for cn, e in v['classes'].items():
            print('  %-14s %s max_w %.3f auc_src %s auc_anchor %s no-neg %s%%' % (
                cn, dict(e['counts']), e['max_pos_w'], e.get('auc_src', '-'), e.get('auc_anchor', '-'), e.get('pos_in_no_neg_groups', '-')))


if __name__ == '__main__':
    main()

"""run_ext.py - P1 external eval (PREREG_P1_EXT.md in the evidence folder): slice every manifest contract with the TRAINING pipeline
(build_trainset_slices.job: compile-fix replay, analyzer anchors with v9 flags + FN_ENTRY + declaration windows, FIX_V3=1 FIX_V4=1) and score
with P1_expand_f0/best.pt (v9 ids). Writes <evidence>/scores.jsonl: per contract raw per-class max logit over all units and over units whose
function is not in dedup_vs_train.tsv. No-AST contracts are kept with fail flags."""
import os, sys, json, gzip, time, hashlib, argparse, collections, multiprocessing as mp
D = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset'; os.chdir(D); sys.path.insert(0, D)
EV = '/home/deployer/paper_backups/submit_paper2/evidence/p1_ext_eval_2026-12-07'; HERE = D + '/u1/ext_eval_p1'
CKPT = 'u1/slice_train/runs/P1_expand_f0/best.pt'; INIT = 'u1/pretrain_v1/mlm_ep1.pt'
ap = argparse.ArgumentParser(); ap.add_argument('--stage', choices=['slice', 'score'], required=True); ap.add_argument('--workers', type=int, default=6)
ap.add_argument('--subset', choices=['all', 'indep72'], default='all'); ap.add_argument('--ckpt', default=None); ap.add_argument('--init', default=None)
ap.add_argument('--out', default=None); ap.add_argument('--dedup', default='dedup_vs_train.tsv'); a = ap.parse_args()
M = json.load(open(EV + '/manifest.json'))
I72 = lambda m: m['set'] == 'INDEP86' and '/indep72_2026-12-05/contracts/' in m['path']
if a.subset == 'indep72': M = [m for m in M if I72(m)]
if a.ckpt: CKPT = a.ckpt
if a.init: INIT = a.init
if a.stage == 'slice':
    assert os.environ.get('PIPELINE_FIX_V3') == '1' and os.environ.get('PIPELINE_FIX_V4') == '1'
    sys.path.insert(0, D + '/pick_by_class/expand_v1'); import build_trainset_slices as B
    os.makedirs(B.WORK, exist_ok=True)
    first = sorted({m['path'] for m in M if I72(m)}); paths = first + sorted({m['path'] for m in M} - set(first)); items = []   # INDEP72 first
    for p in paths:
        t = open(p, encoding='utf-8', errors='surrogateescape').read(); h = hashlib.sha1(p.encode()).hexdigest()
        items += [(h, 'analyzer', t), (h, 'fn_entry', t)]
    print('contracts', len(paths), 'jobs', len(items), flush=True); t0 = time.time(); n = 0
    with mp.Pool(a.workers, initializer=B._init, maxtasksperchild=50) as pool, gzip.open(HERE + '/slices.jsonl.gz', 'wt') as fo:
        for r in pool.imap_unordered(B.job, items, chunksize=1):
            fo.write(json.dumps(r) + '\n'); n += 1
            if n % 200 == 0: print(n, '%.1f min' % ((time.time() - t0) / 60), flush=True)
    print('done slicing', n); sys.exit()
import torch, torch.nn as nn, numpy as np, v11_repro as V
from compare_v12_ablation import model as load_v12
ck = torch.load(CKPT, map_location='cpu', weights_only=False); CLS = ck['classes']; K = len(CLS)
class S(nn.Module):
    def __init__(self): super().__init__(); self.base, _ = load_v12(INIT); self.head = nn.Linear(256, K + 1)
m = S(); print(m.load_state_dict(ck['state_dict'], strict=True)); m.eval(); dev = 'cuda' if os.environ.get('EXT_GPU') == '1' else 'cpu'; m.to(dev)
MAXLEN = 512
def window(seq):
    if len(seq) <= MAXLEN: return seq
    p = seq.index(29) if 29 in seq else 0; s = max(1, min(p - MAXLEN // 4, len(seq) - MAXLEN + 1)); return [seq[0]] + seq[s:s + MAXLEN - 2] + [seq[-1]]
@torch.no_grad()
def score(texts):
    out = []
    for i in range(0, len(texts), 16):
        ch = [window(V.encode(t)) for t in texts[i:i + 16]]; L = max(len(c) for c in ch); x = torch.zeros(len(ch), L, dtype=torch.long)
        for j, c in enumerate(ch): x[j, :len(c)] = torch.tensor(c)
        x = x.to(dev); h, km = m.base.encode(x); out.append(m.head(m.base.readout(h, x, km)).float().cpu())
    return torch.cat(out).numpy() if out else np.zeros((0, K + 1))
R = collections.defaultdict(dict)
for l in gzip.open(HERE + '/slices.jsonl.gz', 'rt'): r = json.loads(l); R[r['sha']][r['mode']] = r['res']
DED = collections.defaultdict(set)
for l in list(open(EV + '/' + a.dedup))[1:]:
    s, i, fn = l.rstrip('\n').split('\t')[:3]; DED[(s, i)].add(fn)
names = CLS + ['ANY']
with open(EV + '/' + (a.out or 'scores.jsonl'), 'w') as fo:
    for k, mm in enumerate(M):
        h = hashlib.sha1(mm['path'].encode()).hexdigest(); res = R.get(h, {}); units = []
        if len(res) < 2: print('NOT SLICED', mm['set'], mm['id']); continue
        an, fe = res.get('analyzer', {}), res.get('fn_entry', {})
        for x in an.get('slices') or []: units.append(('analyzer', x['fn'], x['text']))
        for x in fe.get('slices') or []: units.append(('fn_entry', x['fn'], x['text']))
        for x in fe.get('decl') or []: units.append(('decl', None, x['text']))
        S_ = score([u[2] for u in units]); keep = [j for j, u in enumerate(units) if u[1] is None or u[1] not in DED[(mm['set'], mm['id'])]]
        mx = lambda idx: {c: (float(S_[idx, q].max()) if len(idx) else None) for q, c in enumerate(names)}
        fo.write(json.dumps(dict(set=mm['set'], id=mm['id'], path=mm['path'], n_units=len(units), n_units_dedup=len(keep),
            n_units_by_mode=dict(collections.Counter(u[0] for u in units)), score_max=mx(list(range(len(units)))), score_max_dedup=mx(keep),
            fail_analyzer=an.get('fail'), fail_fn_entry=fe.get('fail'), missing=not res)) + '\n')
        if k % 200 == 0: print('scored', k, flush=True)
print('done', len(M), 'ckpt', CKPT, 'sha', hashlib.sha256(open(CKPT, 'rb').read()).hexdigest()[:16])

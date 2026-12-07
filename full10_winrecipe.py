#!/usr/bin/env python3
"""
FULL-10 WINNING RECIPE (ARM2) : apply the proven recipe to ALL 10 vuln classes.

Recipe (proven in richrep_run.py ARM2 / richrep_results.json):
  features = WHOLE-FUNCTION text fn[start..end] with RAW identifiers
             (raw source recovered from unified_corpus_v9 shards, file u9_<sha24>.sol)
  model    = microsoft/graphcodebert-base, full fine-tune, fp16, lr 2e-5, 3 epochs
  eval     = per-class BINARY, BALANCED 1:1 subsets, group-diversified,
             GroupShuffleSplit on group_id (LEAKAGE-SAFE), mean over N_SPLITS.

LABELS (best-available per directive):
  - 8 PWS-denoised classes -> dataset_v11 y_weak (PWS LabelModel, val-guided)
  - TOD, UnusedReturn       -> raw y (PWS did not improve these; v11 kept raw)
  - certified HUMAN GOLD prioritized where recoverable:
        val/test rows with eval[c]==1  (file u9_<sha24>.sol -> recoverable)
        enrich rows with tier[c]!=''   (remapped to u9_<content_sha256[:24]>.sol)
    positives/negatives are filled gold-first, then weak.

Outputs: full10_winrecipe_results.json  (+ cached subsets in scratchpad)
Metrics per class: grouped bal-acc / balanced-F1 / AUC (mean+/-std over splits),
plus realistic IMBALANCED-F1 at the class natural prevalence (prevalence-corrected
from measured grouped TPR/TNR).
"""
import gzip, json, os, re, sys, tarfile, random, collections, time, glob
os.environ.setdefault('HF_HUB_OFFLINE', '1')
os.environ.setdefault('TRANSFORMERS_OFFLINE', '1')
os.environ.setdefault('TOKENIZERS_PARALLELISM', 'false')
import numpy as np
import torch, torch.nn as nn
from transformers import AutoTokenizer, AutoModel
from sklearn.model_selection import GroupShuffleSplit
from sklearn.metrics import balanced_accuracy_score, f1_score, roc_auc_score, confusion_matrix

D = os.path.dirname(os.path.abspath(__file__))
DV11 = D + '/external_benchmarks/dataset_v11'
ENR  = D + '/external_benchmarks/dataset_v9_enrich'
U = D + '/external_benchmarks/unified_corpus_v9'
SHARDS = U + '/shards_d274'
CHUNKS = U + '/chunks_d264.json'
OUT = D + '/full10_winrecipe_results.json'
SCRATCH = os.environ.get('RR_SCRATCH',
    '/tmp/claude-1000/-home-lvnhuong/96ac4e87-e2a1-4056-af30-4ff72f0d6643/scratchpad')
SUBSET_CACHE = SCRATCH + '/full10_subsets.json'

CL10 = ['IntegerOU','DoS','Reentrancy','CallToUnknown','DoSGas','UncheckedCall','TOD','Timestamp','UnusedReturn','AccessControl']
CIDX = {c: i for i, c in enumerate(CL10)}
DENOISED = {'IntegerOU','DoS','Reentrancy','CallToUnknown','DoSGas','UncheckedCall','Timestamp','AccessControl'}
RAW_KEPT = {'TOD','UnusedReturn'}

POS_CAP  = int(os.environ.get('RR_POS_CAP', 800))
# candidate pools are generous so that post-recovery capping to POS_CAP is not
# starved by the ~1/3 of gold (val/test) rows that are not in the train shards.
POS_POOL = int(os.environ.get('RR_POS_POOL', 1400))
NEG_POOL = int(os.environ.get('RR_NEG_POOL', 1400))
N_SPLITS = int(os.environ.get('RR_SPLITS', 3))
EPOCHS   = int(os.environ.get('RR_EPOCHS', 3))
BS       = int(os.environ.get('RR_BS', 8))
GRAD_ACC = int(os.environ.get('RR_GA', 2))
LR       = 2e-5
MAXLEN   = 512
SEED     = 9
ONLY_CLS = os.environ.get('RR_CLS', '')
DO_SCAN  = os.environ.get('RR_SCAN', '1') == '1'   # 0 => reuse cached subsets
RAWONLY  = os.environ.get('RR_RAWONLY', '0') == '1' # exact proven ARM2: raw y, no gold, no PWS
if RAWONLY:
    OUT = D + '/full10_rawy_results.json'
    SUBSET_CACHE = SCRATCH + '/full10_subsets_rawy.json'
MODEL    = 'microsoft/graphcodebert-base'
DEV = 'cuda' if torch.cuda.is_available() else 'cpu'
random.seed(SEED); np.random.seed(SEED); torch.manual_seed(SEED)


# ------------------------------------------------------------------ labels
def row_label(r, c, is_enrich=False):
    """(label, is_gold) for row r, class c under the best-available policy.

    Certified human gold ONLY from:
      - val/test rows with eval[ci]==1  (frozen human eval mask)
      - enrich rows with tier[ci]!=''   (huanggai/scrubd/smartbugs manual)
    NB: the `tier` field on MAIN train rows is a weak provenance tier, NOT gold,
    so tier-gold is gated on is_enrich.
    """
    ci = CIDX[c]
    if RAWONLY:                       # exact proven ARM2: raw y, no gold mixing
        return int(r['y'][ci]), False
    sp = r.get('split')
    ev = r.get('eval') or [0]*10
    tier = r.get('tier') or ['']*10
    # certified human gold
    if sp in ('val', 'test') and int(ev[ci]) == 1:
        return int(r['y'][ci]), True
    if is_enrich and tier[ci] not in ('', None):
        return int(r['y'][ci]), True
    # weak / raw
    if c in DENOISED:
        yw = r.get('y_weak') or r['y']
        return int(yw[ci]), False
    return int(r['y'][ci]), False


# -------------------------------------------- stream + build balanced subsets
def rec_of(r, recover_name, is_gold):
    fnf = r['fn']
    return [recover_name, r['group_id'], r.get('slice_lines') or [],
            int(fnf[1]), int(fnf[2]), 1 if is_gold else 0]


def stream_subsets(classes):
    gpos = {c: [] for c in classes}      # gold positives (kept all)
    gneg = {c: [] for c in classes}      # gold certified negatives (kept all)
    wpos = {c: [] for c in classes}      # weak positives (reservoir)
    wneg = {c: [] for c in classes}      # weak negatives (reservoir)
    nposseen = {c: 0 for c in classes}
    nnegseen = {c: 0 for c in classes}
    tot_pos = {c: 0 for c in classes}    # for natural prevalence
    tot = 0
    rng = random.Random(SEED)

    def handle(r, recover_name, is_enrich=False):
        nonlocal tot
        fnf = r.get('fn')
        if not fnf or len(fnf) < 3:
            return
        tot += 1
        for c in classes:
            lab, is_gold = row_label(r, c, is_enrich)
            if lab == 1:
                tot_pos[c] += 1
                if is_gold:
                    gpos[c].append(rec_of(r, recover_name, True))
                else:
                    nposseen[c] += 1
                    if len(wpos[c]) < POS_POOL:
                        wpos[c].append(rec_of(r, recover_name, False))
                    else:
                        j = rng.randint(0, nposseen[c]-1)
                        if j < POS_POOL: wpos[c][j] = rec_of(r, recover_name, False)
            else:
                if is_gold:
                    gneg[c].append(rec_of(r, recover_name, True))
                else:
                    nnegseen[c] += 1
                    if len(wneg[c]) < NEG_POOL:
                        wneg[c].append(rec_of(r, recover_name, False))
                    else:
                        j = rng.randint(0, nnegseen[c]-1)
                        if j < NEG_POOL: wneg[c][j] = rec_of(r, recover_name, False)

    for split in ['train', 'val', 'test']:
        p = '%s/%s.jsonl.gz' % (DV11, split)
        print('    stream %s ...' % split, flush=True)
        with gzip.open(p, 'rt') as f:
            for l in f:
                r = json.loads(l)
                handle(r, r['file_name'])
    for f in glob.glob(ENR + '/*.jsonl.gz'):
        with gzip.open(f, 'rt') as fh:
            for l in fh:
                r = json.loads(l)
                sha = r.get('content_sha256', '')
                recover_name = 'u9_%s.sol' % sha[:24] if sha else r['file_name']
                handle(r, recover_name, is_enrich=True)
    return gpos, gneg, wpos, wneg, tot, tot_pos


def diversify(lst, k, seed):
    if len(lst) <= k:
        out = lst[:]; random.Random(seed).shuffle(out); return out
    by_g = collections.defaultdict(list)
    for r in lst: by_g[r[1]].append(r)
    groups = list(by_g); random.Random(seed).shuffle(groups)
    out = []
    while len(out) < k:
        progressed = False
        for g in groups:
            if by_g[g]:
                out.append(by_g[g].pop()); progressed = True
                if len(out) >= k: break
        if not progressed: break
    return out


def build_subsets(classes):
    """Produce GENEROUS candidate pools (gold-first), not yet balanced/capped.
    Balancing + capping to POS_CAP happens AFTER source recovery in main(),
    so unrecoverable gold rows don't steal the budget."""
    gpos, gneg, wpos, wneg, tot, tot_pos = stream_subsets(classes)
    subsets = {}
    for c in classes:
        pos_cands = diversify(gpos[c], len(gpos[c]), SEED) + diversify(wpos[c], len(wpos[c]), SEED+1)
        neg_cands = diversify(gneg[c], len(gneg[c]), SEED+3) + diversify(wneg[c], len(wneg[c]), SEED+4)
        prevalence = tot_pos[c] / tot if tot else 0.0
        subsets[c] = {
            'pos_cands': pos_cands, 'neg_cands': neg_cands,
            'gold_pos_available': len(gpos[c]),
            'gold_neg_available': len(gneg[c]),
            'weak_pos_pool': len(wpos[c]), 'weak_neg_pool': len(wneg[c]),
            'prevalence': prevalence,
            'label_source': ('raw y (ARM2 proven)' if RAWONLY else
                             ('raw y (v11 kept raw)' if c in RAW_KEPT else 'v11 PWS y_weak')),
        }
        print('    %-14s pos_cands=%d (gold %d) neg_cands=%d (gold %d) prevalence=%.4f src=%s'
              % (c, len(pos_cands), len(gpos[c]), len(neg_cands), len(gneg[c]),
                 prevalence, subsets[c]['label_source']), flush=True)
    return subsets


# ------------------------------------------------------------- raw recovery
def load_fn2chunk():
    ch = json.load(open(CHUNKS))
    fn2chunk = {}
    for k, v in ch['chunks'].items():
        for s in v:
            fn2chunk['u9_%s.sol' % s[:24]] = int(k)
    return fn2chunk


def extract_files(needed, fn2chunk):
    chunk_files = collections.defaultdict(set)
    for fn in needed:
        c = fn2chunk.get(fn)
        if c is not None: chunk_files[c].add(fn)
    filetext = {}
    for c, fns in sorted(chunk_files.items()):
        sp = '%s/shard_%03d.tar.xz' % (SHARDS, c)
        if not os.path.exists(sp): continue
        with tarfile.open(sp, 'r:xz') as tf:
            for m in tf:
                if m.isfile():
                    b = os.path.basename(m.name)
                    if b in fns:
                        filetext[b] = tf.extractfile(m).read().decode('utf-8', 'surrogateescape')
    return filetext


def func_text(lines, s, e):
    s = max(1, s); e = min(len(lines), e)
    if e < s: return ''
    return '\n'.join(lines[s-1:e])


# -------------------------------------------------------------------- model
class Clf(nn.Module):
    def __init__(self):
        super().__init__()
        self.enc = AutoModel.from_pretrained(MODEL)
        self.drop = nn.Dropout(0.1)
        self.head = nn.Linear(self.enc.config.hidden_size, 1)
    def forward(self, input_ids, attention_mask):
        out = self.enc(input_ids=input_ids, attention_mask=attention_mask)
        return self.head(self.drop(out.last_hidden_state[:, 0])).squeeze(-1)


TOK = AutoTokenizer.from_pretrained(MODEL)

def tokenize_all(texts):
    return TOK(list(texts), truncation=True, max_length=MAXLEN, padding=False)['input_ids']

def make_batches(ids_list, y, idx, bs, shuffle, seed=0):
    idx = list(idx)
    if shuffle: random.Random(seed).shuffle(idx)
    for i in range(0, len(idx), bs):
        chunk = idx[i:i+bs]
        seqs = [ids_list[j] for j in chunk]
        mx = max(len(s) for s in seqs)
        inp = torch.zeros(len(seqs), mx, dtype=torch.long)
        att = torch.zeros(len(seqs), mx, dtype=torch.long)
        for r, s in enumerate(seqs):
            inp[r, :len(s)] = torch.tensor(s); att[r, :len(s)] = 1
        yy = torch.tensor([y[j] for j in chunk], dtype=torch.float32) if y is not None else None
        yield inp.to(DEV), att.to(DEV), (yy.to(DEV) if yy is not None else None)

def train_eval(ids_list, y, tr, te, seed):
    model = Clf().to(DEV)
    opt = torch.optim.AdamW(model.parameters(), lr=LR, weight_decay=0.01)
    scaler = torch.cuda.amp.GradScaler()
    model.train()
    for ep in range(EPOCHS):
        opt.zero_grad(); pending = False
        for bi, (inp, att, yy) in enumerate(make_batches(ids_list, y, tr, BS, True, seed*100+ep)):
            with torch.cuda.amp.autocast(dtype=torch.float16):
                loss = nn.functional.binary_cross_entropy_with_logits(model(inp, att), yy) / GRAD_ACC
            scaler.scale(loss).backward(); pending = True
            if (bi + 1) % GRAD_ACC == 0:
                scaler.step(opt); scaler.update(); opt.zero_grad(); pending = False
        if pending:
            scaler.step(opt); scaler.update(); opt.zero_grad()
    model.eval()
    probs = []
    with torch.no_grad():
        for inp, att, _ in make_batches(ids_list, None, te, 16, False):
            with torch.cuda.amp.autocast(dtype=torch.float16):
                p = torch.sigmoid(model(inp, att))
            probs.append(p.float().cpu().numpy())
    p = np.concatenate(probs)
    yt = np.array([y[j] for j in te])
    pred = (p >= 0.5).astype(int)
    try: auc = roc_auc_score(yt, p)
    except Exception: auc = float('nan')
    tn, fp, fn_, tp = confusion_matrix(yt, pred, labels=[0, 1]).ravel()
    del model, opt; torch.cuda.empty_cache()
    return (balanced_accuracy_score(yt, pred), f1_score(yt, pred, zero_division=0), auc,
            int(tp), int(fp), int(tn), int(fn_))


def imbalanced_f1(tpr, tnr, prevalence):
    """prevalence-corrected F1 at the class natural prevalence."""
    p = prevalence
    denom = p*tpr + (1-p)*(1-tnr)
    if denom <= 0: return 0.0
    prec = p*tpr / denom
    if prec + tpr <= 0: return 0.0
    return 2*prec*tpr / (prec + tpr)


# --------------------------------------------------------------------- main
def main():
    t0 = time.time()
    classes = [c for c in CL10 if (not ONLY_CLS or c in ONLY_CLS.split(','))]

    if DO_SCAN or not os.path.exists(SUBSET_CACHE):
        print('[1] streaming v11 + enrich, building balanced subsets ...', flush=True)
        subsets = build_subsets(classes)
        json.dump(subsets, open(SUBSET_CACHE, 'w'))
        print('    cached subsets -> %s' % SUBSET_CACHE, flush=True)
    else:
        print('[1] reusing cached subsets %s' % SUBSET_CACHE, flush=True)
        subsets = json.load(open(SUBSET_CACHE))
        subsets = {c: subsets[c] for c in classes if c in subsets}

    needed = set()
    for c in classes:
        for r in subsets[c]['pos_cands'] + subsets[c]['neg_cands']:
            needed.add(r[0])
    print('[2] recovering raw source for %d unique files ...' % len(needed), flush=True)
    fn2chunk = load_fn2chunk()
    filetext = extract_files(needed, fn2chunk)
    filelines = {fn: t.split('\n') for fn, t in filetext.items()}
    print('    recovered %d / %d' % (len(filelines), len(needed)), flush=True)

    results = json.load(open(OUT)) if os.path.exists(OUT) else {}

    def recoverable(r):
        if r[0] not in filelines: return False
        t = func_text(filelines[r[0]], r[3], r[4])
        return bool(t and t.strip())

    for c in classes:
        meta = subsets[c]
        # keep only rows whose whole-function raw source is recoverable
        pos_g = [r for r in meta['pos_cands'] if r[5] == 1 and recoverable(r)]
        pos_w = [r for r in meta['pos_cands'] if r[5] == 0 and recoverable(r)]
        neg_g = [r for r in meta['neg_cands'] if r[5] == 1 and recoverable(r)]
        neg_w = [r for r in meta['neg_cands'] if r[5] == 0 and recoverable(r)]
        # positives: gold-first, then weak, group-diversified, capped at POS_CAP
        Pg = diversify(pos_g, min(len(pos_g), POS_CAP), SEED)
        Pw = diversify(pos_w, max(0, POS_CAP - len(Pg)), SEED+1)
        P = Pg + Pw
        k = len(P)
        Ng = diversify(neg_g, min(len(neg_g), k), SEED+3)
        Nw = diversify(neg_w, max(0, k - len(Ng)), SEED+4)
        N = Ng + Nw
        if len(N) > k: N = diversify(N, k, SEED+5)
        gold_sel = sum(r[5] for r in P)
        recs = P + N
        y = np.array([1]*len(P) + [0]*len(N))
        groups = np.array([r[1] for r in recs])
        print('\n=== %s : usable=%d pos=%d neg=%d groups=%d goldpos_used=%d prevalence=%.4f ===' % (
            c, len(y), len(P), len(N), len(set(groups)), gold_sel, meta['prevalence']), flush=True)

        texts = [func_text(filelines[r[0]], r[3], r[4]) for r in recs]
        keep = [i for i, t in enumerate(texts) if t and t.strip()]
        ids_all = tokenize_all([texts[i] for i in keep])
        yk = y[keep]; gk = groups[keep]
        n = len(keep)
        lens = [len(s) for s in ids_all]
        if yk.sum() < 5 or (yk == 0).sum() < 5:
            print('  SKIP (too few usable per class)', flush=True)
            results[c] = {'n': n, 'pos': int(yk.sum()), 'note': 'data-limited / too few recoverable'}
            json.dump(results, open(OUT, 'w'), indent=1); continue
        print('  n=%d pos=%d tok median=%d p95=%d max=%d' % (
            n, int(yk.sum()), int(np.median(lens)), int(np.percentile(lens, 95)), max(lens)), flush=True)

        gss = GroupShuffleSplit(n_splits=N_SPLITS, test_size=0.25, random_state=SEED)
        accs, f1s, aucs = [], [], []
        TP = FP = TN = FN = 0
        for si, (tr, te) in enumerate(gss.split(np.arange(n), yk, gk)):
            if yk[te].sum() == 0 or yk[tr].sum() == 0 or (yk[te] == 0).sum() == 0:
                continue
            ba, f1, auc, tp, fp, tn, fnn = train_eval(ids_all, yk, tr, te, SEED + si)
            accs.append(ba); f1s.append(f1); aucs.append(auc)
            TP += tp; FP += fp; TN += tn; FN += fnn
            print('    grouped split%d: bal=%.3f f1=%.3f auc=%.3f' % (si, ba, f1, auc), flush=True)

        tpr = TP / (TP + FN) if (TP + FN) else 0.0
        tnr = TN / (TN + FP) if (TN + FP) else 0.0
        imb_f1 = imbalanced_f1(tpr, tnr, meta['prevalence'])
        results[c] = {
            'n': n, 'pos': int(yk.sum()), 'neg': int((yk == 0).sum()),
            'groups': int(len(set(gk))),
            'gold_pos_recoverable': int(gold_sel),
            'gold_pos_available': meta['gold_pos_available'],
            'label_source': meta['label_source'],
            'prevalence': meta['prevalence'],
            'tok_median': int(np.median(lens)), 'tok_p95': int(np.percentile(lens, 95)),
            'grouped': {
                'bal_acc': [float(np.mean(accs)), float(np.std(accs))],
                'f1': [float(np.mean(f1s)), float(np.std(f1s))],
                'auc': [float(np.mean(aucs)), float(np.std(aucs))],
                'n_splits': len(accs),
            },
            'grouped_TPR': tpr, 'grouped_TNR': tnr,
            'imbalanced_f1_est': imb_f1,
        }
        json.dump(results, open(OUT, 'w'), indent=1)
        print('    saved -> %s  (elapsed %.0fs)' % (OUT, time.time() - t0), flush=True)

    print('\nDONE in %.0fs' % (time.time() - t0), flush=True)

if __name__ == '__main__':
    main()

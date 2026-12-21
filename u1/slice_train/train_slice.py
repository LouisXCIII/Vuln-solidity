"""PREREG_SLICE (draft §2–§4, §7a) trainer — slice-level QAQ^T scanner on the user's pipeline (arm S9: v9 ids via v11_repro.encode, v12B init).
Units = rows of u1/slice_pairs_v1/slices.jsonl.gz (analyzer-anchor slices, FN_ENTRY slices, declaration windows), TRAIN/VAL only.
Heads: one per trained class (--classes) + ANY. U1 pairs train ANY (findings have no class); U10 rows train their classes and ANY.
Loss per group (U1 pair = before + after contract; U10 = one contract):
  unit BCE on labelled (unit, head) cells:  U1 POS -> ANY=1, NEG_PAIRED -> ANY=0;  U10 POS -> class=1 and ANY=1;  NEG_KNOWN(c) -> class c = 0
  + w_rank * softplus(s_neg - s_pos) on ANY for every U1 POS unit and its matched NEG_PAIRED unit
  + contract BCE on max-over-units: U1 before ANY=1 / after ANY=0 (primary pairs only); U10 class c where known=1 (y as label),
    ANY=1 if any known class is positive, ANY=0 if every class is known and negative.
UNL units carry no unit label; they enter only through the contract max. Units per group capped at --max-units (all labelled units first,
then a seeded sample of UNL units). Never reads test/sealed (asserted). Modes: --mode cv --fold k (writes out-of-fold contract scores for
the held-out fold) | --mode final (trains on all TRAIN, saves only the last epoch). Seeds fixed. bf16 autocast, grad clip 1.0, AdamW.
Run: python3 -I u1/slice_train/train_slice.py --mode cv --fold 0 --classes IntegerOU,DoS,... --lr 1e-4 --w-rank 1 --epochs 10 --out DIR"""
import os, sys, json, gzip, time, random, hashlib, argparse, collections, numpy as np
D = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset'; os.chdir(D); sys.path.insert(0, D)
import v11_repro as V                                    # FIRST: pins the v11 recipe flags (tokenizer + slicer)
import torch, torch.nn as nn, torch.nn.functional as F
from compare_v12_ablation import model as load_v12
INIT = os.environ.get('INIT_CKPT', 'cloud_train/kaggle_results/v12B_v5/runs_v12B/best_graph_seed0.pt')
SLICES = os.environ.get('U1_SLICES', 'u1/slice_pairs_v1/slices.jsonl.gz'); U10 = 'u1/u10/u10.jsonl.gz'; MAXLEN = 512; ANCHOR_TOK = 29
U10_CL = ['IntegerOU', 'DoS', 'Reentrancy', 'CallToUnknown', 'DoSGas', 'UncheckedCall', 'TOD', 'Timestamp', 'UnusedReturn', 'AccessControl']   # = u1/u10/build_u10.py CL (order of y / known)
ap = argparse.ArgumentParser()
ap.add_argument('--mode', required=True, choices=['cv', 'final']); ap.add_argument('--fold', type=int, default=-1)
ap.add_argument('--classes', required=True); ap.add_argument('--lr', type=float, default=1e-4); ap.add_argument('--w-rank', type=float, default=1.0)
ap.add_argument('--epochs', type=int, default=10); ap.add_argument('--patience', type=int, default=0); ap.add_argument('--seed', type=int, default=0); ap.add_argument('--max-units', type=int, default=32)
ap.add_argument('--chunk', type=int, default=16, help='units per encoder forward'); ap.add_argument('--no-injected', action='store_true')
ap.add_argument('--vocab', default='v9', choices=['v9', 'v10'], help='v9 = arm S9 (v11 recipe ids); v10 = arm S10 (vocab_v10 variant D: ids + role + nameclass)')
ap.add_argument('--use-label-weights-v11', action='store_true', help='apply per-label confidence weights stored by the slice builder')
ap.add_argument('--separate-unchecked-call-v11', action='store_true', help='keep UncheckedCall and UnusedReturn as separate CL10 heads')
ap.add_argument('--strict-family-split-v11', action='store_true', help='assign trainset CV folds from the original project family instead of row group')
ap.add_argument('--collapse-hex-small', action='store_true', help='S10 sensitivity (PREREG_V10 disclosure): map every <HEX_SMALL_*> id to one id at eval')
ap.add_argument('--out', required=True); a = ap.parse_args(); os.makedirs(a.out, exist_ok=True)
random.seed(a.seed); np.random.seed(a.seed); torch.manual_seed(a.seed); torch.cuda.manual_seed_all(a.seed)
dev = 'cuda' if torch.cuda.is_available() else 'cpu'
CLS = a.classes.split(','); K = len(CLS); ANY = K; CI = {c: i for i, c in enumerate(CLS)}
if a.separate_unchecked_call_v11:
    missing_heads = {'UncheckedCall', 'UnusedReturn'} - set(CLS)
    if missing_heads:
        raise ValueError('--separate-unchecked-call-v11 requires both heads: %s' % ','.join(sorted(missing_heads)))

# ---------------- data
U10R = {r['uid']: r for r in map(json.loads, gzip.open(U10, 'rt'))}
rows = [r for r in map(json.loads, gzip.open(SLICES, 'rt'))]
assert not any(r['split'] in ('test', 'sealed') for r in rows), 'slice file must hold train/val only'
rows = [r for r in rows if r['split'] in ('train', 'val') and r.get('slice_text')]
TS_UNITS = os.environ.get('TRAINSET_UNITS')   # pick_by_class/slices_v2/units.jsonl.gz (trainset_v1_final labels; human/sourced)
if TS_UNITS:
    EXC = {l.split('\t')[0] for l in open('pick_by_class/exclusions_v1_1.tsv') if l.strip()}
    sys.path.insert(0, '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset/pick_by_class/unified_v1'); import features as _FE
    MUSTX = _FE.excluded_ids()   # 2026-12-15 shared protected-set loader (fails loudly; incl. DHL>=2025)
    for _xp in filter(None, os.environ.get('EXTRA_EXCLUDE', '').split(',')):   # e.g. pick_by_class/expand_v1/exclusions_evalfamily_v1.tsv
        MUSTX |= {l.split('\t')[0] for l in open(_xp) if l.strip()}
    nts = 0
    TSV2 = os.environ.get('TRAINSET_V2_DIR')   # 2026-12-16 release_v2: honour the row `split` (train / val); default (unset) = v1 behaviour, all units train
    if TSV2:
        _rsp = {r['id']: r['split'] for r in map(json.loads, gzip.open(TSV2 + '/trainset_v2.jsonl.gz', 'rt'))}
        _shsp = collections.defaultdict(set)
        for _x in map(json.loads, gzip.open(TSV2 + '/resolved_v2.jsonl.gz', 'rt')):
            if _x['id'] in _rsp: _shsp[_x['sha']].add(_rsp[_x['id']])
        nskip = 0
    for l in gzip.open(TS_UNITS, 'rt'):
        u = json.loads(l); labs = [lb for lb in (u.get('labels') or []) if lb.get('row_id') not in EXC and lb.get('row_id') not in MUSTX]
        if not u.get('slice_text'): continue
        g = 'ts:' + str(u.get('group')); usplit = 'train'
        family = ('tsfam:' + json.dumps(u.get('family'), ensure_ascii=False, sort_keys=True, separators=(',', ':'))) if a.strict_family_split_v11 else g
        if TSV2:   # labelled unit -> its rows' split; unlabelled unit -> its file's split; ambiguous -> dropped
            sp = {_rsp[lb['row_id']] for lb in labs if lb.get('row_id') in _rsp} if labs else set(_shsp.get(u['file_sha'], set()))
            if len(sp) != 1: nskip += 1; continue
            usplit = sp.pop()
        rows.append(dict(id=u['unit_id'], pair_key=g, source='trainset', split=usplit, family=family, side=u['file_sha'], fn=u.get('fn'),
                         anchor_line=u.get('anchor_line'), slice_lines=u.get('slice_lines'), slice_text=u['slice_text'], ts_labels=labs, ge08=u.get('ge08'), anchor_mode=u.get('anchor_mode'),
                         label='LAB' if labs else 'UNL', matched_id=None, primary=False)); nts += 1
    print('trainset units added', nts, ('release_v2 split honoured; ambiguous units dropped %d' % nskip) if TSV2 else '', flush=True)
def ckey(r): return '%s|%s' % (r['pair_key'], r['side']) if r['source'] == 'u1_pair' else r['pair_key']
def gkey(r): return r['pair_key']
def gfam(r):
    # legacy fold keys unless --strict-family-split-v11 (changing them for trainset rows would move most groups to other folds)
    if r['source'] == 'u1_pair' or (r['source'] == 'trainset' and a.strict_family_split_v11): return r['family']
    return 'u10:' + str(U10R.get(r['pair_key'], {}).get('component', r['pair_key']))
def injected(r): return r['source'] != 'u1_pair' and U10R.get(r['pair_key'], {}).get('tier') == 'injected'
if a.no_injected: rows = [r for r in rows if not injected(r)]
# contradictory pairs: a POS slice whose matched after-slice has the SAME text (fix outside the slice text; 15% of U1 pairs) carries no
# contrast and would label one text both 1 and 0 -> both units become UNL (counted).
_txt = {r['id']: ' '.join(r['slice_text'].split()) for r in rows}; _byid = {r['id']: r for r in rows}; n_contra = 0
for r in rows:
    mid = r.get('matched_id')
    if r['label'] == 'POS' and mid in _txt and _txt[mid] == _txt[r['id']]:
        r['label'] = 'UNL'; _byid[mid]['label'] = 'UNL'; n_contra += 1
print('contradictory POS/NEG_PAIRED pairs set to UNL:', n_contra, flush=True)
G = collections.defaultdict(list)
for r in rows: G[gkey(r)].append(r)
groups = {g: dict(units=us, split=us[0]['split'], fam=gfam(us[0]), source=us[0]['source'], primary=str(us[0].get('primary')) == 'True') for g, us in G.items()}
def fold_of(fam): return int(hashlib.md5(fam.encode()).hexdigest(), 16) % 5
TR = [g for g, x in groups.items() if x['split'] == 'train']; VA = [g for g, x in groups.items() if x['split'] == 'val']
if a.mode == 'cv':
    assert 0 <= a.fold < 5; EV = [g for g in TR if fold_of(groups[g]['fam']) == a.fold]; TR = [g for g in TR if fold_of(groups[g]['fam']) != a.fold]
    assert not ({groups[g]['fam'] for g in EV} & {groups[g]['fam'] for g in TR})
else: EV = VA
if os.environ.get('SLICE_SMOKE'): TR, EV = TR[:int(os.environ['SLICE_SMOKE'])], EV[:int(os.environ['SLICE_SMOKE'])]   # smoke test only
print('groups train %d eval %d units %d classes %s device %s vocab %s' % (len(TR), len(EV), len(rows), CLS, dev, a.vocab), flush=True)
_enc = {}
if a.vocab == 'v10':   # arm S10: vocab_v10 (files pinned by PREREG_V10 and never edited: tokenizer_v10.py 50614600, role_infer.py f823196e)
    sys.path.insert(0, D + '/vocab_v10'); import tokenizer_v10 as T10
    VOCAB_N = max(T10.TOKEN10.values()) + 1; N_ROLES = len(T10.ROLES); N_NAMES = 15
    HEX_SMALL_IDS = sorted(v for k, v in T10.TOKEN10.items() if k.startswith('<HEX_SMALL_'))
    _PCF = {}; _V10E = {}
    for _i, _l in enumerate(gzip.open('u1/pairs_v3/pair_contract_v3.jsonl.gz', 'rt')):
        if '"split": "train"' not in _l and '"split": "val"' not in _l: continue   # val/test/sealed rows other than train/val never parsed
        _r = json.loads(_l)
        if _r['split'] in ('train', 'val'): _PCF['%s#%d' % (_r['file_pair_id'], _i)] = (_r['before_file'], _r['after_file'])
    def file_text(r):
        b, f = _PCF[r['pair_key']]; return b if r['side'] == 'before' else f
def _window(seq, extra):
    """keep MAXLEN tokens around the anchor marker (same rule for both vocabularies)."""
    if len(seq) <= MAXLEN: return seq, extra
    p = seq.index(ANCHOR_TOK) if ANCHOR_TOK in seq else 0; s = max(1, min(p - MAXLEN // 4, len(seq) - MAXLEN + 1))
    cut = lambda z: [z[0]] + z[s:s + MAXLEN - 2] + [z[-1]]
    return cut(seq), [cut(e) for e in extra]
def enc(r):
    """v9: (ids,); v10: (ids, roles, names) with <VULN_START>/<VULN_END> (ids 29/30) around the anchor line, roles from the WHOLE file."""
    k = r['id']
    if k not in _enc:
        if a.vocab == 'v9':
            _enc[k] = (_window(V.encode(r['slice_text']), [])[0],)
        else:
            fk = (r['pair_key'], r['side'])
            if fk not in _V10E: _V10E[fk] = T10.V10Encoder(file_text(r))
            E = _V10E[fk]; lines = [int(x) for x in (r['slice_lines'] if isinstance(r['slice_lines'], list) else json.loads(r['slice_lines']))]
            al = int(r['anchor_line']); parts = ([x for x in lines if x < al], [x for x in lines if x == al], [x for x in lines if x > al])
            ids, ro, na = [2], [0], [0]
            for j, part in enumerate(parts):
                if j == 1: ids.append(ANCHOR_TOK); ro.append(0); na.append(0)
                if part:
                    i_, r_, n_, _ = E.encode_lines(part); ids += i_; ro += r_; na += n_
                if j == 1: ids.append(30); ro.append(0); na.append(0)
            ids.append(3); ro.append(0); na.append(0)
            s, (ro, na) = _window(ids, [ro, na]); _enc[k] = (s, ro, na)
    return _enc[k]
def unit_targets(r):
    """list of (head,target[,weight]) cells for the unit's own label."""
    lab = r['label']; t = []
    if r['source'] == 'trainset':
        if a.use_label_weights_v11 or a.separate_unchecked_call_v11:
            from training_targets_v11 import trainset_unit_targets
            return trainset_unit_targets(
                r.get('ts_labels', []), CI, ANY,
                use_label_weights=a.use_label_weights_v11,
                separate_unchecked_call=a.separate_unchecked_call_v11,
            )
        # Frozen legacy policy: UncheckedCall is merged into UnusedReturn and
        # stored confidence weights are ignored. Retained for reproducibility.
        for lb in r.get('ts_labels', []):
            c = CI.get('UnusedReturn' if lb.get('cls') == 'UncheckedCall' else lb.get('cls'))
            if lb.get('label') == 'POS':
                if c is not None: t.append((c, 1.0))
                t.append((ANY, 1.0))
            elif lb.get('label') == 'HARDNEG' or lb.get('role') == 'hardneg_otherlogic':
                t += [(h, 0.0) for h in range(K + 1)]
            elif c is not None: t.append((c, 0.0))
        return t
    if r['source'] == 'u1_pair':
        if lab == 'POS': t.append((ANY, 1.0))
        elif lab == 'NEG_PAIRED': t.append((ANY, 0.0))
    else:
        c = CI.get(r.get('anchor_class') or r.get('class'))
        if lab == 'POS':
            if c is not None: t.append((c, 1.0))
            t.append((ANY, 1.0))
        elif lab == 'NEG_KNOWN' and c is not None: t.append((c, 0.0))
    return t
def contract_targets(units):
    r = units[0]
    if r['source'] == 'u1_pair':
        return [(ANY, 1.0 if r['side'] == 'before' else 0.0)] if str(r.get('primary')) == 'True' else []
    u = U10R.get(r['pair_key']); t = []
    if not u: return t
    y, kn = u.get('y', []), u.get('known', [])
    yl = y if isinstance(y, dict) else dict(zip(U10_CL, y)); kl = kn if isinstance(kn, dict) else dict(zip(U10_CL, kn))
    for c in CLS:
        if kl.get(c) in (1, True): t.append((CI[c], float(yl.get(c, 0))))
    allk = [kl.get(c) in (1, True) for c in yl]; pos = [kl.get(c) in (1, True) and yl.get(c) in (1, True) for c in yl]
    if any(pos): t.append((ANY, 1.0))
    elif allk and all(allk): t.append((ANY, 0.0))
    return t

# ---------------- model
class SliceQAQ(nn.Module):
    def __init__(self):
        super().__init__(); self.base, _ = load_v12(INIT); self.head = nn.Linear(256, K + 1); nn.init.xavier_uniform_(self.head.weight); nn.init.zeros_(self.head.bias)
        if a.vocab == 'v10':   # vocab_v10 README §3: copy the 4,566 v12B rows, new literal rows small; role/name embeddings zero-init (step 0 == S9)
            old = self.base.token_embedding; emb = nn.Embedding(VOCAB_N, old.embedding_dim, padding_idx=old.padding_idx)
            with torch.no_grad():
                nn.init.normal_(emb.weight, std=0.02); emb.weight[:old.num_embeddings] = old.weight
                if old.padding_idx is not None: emb.weight[old.padding_idx].zero_()
            self.base.token_embedding = emb
            self.role_emb = nn.Embedding(N_ROLES, old.embedding_dim); self.name_emb = nn.Embedding(N_NAMES, old.embedding_dim)
            nn.init.zeros_(self.role_emb.weight); nn.init.zeros_(self.name_emb.weight)
    def _encode_v10(self, x, ro, na):
        b = self.base; key_mask = x != b.pad_id
        if b.mask_token_ids.numel():
            x = torch.where(torch.isin(x, b.mask_token_ids), torch.full_like(x, b.unk_id), x)
        h = b.dropout(b.emb_norm(b.token_embedding(x) + self.role_emb(ro) + self.name_emb(na)))
        for i, layer in enumerate(b.layers):
            att, _ = layer(h, key_mask, None); h = b.layer_norms[i](h + att); h = b.ff_norms[i](h + b.feedforwards[i](h))
        return h, key_mask
    def forward(self, units):
        """units: list of enc() tuples."""
        out = []
        for i in range(0, len(units), a.chunk):
            ch = units[i:i + a.chunk]; L = max(len(u[0]) for u in ch); x = torch.zeros(len(ch), L, dtype=torch.long)
            ro = torch.zeros_like(x); na = torch.zeros_like(x)
            for j, u in enumerate(ch):
                x[j, :len(u[0])] = torch.tensor(u[0])
                if len(u) == 3: ro[j, :len(u[1])] = torch.tensor(u[1]); na[j, :len(u[2])] = torch.tensor(u[2])
            if a.vocab == 'v10' and a.collapse_hex_small and not self.training:
                x = torch.where(torch.isin(x, torch.tensor(HEX_SMALL_IDS)), torch.full_like(x, HEX_SMALL_IDS[0]), x)
            x, ro, na = x.to(dev), ro.to(dev), na.to(dev)
            h, km = self._encode_v10(x, ro, na) if a.vocab == 'v10' else self.base.encode(x)
            out.append(self.head(self.base.readout(h, x, km)))
        return torch.cat(out, 0)                          # [n_units, K+1] logits
m = SliceQAQ().to(dev); opt = torch.optim.AdamW(m.parameters(), lr=a.lr, weight_decay=1e-4)
def pick_units(g, rng):
    us = groups[g]['units']; lab = [u for u in us if u['label'] in ('POS', 'NEG_PAIRED', 'NEG_KNOWN', 'LAB')]; unl = [u for u in us if u not in lab]
    rng.shuffle(unl); return (lab + unl)[:max(a.max_units, len(lab))] if len(lab) < a.max_units else lab[:a.max_units]
def group_loss(g, rng):
    us = pick_units(g, rng); logit = m([enc(u) for u in us]).float(); idx = {u['id']: i for i, u in enumerate(us)}
    terms = []
    for i, u in enumerate(us):
        for cell in unit_targets(u):
            h, t = cell[:2]; w = cell[2] if len(cell) > 2 else 1.0
            terms.append(w * F.binary_cross_entropy_with_logits(logit[i, h], torch.tensor(t, device=dev)))
    if a.w_rank:
        for i, u in enumerate(us):
            if u['source'] == 'u1_pair' and u['label'] == 'POS' and u.get('matched_id') in idx:
                terms.append(a.w_rank * F.softplus(logit[idx[u['matched_id']], ANY] - logit[i, ANY]))
    byc = collections.defaultdict(list)
    for i, u in enumerate(us): byc[ckey(u)].append(i)
    for ck, ii in byc.items():
        mx = logit[ii].max(0).values
        for h, t in contract_targets([us[i] for i in ii]): terms.append(F.binary_cross_entropy_with_logits(mx[h], torch.tensor(t, device=dev)))
    return torch.stack(terms).mean() if terms else None
@torch.no_grad()
def score_groups(gs):
    m.eval(); out = []; ROWS.clear()
    with torch.autocast('cuda', dtype=torch.bfloat16, enabled=dev == 'cuda'):
        for g in gs:
            byc = collections.defaultdict(list)
            for u in groups[g]['units']: byc[ckey(u)].append(u)
            for ck, us in byc.items():
                lg = m([enc(u) for u in us]).float(); mx = lg.max(0); top = int(mx.indices[ANY])
                if UNITS is not None:
                    for j, u in enumerate(us):
                        UNITS.append(dict(id=u['id'], source=u['source'], pair_key=u['pair_key'], side=u['side'], mode=u.get('anchor_mode'), label=u['label'],
                                          pos_cls=sorted({lb.get('cls') for lb in u.get('ts_labels', []) if lb.get('label') == 'POS'}),
                                          neg_n=sum(1 for lb in u.get('ts_labels', []) if lb.get('label') != 'POS'), s=[round(float(v), 4) for v in lg[j].cpu()]))
                out.append(dict(contract=ck, group=g, source=us[0]['source'], side=us[0]['side'], primary=groups[g]['primary'], fam=groups[g]['fam'],
                                scores=[float(v) for v in mx.values.cpu()], top_unit=us[top]['id'], top_unit_pos=us[top]['label'] == 'POS', n_units=len(us)))
                if us[0]['source'] == 'trainset':   # per labelled function (row): max over its own units, per head
                    lgc = lg.cpu()
                    for j, u in enumerate(us):
                        for lb in u.get('ts_labels', []):
                            ROWS.setdefault(lb['row_id'], dict(cls=lb.get('cls'), label=lb.get('label'), role=lb.get('role'), ge08=u.get('ge08'), s=[-1e9] * (K + 1)))
                            ROWS[lb['row_id']]['s'] = [max(a_, float(b_)) for a_, b_ in zip(ROWS[lb['row_id']]['s'], lgc[j])]
    m.train(); return out
ROWS = {}; UNITS = [] if os.environ.get('DUMP_UNITS') else None
def per_class():
    """trainset functions in the eval groups: per class, positives = pos rows of the class, negatives = neg rows of the class + hard negatives;
    AUC and the share of negatives passing at the threshold that blocks 95% of positives (within the eval fold; descriptive)."""
    from sklearn.metrics import roc_auc_score
    res = {}
    for c in CLS:
        h = CI[c]
        if a.separate_unchecked_call_v11:
            cc = lambda x: x
        else:
            cc = lambda x: 'UnusedReturn' if x == 'UncheckedCall' else x
        P = [r['s'][h] for r in ROWS.values() if cc(r['cls']) == c and r['label'] == 'POS']
        N = [r['s'][h] for r in ROWS.values() if (cc(r['cls']) == c and r['label'] != 'POS') or r['cls'] == 'OtherLogic']
        if len(P) < 3 or len(N) < 3: res[c] = dict(n_pos=len(P), n_neg=len(N)); continue
        t = float(np.quantile(P, 0.05))
        res[c] = dict(n_pos=len(P), n_neg=len(N), auc=float(roc_auc_score([1] * len(P) + [0] * len(N), P + N)), neg_pass_at_block95=float(np.mean(np.array(N) < t)))
        Eg = [r for r in ROWS.values() if r['ge08'] is not None and ((cc(r['cls']) == c) or r['cls'] == 'OtherLogic')]
        Ey = [1 if (cc(r['cls']) == c and r['label'] == 'POS') else 0 for r in Eg]
        if 0 < sum(Ey) < len(Ey): res[c]['era_only_auc'] = float(roc_auc_score(Ey, [0.0 if r['ge08'] else 1.0 for r in Eg]))   # score = "pre-0.8"
        for gv in (True, False):   # same model, rows split by the unit's ge08 flag (era confound check)
            Pg = [r['s'][h] for r in ROWS.values() if cc(r['cls']) == c and r['label'] == 'POS' and r['ge08'] is gv]
            Ng = [r['s'][h] for r in ROWS.values() if ((cc(r['cls']) == c and r['label'] != 'POS') or r['cls'] == 'OtherLogic') and r['ge08'] is gv]
            if len(Pg) >= 3 and len(Ng) >= 3: res[c]['ge08_%s' % gv] = dict(n_pos=len(Pg), n_neg=len(Ng), auc=float(roc_auc_score([1] * len(Pg) + [0] * len(Ng), Pg + Ng)))
            else: res[c]['ge08_%s' % gv] = dict(n_pos=len(Pg), n_neg=len(Ng))
    return res
def gate(sc):
    """U1 primary pairs: threshold blocking 95% of before files (ANY); pass rate of after files at that threshold; pair accuracy."""
    b = {s['group']: s['scores'][ANY] for s in sc if s['source'] == 'u1_pair' and s['primary'] and s['side'] == 'before'}
    f = {s['group']: s['scores'][ANY] for s in sc if s['source'] == 'u1_pair' and s['primary'] and s['side'] == 'after'}
    ks = sorted(set(b) & set(f))
    if not ks: return {}
    vb = np.array([b[k] for k in ks]); vf = np.array([f[k] for k in ks]); res = dict(n_pairs=len(ks), pair_acc=float(np.mean((vb > vf) + 0.5 * (vb == vf))))
    for q in (0.95, 0.98):
        t = np.quantile(vb, 1 - q); res['after_pass_at_block%d' % int(q * 100)] = float(np.mean(vf < t)); res['thr%d' % int(q * 100)] = float(t)
    return res
hist = []; rng = random.Random(a.seed); t0 = time.time(); m.train(); best = (-1.0, -1); bad = 0
if os.environ.get('EVAL_ONLY_CKPT'):   # re-score a saved checkpoint on this fold with the current eval code (no training)
    _ck = torch.load(os.environ['EVAL_ONLY_CKPT'], map_location='cpu', weights_only=False); print(m.load_state_dict(_ck['state_dict'], strict=True), flush=True)
    sc = score_groups(EV); ev = gate(sc); ev['per_class'] = per_class(); os.makedirs(a.out, exist_ok=True)
    json.dump(ROWS, open('%s/rows_rescore.json' % a.out, 'w'))
    if UNITS is not None:
        with gzip.open('%s/units_rescore.jsonl.gz' % a.out, 'wt') as _f:
            for _u in UNITS: _f.write(json.dumps(_u) + '\n')
    json.dump(dict(ckpt=os.environ['EVAL_ONLY_CKPT'], ckpt_ep=_ck.get('ep'), eval=ev), open('%s/rescore.json' % a.out, 'w'), indent=1)
    print('RESCORE', json.dumps(ev['per_class']), flush=True); sys.exit()
for ep in range(a.epochs):
    order = list(TR); rng.shuffle(order); tot = n = 0
    for g in order:
        with torch.autocast('cuda', dtype=torch.bfloat16, enabled=dev == 'cuda'):
            loss = group_loss(g, rng)
        if loss is None: continue
        opt.zero_grad(set_to_none=True); loss.backward(); torch.nn.utils.clip_grad_norm_(m.parameters(), 1.0); opt.step(); tot += loss.item(); n += 1
        if n % 200 == 0: print('ep', ep, 'groups', n, 'loss %.4f' % (tot / n), '%.1f min' % ((time.time() - t0) / 60), flush=True)
    sc = score_groups(EV); ev = gate(sc); ev['per_class'] = per_class(); hist.append(dict(ep=ep, loss=tot / max(n, 1), eval=ev)); print('EPOCH', ep, json.dumps(hist[-1]), flush=True)
    json.dump(ROWS, open('%s/rows_ep%d.json' % (a.out, ep), 'w'))
    with open('%s/scores_ep%d.jsonl' % (a.out, ep), 'w') as fh:
        for s in sc: fh.write(json.dumps(s) + '\n')
    aucs = [v['auc'] for v in ev['per_class'].values() if 'auc' in v and v['n_pos'] >= 30]; ev['macro_auc'] = float(np.mean(aucs)) if aucs else 0.0   # selection: classes with >=30 fold positives
    if ev['macro_auc'] > best[0]:
        best = (ev['macro_auc'], ep); bad = 0; torch.save(dict(state_dict=m.state_dict(), classes=CLS, args=vars(a), ep=ep), '%s/best.pt' % a.out)
    else: bad += 1
    print('macro_auc %.4f best %.4f@ep%d bad %d' % (ev['macro_auc'], best[0], best[1], bad), flush=True)
    m.train()
    if a.mode == 'final' and ep == a.epochs - 1: torch.save(dict(state_dict=m.state_dict(), classes=CLS, args=vars(a)), '%s/ep%d.pt' % (a.out, ep))
    json.dump(dict(args=vars(a), init=INIT, slices_sha=hashlib.sha256(open(SLICES, 'rb').read()).hexdigest(), u10_sha=hashlib.sha256(open(U10, 'rb').read()).hexdigest(),
                   n_train_groups=len(TR), n_eval_groups=len(EV), history=hist, best_macro_auc=best[0], best_ep=best[1], minutes=(time.time() - t0) / 60), open(a.out + '/metrics.json', 'w'), indent=1)
    if a.patience and bad >= a.patience: print('EARLY STOP at ep', ep, 'best ep', best[1], flush=True); break
print('DONE', a.out)

#!/usr/bin/env python3
"""
GRAPH-BIAS GRAFT onto a pretrained code encoder (GraphCodeBERT).
=================================================================
Architecture experiment: does the thesis model's QAQ^T-style GRAPH-BIAS
(explicit per-edge-type additive bias on attention, from model_graph_bilinear.py)
add signal ON TOP of a strong pretrained base?

Two arms, varying ONLY whether the graph bias term is present:
  PLAIN : microsoft/graphcodebert-base, whole-function RAW text, single 512 window,
          EAGER attention, CLS head.  (== plain GraphCodeBERT, reproduced in-harness)
  GBIAS : the identical model + the grafted edge-type attention bias:
          attn_logits[b,h,i,j] += B[layer, head, edge_type(line_i, line_j)]
          where line edges come from the whole function and tokens inherit the line
          of their source statement (return_offsets_mapping -> token->line).

Everything else is held fixed and identical across the two arms:
  - same balanced 1:1 group-diversified subsets (full10 cached subsets, pool=orig
    internal: v11 PWS y_weak + recoverable human gold, gold-first), same POS_CAP,
  - same GroupShuffleSplit x N_SPLITS on group_id (LEAKAGE-SAFE), same seeds,
  - same fp16, lr 2e-5, 3 epochs, bs 8 / grad-acc 2 (4060 8GB).
Both arms use the SAME eager attention path; GBIAS merely adds the bias before softmax.

EDGE TYPES USED (line-level, derived from the whole-function RAW text; a lightweight,
robust re-derivation because a full solc PDG on standalone functions is fragile/slow,
which the directive explicitly sanctions -- "at minimum data+control+cfg+call"):
  data    : statement-level last-def -> use (incl. compound/++/-- read-before-write),
            mirroring solidity_pdg_slicer.PDGBuilder._record_data_deps at line level.
  control : innermost enclosing branch header (if/else/for/while/do) -> governed lines.
  cfg     : sequential consecutive code lines.
  call    : external / value-transfer call site (.call/.send/.transfer/.delegatecall/
            .call{..}/.value(..)) or member-call statement -> subsequent lines in the
            same block (post-call region; capped). Captures check/state-update-after-call.
  (modifier / callee_return are NOT used: their endpoints lie outside the single
   whole-function window; reported as 'not used'.)
Bias uses the exact thesis mechanism: forward/reverse per-edge-type bits
(model_graph_bilinear.rel_bit_matrix / line_relation_matrix / token_relations) with a
learnable rel_bias table per layer x head, so b(i->j) != b(j->i) (DIRECTED).

Output: graphbias_results.json (written incrementally).
"""
import gc
import os, sys, json, time, re, math, types, random, collections
os.environ.setdefault('HF_HUB_OFFLINE', '1')
os.environ.setdefault('TRANSFORMERS_OFFLINE', '1')
os.environ.setdefault('TOKENIZERS_PARALLELISM', 'false')
os.environ.setdefault('PYTORCH_CUDA_ALLOC_CONF', 'expandable_segments:True')
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import numpy as np
import torch, torch.nn as nn
import torch.nn.functional as NF
from transformers import AutoTokenizer, AutoModel
from sklearn.model_selection import GroupShuffleSplit
from sklearn.metrics import balanced_accuracy_score, f1_score, roc_auc_score, confusion_matrix

import full10_winrecipe as F
from model_graph_bilinear import (EDGE_KINDS, N_REL_BITS, rel_bit_matrix,
                                   line_relation_matrix, token_relations)

D = F.D
OUT = os.environ.get('GB_OUT', D + '/graphbias_v2_results.json')
# v2 FIX: the grafted rel_bias (zero-init) starved at encoder lr 2e-5 (|bias|<=~0.005 after
# ~225 Adam steps) -> v1 gbias arm was effectively plain. Give it its own lr, no decay.
GB_LR = float(os.environ.get('GB_BIAS_LR', 5e-3))
MODEL = F.MODEL
DEV = F.DEV
SEED = F.SEED
LR = F.LR
MAXLEN = 512

# --- config (overridable) ---
CLASSES  = os.environ.get('GB_CLS', 'Reentrancy,DoS,DoSGas,AccessControl,UncheckedCall').split(',')
ARMS     = os.environ.get('GB_ARMS', 'plain,gbias').split(',')
EPOCHS   = int(os.environ.get('GB_EPOCHS', 3))
N_SPLITS = int(os.environ.get('GB_SPLITS', 3))
POS_CAP  = int(os.environ.get('GB_POS_CAP', 800))
BS       = int(os.environ.get('GB_BS', 4))    # eager+bias is memory-heavy at N=512 on 8GB; eff. batch = BS*GA = 16
GA       = int(os.environ.get('GB_GA', 4))
EVAL_BS  = int(os.environ.get('GB_EVAL_BS', 8))
SMOKE    = os.environ.get('GB_SMOKE', '0') == '1'
# EDGE_USE restricts which edge kinds are built (for the ablation); default all 4.
EDGE_USE = set(os.environ.get('GB_EDGES', 'data,control,cfg,call').split(','))

random.seed(SEED); np.random.seed(SEED); torch.manual_seed(SEED)

TOK = AutoTokenizer.from_pretrained(MODEL, use_fast=True)   # fast -> offset mapping

# baselines from the proven sweep (context only; this script also re-measures plain in-harness)
SWEEP_REF = {  # GraphCodeBERT grouped AUC in prior harness (HIER for struct classes, BASE for UncheckedCall)
    'AccessControl': 0.8694, 'DoS': 0.8696, 'DoSGas': 0.8858, 'UncheckedCall': 0.9612,
}

# ----------------------------------------------------------------------------------------------------------------------
# lightweight line-level edge extraction from a whole-function RAW text
# ----------------------------------------------------------------------------------------------------------------------
SOL_KW = set("""pragma solidity import contract library interface function modifier event struct enum mapping
public private internal external pure view payable constant immutable virtual override returns return
if else for while do break continue new delete emit using is as assembly memory storage calldata
address bool string bytes byte int uint fixed ufixed var true false wei gwei szabo finney ether
seconds minutes hours days weeks years now this super msg tx block abi require assert revert
type indexed anonymous constructor fallback receive unchecked try catch else""".split())
for _n in range(8, 257, 8):
    SOL_KW.add('uint%d' % _n); SOL_KW.add('int%d' % _n)
for _n in range(1, 33):
    SOL_KW.add('bytes%d' % _n)

IDENT = re.compile(r'[A-Za-z_$][A-Za-z0-9_$]*')
# assignment op NOT part of ==,!=,<=,>=  ; capture lhs base ident
ASSIGN = re.compile(r'([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:\[[^\]]*\]|\.[A-Za-z_$][A-Za-z0-9_$]*)*\s*'
                    r'(\+=|-=|\*=|/=|%=|\|=|&=|\^=|<<=|>>=|=)(?![=])')
INCDEC = re.compile(r'([A-Za-z_$][A-Za-z0-9_$]*)\s*(\+\+|--)|(\+\+|--)\s*([A-Za-z_$][A-Za-z0-9_$]*)')
DECL = re.compile(r'^\s*(?:uint\w*|int\w*|address|bool|string|bytes\w*|byte|mapping|var|'
                  r'[A-Z][A-Za-z0-9_$]*)\s+(?:payable\s+|memory\s+|storage\s+|calldata\s+)*'
                  r'([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:=|;)')
CTRL = re.compile(r'^\s*(?:\}?\s*else\s+if|if|else|for|while|do)\b')
CALLSITE = re.compile(r'\.(call|delegatecall|staticcall|send|transfer|value)\s*[\({]'
                      r'|\.(call|delegatecall)\{|[A-Za-z_$][A-Za-z0-9_$]*\s*\(')
LOWLEVEL = re.compile(r'\.(call|delegatecall|staticcall|send|transfer)\b|\.value\s*\(|\.call\s*\{')


def _strip_line(s):
    s = re.sub(r'//.*$', '', s)
    s = re.sub(r'/\*.*?\*/', '', s)
    return s


def build_line_graph(fn_text, edge_use=EDGE_USE):
    """Return (n_lines, edges[(src,dst,kind)]) with LOCAL 1-based line ids over fn_text.
    Robust regex/brace re-derivation of data/control/cfg/call (see module docstring)."""
    raw_lines = fn_text.split('\n')
    n = len(raw_lines)
    # strip comments but keep /* */ that span lines -> approximate by per-line strip + block flag
    stripped = []
    in_block = False
    for ln in raw_lines:
        s = ln
        if in_block:
            if '*/' in s:
                s = s.split('*/', 1)[1]; in_block = False
            else:
                s = ''
        # remove inline block comments then detect an unterminated opener
        s = re.sub(r'/\*.*?\*/', '', s)
        if '/*' in s:
            s = s.split('/*', 1)[0]; in_block = True
        s = re.sub(r'//.*$', '', s)
        stripped.append(s)

    code_lines = [i + 1 for i in range(n) if stripped[i].strip()]
    edges = []

    # cfg: consecutive code lines
    if 'cfg' in edge_use:
        for a, b in zip(code_lines[:-1], code_lines[1:]):
            edges.append((a, b, 'cfg'))

    # data: statement-level last-def -> use
    if 'data' in edge_use:
        last_def = {}
        for i in code_lines:
            s = stripped[i - 1]
            writes = set()
            m = ASSIGN.search(s)
            if m:
                writes.add(m.group(1))
            for mm in INCDEC.finditer(s):
                writes.add(mm.group(1) or mm.group(4))
            md = DECL.match(s)
            if md:
                writes.add(md.group(1))
            compound = bool(m and m.group(2) != '=') or bool(INCDEC.search(s))
            reads = [t for t in IDENT.findall(s) if t not in SOL_KW]
            # plain '=' : lhs base is written, not read
            plain_lhs = m.group(1) if (m and m.group(2) == '=') else None
            for r in reads:
                if r == plain_lhs:
                    continue
                dj = last_def.get(r)
                if dj is not None and dj != i:
                    edges.append((dj, i, 'data'))
            # compound write reads its own old def
            if compound:
                for w in writes:
                    dj = last_def.get(w)
                    if dj is not None and dj != i:
                        edges.append((dj, i, 'data'))
            for w in writes:
                if w:
                    last_def[w] = i

    # control: innermost enclosing branch header -> governed lines
    if 'control' in edge_use:
        depth = 0
        stack = []  # (header_line, body_depth)
        for i in range(1, n + 1):
            s = stripped[i - 1]
            if not s.strip():
                continue
            while stack and stack[-1][1] > depth:
                stack.pop()
            if stack and stack[-1][0] != i:
                edges.append((stack[-1][0], i, 'control'))
            o = s.count('{'); c = s.count('}')
            is_hdr = bool(CTRL.match(s))
            if is_hdr and o > 0:
                stack.append((i, depth + 1))
            depth = max(0, depth + o - c)
            while stack and stack[-1][1] > depth:
                stack.pop()

    # call: external/value-transfer or member-call site -> subsequent lines in same block
    if 'call' in edge_use:
        # compute brace depth per code line
        depth = 0
        linedepth = {}
        for i in range(1, n + 1):
            s = stripped[i - 1]
            linedepth[i] = depth
            depth = max(0, depth + s.count('{') - s.count('}'))
        for idx, i in enumerate(code_lines):
            s = stripped[i - 1]
            if not (LOWLEVEL.search(s) or re.search(r'[A-Za-z_$][A-Za-z0-9_$]*\s*\(', s)):
                continue
            is_ext = bool(LOWLEVEL.search(s))
            # only make 'call' edges for external/value calls (meaningful post-call region);
            # a plain internal-call statement alone is skipped to limit noise.
            if not is_ext:
                continue
            di = linedepth[i]
            cnt = 0
            for j in code_lines[idx + 1:]:
                if linedepth[j] < di:
                    break
                edges.append((i, j, 'call'))
                cnt += 1
                if cnt >= 8:
                    break

    return n, edges


# ----------------------------------------------------------------------------------------------------------------------
# tokenize + token->line map
# ----------------------------------------------------------------------------------------------------------------------
def encode_with_lines(fn_text):
    """-> (ids list, line_rel np (L+1,L+1) long) where token->line uses char offsets.
    Trims the line-relation matrix to the max line referenced by kept (<=512) tokens."""
    enc = TOK(fn_text, truncation=True, max_length=MAXLEN, return_offsets_mapping=True)
    ids = enc['input_ids']
    offs = enc['offset_mapping']
    # char -> local line (1-based) prefix
    nl_pos = [0]
    for ch in fn_text:
        nl_pos.append(nl_pos[-1] + (1 if ch == '\n' else 0))
    def line_of(c):
        if c < 0 or c >= len(nl_pos):
            return 0
        return nl_pos[c] + 1
    line_ids = []
    for (a, b) in offs:
        if a == 0 and b == 0:      # special tokens
            line_ids.append(0)
        else:
            line_ids.append(line_of(a))
    line_ids = np.asarray(line_ids, np.int64)
    n_eff = int(line_ids.max()) if line_ids.size else 0
    n_lines, edges = build_line_graph(fn_text)
    n_eff = min(max(n_eff, 1), max(n_lines, 1))
    edges = [(s, d, k) for (s, d, k) in edges if s <= n_eff and d <= n_eff]
    line_ids = np.clip(line_ids, 0, n_eff)
    R = line_relation_matrix(n_eff, edges)
    return ids, line_ids, R


# ----------------------------------------------------------------------------------------------------------------------
# model: GraphCodeBERT (eager) + optional grafted graph-bias
# ----------------------------------------------------------------------------------------------------------------------
def gb_self_forward(self, hidden_states, attention_mask=None, head_mask=None,
                    encoder_hidden_states=None, encoder_attention_mask=None,
                    past_key_value=None, output_attentions=False):
    q = self.transpose_for_scores(self.query(hidden_states))
    k = self.transpose_for_scores(self.key(hidden_states))
    v = self.transpose_for_scores(self.value(hidden_states))
    scores = torch.matmul(q, k.transpose(-1, -2)) / math.sqrt(self.attention_head_size)
    gm = self._gb_ref[0]
    if gm._gb_on and gm._cur_rel_tok is not None:
        rel_tok = gm._cur_rel_tok                               # (B,N,N) long
        table = (gm.rel_bits.to(gm.rel_bias.dtype) @ gm.rel_bias[self._gb_li]).to(scores.dtype)  # (2^bits, H)
        bias = NF.embedding(rel_tok, table).permute(0, 3, 1, 2)                # (B,H,N,N) fp16
        scores = scores + bias
    if attention_mask is not None:
        scores = scores + attention_mask
    probs = NF.softmax(scores, dim=-1)
    probs = self.dropout(probs)
    if head_mask is not None:
        probs = probs * head_mask
    ctx = torch.matmul(probs, v).permute(0, 2, 1, 3).contiguous()
    ctx = ctx.view(ctx.size()[:-2] + (self.all_head_size,))
    return (ctx, probs) if output_attentions else (ctx,)


class GBClf(nn.Module):
    def __init__(self, gb_on):
        super().__init__()
        self.enc = AutoModel.from_pretrained(MODEL, attn_implementation='eager')
        h = self.enc.config.hidden_size
        self.nL = self.enc.config.num_hidden_layers
        self.nH = self.enc.config.num_attention_heads
        self.register_buffer('rel_bits', rel_bit_matrix(N_REL_BITS), persistent=False)
        self.rel_bias = nn.Parameter(torch.zeros(self.nL, N_REL_BITS, self.nH))
        self.drop = nn.Dropout(0.1)
        self.head = nn.Linear(h, 1)
        self._gb_on = bool(gb_on)
        self._cur_rel_tok = None
        for li, layer in enumerate(self.enc.encoder.layer):
            sa = layer.attention.self
            sa._gb_ref = [self]          # list wrapper: avoid nn.Module submodule registration
            sa._gb_li = li
            sa.forward = types.MethodType(gb_self_forward, sa)

    def forward(self, input_ids, attention_mask, rel_tok=None):
        self._cur_rel_tok = rel_tok if self._gb_on else None
        out = self.enc(input_ids=input_ids, attention_mask=attention_mask)
        self._cur_rel_tok = None
        return self.head(self.drop(out.last_hidden_state[:, 0])).squeeze(-1)


# ----------------------------------------------------------------------------------------------------------------------
# batching
# ----------------------------------------------------------------------------------------------------------------------
def pad_batch(ids_list, lid_list, rel_list, idx, need_graph):
    seqs = [ids_list[j] for j in idx]
    N = max(len(s) for s in seqs)
    inp = torch.zeros(len(seqs), N, dtype=torch.long)
    att = torch.zeros(len(seqs), N, dtype=torch.long)
    for r, s in enumerate(seqs):
        inp[r, :len(s)] = torch.tensor(s); att[r, :len(s)] = 1
    rel_tok = None
    if need_graph:
        L = max(rel_list[j].shape[0] for j in idx)
        li = torch.zeros(len(seqs), N, dtype=torch.long)
        rel = torch.zeros(len(seqs), L, L, dtype=torch.long)
        for r, j in enumerate(idx):
            lj = lid_list[j]
            li[r, :len(lj)] = torch.from_numpy(lj)
            Rj = rel_list[j]
            rel[r, :Rj.shape[0], :Rj.shape[1]] = torch.from_numpy(Rj)
        li = li.to(DEV); rel = rel.to(DEV)
        rel_tok = token_relations(li, rel)        # (B,N,N) long on DEV
    return inp.to(DEV), att.to(DEV), rel_tok


def metrics(yt, p):
    pred = (p >= 0.5).astype(int)
    try:
        auc = roc_auc_score(yt, p)
    except Exception:
        auc = float('nan')
    tn, fp, fn_, tp = confusion_matrix(yt, pred, labels=[0, 1]).ravel()
    return (balanced_accuracy_score(yt, pred), f1_score(yt, pred, zero_division=0), auc,
            int(tp), int(fp), int(tn), int(fn_))


def train_eval(arm, ids_list, lid_list, rel_list, y, tr, te, seed):
    need_graph = (arm == 'gbias')
    # v2 FIX: paired seed -> plain and gbias share head init / dropout / shuffle; only the bias differs
    random.seed(seed); np.random.seed(seed); torch.manual_seed(seed); torch.cuda.manual_seed_all(seed)
    model = GBClf(gb_on=need_graph).to(DEV)
    base = [p for n, p in model.named_parameters() if n != 'rel_bias']
    groups = [{'params': base, 'lr': LR, 'weight_decay': 0.01}]
    if need_graph:
        groups.append({'params': [model.rel_bias], 'lr': GB_LR, 'weight_decay': 0.0})
    opt = torch.optim.AdamW(groups)
    scaler = torch.cuda.amp.GradScaler()
    idx = list(tr)
    model.train()
    for ep in range(EPOCHS):
        random.Random(seed * 100 + ep).shuffle(idx)
        opt.zero_grad(); pend = False
        for bi in range(0, len(idx), BS):
            ch = idx[bi:bi + BS]
            inp, att, rel_tok = pad_batch(ids_list, lid_list, rel_list, ch, need_graph)
            yy = torch.tensor([y[j] for j in ch], dtype=torch.float32).to(DEV)
            with torch.cuda.amp.autocast(dtype=torch.float16):
                logit = model(inp, att, rel_tok)
                loss = NF.binary_cross_entropy_with_logits(logit, yy) / GA
            scaler.scale(loss).backward(); pend = True
            if (bi // BS + 1) % GA == 0:
                scaler.step(opt); scaler.update(); opt.zero_grad(); pend = False
        if pend:
            scaler.step(opt); scaler.update(); opt.zero_grad()
    model.eval(); probs = []
    with torch.no_grad():
        for bi in range(0, len(te), EVAL_BS):
            ch = list(te)[bi:bi + EVAL_BS]
            inp, att, rel_tok = pad_batch(ids_list, lid_list, rel_list, ch, need_graph)
            with torch.cuda.amp.autocast(dtype=torch.float16):
                p = torch.sigmoid(model(inp, att, rel_tok))
            probs.append(p.float().cpu().numpy())
    yt = np.array([y[j] for j in te])
    r = metrics(yt, np.concatenate(probs))
    if need_graph:   # v2: prove the bias actually learned
        rb = model.rel_bias.detach().float()
        print('    [rel_bias] mean|b|=%.4f max|b|=%.4f per-bit-mean=%s' % (
            rb.abs().mean().item(), rb.abs().max().item(),
            [round(x, 3) for x in rb.abs().mean(dim=(0, 2)).tolist()]), flush=True)
    del model, opt; gc.collect(); torch.cuda.empty_cache()   # v2 FIX: break _gb_ref cycle (leaked ~2GB/fold)
    return r


# ----------------------------------------------------------------------------------------------------------------------
# pool building (orig internal pool, gold-first; mirrors full10_winrecipe.main)
# ----------------------------------------------------------------------------------------------------------------------
def build_class_pool(c, subsets, filelines):
    meta = subsets[c]

    def recoverable(r):
        if r[0] not in filelines:
            return False
        t = F.func_text(filelines[r[0]], r[3], r[4])
        return bool(t and t.strip())

    pos_g = [r for r in meta['pos_cands'] if r[5] == 1 and recoverable(r)]
    pos_w = [r for r in meta['pos_cands'] if r[5] == 0 and recoverable(r)]
    neg_g = [r for r in meta['neg_cands'] if r[5] == 1 and recoverable(r)]
    neg_w = [r for r in meta['neg_cands'] if r[5] == 0 and recoverable(r)]
    cap = POS_CAP
    Pg = F.diversify(pos_g, min(len(pos_g), cap), SEED)
    Pw = F.diversify(pos_w, max(0, cap - len(Pg)), SEED + 1)
    P = Pg + Pw
    k = len(P)
    Ng = F.diversify(neg_g, min(len(neg_g), k), SEED + 3)
    Nw = F.diversify(neg_w, max(0, k - len(Ng)), SEED + 4)
    N = Ng + Nw
    if len(N) > k:
        N = F.diversify(N, k, SEED + 5)
    gold_sel = sum(r[5] for r in P)
    recs = P + N
    y = np.array([1] * len(P) + [0] * len(N))
    groups = np.array([r[1] for r in recs])
    return recs, y, groups, gold_sel, meta['prevalence']


def main():
    t0 = time.time()
    print('[1] loading cached subsets ...', flush=True)
    subsets = json.load(open(F.SUBSET_CACHE))
    classes = [c.strip() for c in CLASSES if c.strip() in subsets]
    needed = set()
    for c in classes:
        for r in subsets[c]['pos_cands'] + subsets[c]['neg_cands']:
            needed.add(r[0])
    print('[2] recovering raw source for %d unique files ...' % len(needed), flush=True)
    fn2chunk = F.load_fn2chunk()
    filetext = F.extract_files(needed, fn2chunk)
    filelines = {fn: t.split('\n') for fn, t in filetext.items()}
    print('    recovered %d / %d' % (len(filelines), len(needed)), flush=True)

    results = json.load(open(OUT)) if os.path.exists(OUT) else {}
    results.setdefault('_meta', {
        'model': MODEL, 'arms': ARMS, 'classes': classes,
        'edge_kinds_used': sorted(EDGE_USE),
        'edge_kinds_in_thesis': list(EDGE_KINDS),
        'edge_kinds_not_used': [k for k in EDGE_KINDS if k not in EDGE_USE],
        'representation': 'whole-function RAW text, single 512 window, EAGER attention, CLS head',
        'graph_bias': 'thesis rel_bit_matrix/line_relation_matrix/token_relations; learnable '
                      'rel_bias (nL x N_REL_BITS x nH) per layer/head added to attn logits pre-softmax; DIRECTED',
        'pool': 'orig internal (v11 PWS y_weak + recoverable human gold, gold-first), balanced 1:1',
        'split': 'GroupShuffleSplit n_splits=%d test_size=0.25 seed=%d (leakage-safe)' % (N_SPLITS, SEED),
        'train': 'fp16 lr=%.0e epochs=%d bs=%d ga=%d pos_cap=%d' % (LR, EPOCHS, BS, GA, POS_CAP),
        'sweep_reference_auc': SWEEP_REF,
        'note': 'PLAIN and GBIAS differ ONLY by the graph-bias term; same subsets/splits/seed/path.',
    })
    json.dump(results, open(OUT, 'w'), indent=1)

    for c in classes:
        recs, y, groups, gold_sel, prevalence = build_class_pool(c, subsets, filelines)
        texts = [F.func_text(filelines[r[0]], r[3], r[4]) for r in recs]
        keep = [i for i, t in enumerate(texts) if t and t.strip()]
        if SMOKE:
            keep = keep[:120] + keep[-120:]
            keep = sorted(set(keep))
        enc_items = [encode_with_lines(texts[i]) for i in keep]
        ids_list = [e[0] for e in enc_items]
        lid_list = [e[1] for e in enc_items]
        rel_list = [e[2] for e in enc_items]
        yk = y[keep]; gk = groups[keep]
        n = len(keep)
        lens = [len(s) for s in ids_list]
        n_edges = [int((R > 0).sum()) for R in rel_list]
        print('\n=== %s : n=%d pos=%d neg=%d groups=%d goldpos=%d prev=%.4f tok_med=%d p95=%d '
              'avg_line_rel_cells=%.0f ===' % (
                  c, n, int(yk.sum()), int((yk == 0).sum()), len(set(gk)), int(gold_sel), prevalence,
                  int(np.median(lens)), int(np.percentile(lens, 95)), float(np.mean(n_edges))), flush=True)

        gss = GroupShuffleSplit(n_splits=N_SPLITS, test_size=0.25, random_state=SEED)
        splits = list(gss.split(np.arange(n), yk, gk))

        results.setdefault(c, {})
        results[c]['_info'] = {
            'n': n, 'pos': int(yk.sum()), 'neg': int((yk == 0).sum()), 'groups': int(len(set(gk))),
            'gold_pos_used': int(gold_sel), 'prevalence': prevalence,
            'tok_median': int(np.median(lens)), 'tok_p95': int(np.percentile(lens, 95))}
        json.dump(results, open(OUT, 'w'), indent=1)

        for arm in ARMS:
            arm = arm.strip()
            accs, f1s, aucs = [], [], []
            TP = FP = TN = FN = 0
            for si, (tr, te) in enumerate(splits):
                if yk[te].sum() == 0 or yk[tr].sum() == 0 or (yk[te] == 0).sum() == 0:
                    continue
                try:
                    ba, f1, auc, tp, fp, tn, fnn = train_eval(arm, ids_list, lid_list, rel_list,
                                                              yk, tr, te, SEED + si)
                except torch.cuda.OutOfMemoryError:
                    gc.collect(); torch.cuda.empty_cache()
                    print('    !! OOM on %s/%s split%d -> skip split' % (c, arm, si), flush=True)
                    continue
                accs.append(ba); f1s.append(f1); aucs.append(auc)
                TP += tp; FP += fp; TN += tn; FN += fnn
                print('    [%s/%s] split%d bal=%.3f f1=%.3f auc=%.3f (elapsed %.0fs)'
                      % (c, arm, si, ba, f1, auc, time.time() - t0), flush=True)
            if not aucs:
                continue
            tpr = TP / (TP + FN) if (TP + FN) else 0.0
            tnr = TN / (TN + FP) if (TN + FP) else 0.0
            results[c][arm] = {
                'grouped': {'bal_acc': [float(np.mean(accs)), float(np.std(accs))],
                            'f1': [float(np.mean(f1s)), float(np.std(f1s))],
                            'auc': [float(np.mean(aucs)), float(np.std(aucs))],
                            'n_splits': len(accs)},
                'grouped_TPR': tpr, 'grouped_TNR': tnr,
                'imbalanced_f1_est': F.imbalanced_f1(tpr, tnr, prevalence)}
            json.dump(results, open(OUT, 'w'), indent=1)
            print('    SAVED [%s/%s] AUC=%.4f+/-%.4f -> %s'
                  % (c, arm, np.mean(aucs), np.std(aucs), OUT), flush=True)

        # per-class verdict line
        if 'plain' in results[c] and 'gbias' in results[c]:
            a0 = results[c]['plain']['grouped']['auc'][0]
            a1 = results[c]['gbias']['grouped']['auc'][0]
            results[c]['_verdict'] = {
                'plain_auc': a0, 'gbias_auc': a1, 'delta_auc': a1 - a0,
                'helps(+0.01)': bool((a1 - a0) >= 0.01)}
            json.dump(results, open(OUT, 'w'), indent=1)
            print('    >>> %s delta_auc = %+0.4f (gbias %.4f vs plain %.4f)'
                  % (c, a1 - a0, a1, a0), flush=True)

    print('\nALL DONE in %.0fs' % (time.time() - t0), flush=True)


if __name__ == '__main__':
    main()

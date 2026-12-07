#!/usr/bin/env python3
"""
train_gold_slices.py
================================================================================
(2026-11-10) Huan luyen + cham mo hinh tren bo slice co NHAN TAY
(build_handlabel_slice_testset.py -> handlabel_slices.csv).

BAI TOAN: voi 1 slice quanh anchor loai T do analyzer bao, du doan
    gold_match = "ham chua anchor co lo hong loai T that (nhan tay)".
Tuc la mo hinh LOC BAO DONG GIA cua analyzer. Dau vao: chuoi token cua slice
(cot indices) + loai anchor (one-hot, dua vao nhanh auxiliary cua mo hinh).

DANH GIA: K-fold theo NHOM contract gan trung (MinHash tren ma nguon, Jaccard
>= --group-jaccard) - moi nhom nam tron trong 1 fold, khong ro ri giua train va
test. Trong moi fold: tach 15% NHOM cua phan train lam val de chon epoch va
nguong; du doan tren fold test duoc gop lai (out-of-fold) roi tinh:
    AP (average precision), F1/P/R tai nguong chon tren val,
    F1 tot nhat co the (chon nguong tren chinh test - chi de tham khao).
Moc so sanh trong cung cac fold:
    prior  = chi biet loai anchor (ty le dung cua loai do tren train)
    tfidf  = TF-IDF 1-3gram + loai anchor + logistic regression

TIEN HUAN LUYEN (tuy chon): --pretrain-csv <integrated_dataset_SLICED.csv cua BCCC>
--pretrain-vocab <vocab cua lan chay do>. Mo hinh ten co duoi '_pre' (baseline_pre,
agba_pre) duoc huan luyen truoc tren slice BCCC voi NHAN YEU = loai anchor (da nhan:
1 slice co the mang nhieu loai), khong dung nhan folder; sau do tinh chinh tren slice
nhan tay nhu binh thuong (bo lop dau ra, giu phan con lai). Id token cua CSV BCCC
duoc doi sang vocab cua bo nhan tay theo CHUOI token (2 lan chay co the promote token
khac nhau nen id khong trung nhau).

NHAN THEO HANG DO TIN (tuy chon): --weak-csv <CSV BCCC sinh voi EMIT_SAFE_ANCHORS=1>
--weak-vocab <vocab cua lan chay do>. Slice BCCC co anchor_tier 'A' la mau DUONG cua
loai anchor do, 'N' (anchor an toan Safe_<Lop>) la mau AM cua lop do - cung bai toan
voi bo nhan tay, KHONG dung nhan folder. Ba kieu mo hinh:
    tfidf_tier0     TF-IDF chi hoc tren BCCC (nhan hang A/N), cham tren nhan tay
    <ten>_tier0     mo hinh sau chi hoc tren BCCC (A/N), cham tren nhan tay
    <ten>_tier      hoc tren BCCC (A/N) roi tinh chinh tren nhan tay

HAI CAN (cot AP / AP_tren): nhan tay khong danh dau het moi ham co loi, nen slice
"khong co nhan" trong contract CO loi la CHUA RO chu khong chac la sai.
    AP       = can duoi: moi slice khong co nhan deu tinh la sai
    AP_tren  = can tren: mau am chi lay slice trong contract da xac nhan SACH
Muc that nam giua hai so (can tren lac quan vi contract sach co the khac phong cach).

NGU CANH (--context): 16 dau hieu tinh tu ma nguon quanh anchor (file co SafeMath,
toan hang la tham so, modifier gioi han quyen, ghi trang thai sau loi goi ngoai...)
dua vao nhanh auxiliary cua mo hinh sau va (kem tuong tac voi loai anchor) vao TF-IDF.
Khi hoc tu nhan theo hang (--weak-csv) cac cot ngu canh de 0: hang A/N duoc dinh nghia
bang chinh cac dau hieu do, dua vao thi mo hinh chi hoc lai quy tac cua analyzer.

CACH DUNG:
    python3 train_gold_slices.py --models prior,tfidf,baseline,agba --epochs 12
    python3 train_gold_slices.py --models baseline,baseline_pre --pretrain-csv <...> --pretrain-vocab <...>
    python3 train_gold_slices.py --csv <...>/handlabel_slices.csv --vocab <...>/vocab_run.json \\
        --src <...>/src/NonVulnerable --models agba --seeds 42,43,44

--vocab PHAI la file vocab da dung khi sinh CSV (id token trong cot indices).
================================================================================
"""
import argparse
import json
import math
import os
import re
import time
import types
import zlib
from collections import defaultdict

import numpy as np
import pandas as pd
import torch
import torch.nn as nn
from sklearn.metrics import average_precision_score, precision_recall_curve
from sklearn.model_selection import StratifiedGroupKFold
from torch.utils.data import DataLoader, TensorDataset

_COMMENT_RE = re.compile(r'//[^\n]*|/\*.*?\*/', re.S)
_TOKEN_RE = re.compile(r'[A-Za-z_]\w*|\S')
DEEP_MODELS = ('baseline', 'agba')


# ------------------------------------------------------------------ nhom gan trung
def near_duplicate_groups(names, src_dir, jaccard, num_perm=64, bands=16, seed=0):
    """Gom file gan trung (MinHash/LSH + kiem tra Jaccard that) -> {ten file: id nhom}.
    Dung crc32 (khong phai hash() cua Python) de ket qua giong nhau giua cac lan chay."""
    shingles = {}
    for n in names:
        with open(os.path.join(src_dir, n), encoding='utf-8', errors='replace') as f:
            toks = _TOKEN_RE.findall(_COMMENT_RE.sub('', f.read()))
        shingles[n] = {zlib.crc32(' '.join(toks[i:i + 5]).encode()) for i in range(0, max(len(toks) - 4, 1), 2)}
    salts = np.random.RandomState(seed).randint(1, 2 ** 31, num_perm)
    sig = {n: tuple(min(((h ^ int(s)) * 2654435761) & 0xffffffff for h in shingles[n]) if shingles[n] else 0
                    for s in salts) for n in names}
    parent = {n: n for n in names}

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    rows = num_perm // bands
    for b in range(bands):
        buckets = defaultdict(list)
        for n in names:
            buckets[sig[n][b * rows:(b + 1) * rows]].append(n)
        for members in buckets.values():
            first = shingles[members[0]]
            for other in members[1:]:
                s = shingles[other]
                if len(first & s) / max(len(first | s), 1) >= jaccard:
                    parent[find(other)] = find(members[0])
    return {n: find(n) for n in names}


# ------------------------------------------------------------------ ngu canh
_CTX_NAMES = ['file_safemath', 'operand_is_param', 'line_msg_value', 'mod_only', 'view', 'payable', 'internal',
              'has_check', 'checks_sender', 'has_external_call', 'write_after', 'line_condition', 'has_loop',
              'uses_sender_balance', 'pragma_ge_05', 'long_function']
_LINE_COMMENT_RE = re.compile(r'//.*')


def context_features(file_names, anchor_lines, path_of):
    """Ma tran (n, 16) dau hieu ngu canh cua tung anchor; dong 0 neu khong doc duoc ma nguon."""
    import logging
    logging.disable(logging.CRITICAL)
    from anchor_slicing_integration import AnchorBasedSlicingIntegration
    slicer = AnchorBasedSlicingIntegration()
    logging.disable(logging.NOTSET)
    cache = {}

    def one(name, ln):
        if name not in cache:
            try:
                with open(path_of(name), encoding='utf-8', errors='replace') as f:
                    src = f.read()
                cache[name] = (src, src.split('\n'))
            except (OSError, TypeError):
                cache[name] = None
        if cache[name] is None:
            return [0] * len(_CTX_NAMES)
        src, lines = cache[name]
        if not 0 < ln <= len(lines):
            return [0] * len(_CTX_NAMES)
        start, end = slicer._get_function_bounds(ln, lines)
        fn = '\n'.join(lines[start:end])
        line = _LINE_COMMENT_RE.sub('', lines[ln - 1])
        head = fn.split('{', 1)[0]
        m = re.search(r'\(([^)]*)\)', head)
        params = {q.split()[-1] for q in (m.group(1).split(',') if m else []) if len(q.split()) >= 2}
        stripped = line.strip()
        after = fn[fn.find(stripped) + len(stripped):] if stripped and stripped in fn else ''
        pragma = re.search(r'pragma\s+solidity[^;0-9]*0\.(\d+)', src)
        return [int(bool(x)) for x in (
            re.search(r'using\s+SafeMath|library\s+SafeMath|safe(?:Add|Sub|Mul)\s*\(', src),
            any(re.search(r'\b' + re.escape(q) + r'\b', line) for q in params),
            'msg.value' in line,
            re.search(r'\bonly\w+|\bauth\w*', head),
            re.search(r'\b(view|constant|pure)\b', head),
            'payable' in head,
            re.search(r'\b(internal|private)\b', head),
            re.search(r'\b(require|assert)\s*\(|\bif\s*\(', fn),
            re.search(r'msg\.sender\s*[!=]=|[!=]=\s*msg\.sender', fn),
            re.search(r'\.transfer\s*\(|\.send\s*\(|\.call\b|selfdestruct|suicide', fn),
            re.search(r'(?<![=!<>])=(?!=)|\+\+|--', after),
            re.search(r'\b(if|require|assert|while)\s*\(|[<>]=?', line),
            re.search(r'\bfor\s*\(|\bwhile\s*\(', fn),
            re.search(r'\[\s*msg\.sender\s*\]', fn),
            pragma and int(pragma.group(1)) >= 5,
            end - start > 25)]

    return np.array([one(n, int(l)) for n, l in zip(file_names, anchor_lines)], dtype=np.float32)


def linear_aux(onehot, ctx):
    """Dac trung phu cho mo hinh tuyen tinh: loai anchor (+ ngu canh + tuong tac loai x ngu canh)."""
    if ctx is None:
        return onehot * 3.0
    k = ctx.shape[1]
    inter = np.zeros((len(onehot), onehot.shape[1] * k), dtype=np.float32)
    ti = onehot.argmax(1)
    for j in range(k):
        inter[np.arange(len(onehot)), ti * k + j] = ctx[:, j]
    return np.hstack([onehot * 3.0, ctx * 2.0, inter * 2.0])


# ------------------------------------------------------------------ du lieu
def load_data(args):
    df = pd.read_csv(args.csv)
    df = df[(df['tokenization_source'] == 'anchor_slice') & (df['gold_scope'] == 'function')].reset_index(drop=True)
    with open(args.vocab, encoding='utf-8') as f:
        vocab = json.load(f)
    tokens = vocab.get('TOKEN', vocab)
    anchor_id = tokens.get('VULN_START', tokens.get('<VULN_START>'))
    seqs = [np.fromstring(s, dtype=np.int64, sep=',') for s in df['indices'].astype(str)]
    vocab_size = max(max(int(s.max()) for s in seqs if len(s)), max(int(v) for v in tokens.values())) + 1
    X = np.zeros((len(seqs), args.max_len), dtype=np.int64)
    cut = 0
    for i, s in enumerate(seqs):
        if len(s) > args.max_len:      # cat quanh anchor (nhu --truncation_strategy anchor cua pre_data7)
            cut += 1
            pos = np.flatnonzero(s == anchor_id)
            center = int(pos[0]) if len(pos) else len(s) // 2
            start = min(max(center - args.max_len // 2, 0), len(s) - args.max_len)
            s = s[start:start + args.max_len]
        X[i, :len(s)] = s
    types_ = sorted(df['anchor_vuln_type'].fillna('').unique())
    aux = np.zeros((len(df), len(types_)), dtype=np.float32)
    aux[np.arange(len(df)), [types_.index(t) for t in df['anchor_vuln_type'].fillna('')]] = 1.0
    names = sorted(df['file_name'].unique())
    if 'group_key' in df.columns:
        # bo du lieu tu khai bao nhom (vd SolidiFI: contract GOC) -> chia theo nhom do
        gid = {g: i for i, g in enumerate(sorted(df['group_key'].unique()))}
        groups = df['group_key'].map(gid).values
    else:
        group_of = near_duplicate_groups(names, args.src, args.group_jaccard)
        gid = {g: i for i, g in enumerate(sorted(set(group_of.values())))}
        groups = df['file_name'].map(lambda n: gid[group_of[n]]).values
    y = df['gold_match'].values.astype(np.int64)
    print(f"{len(df)} slice | {len(names)} file | {len(gid)} nhom gan trung | duong {y.mean():.3f} | "
          f"vocab_size={vocab_size} anchor_id={anchor_id} | cat bot {cut} chuoi > {args.max_len}")
    return df, X, aux, y, groups, types_, vocab_size, anchor_id


def encode_sequences(seqs, max_len, anchor_id):
    X = np.zeros((len(seqs), max_len), dtype=np.int64)
    for i, s in enumerate(seqs):
        if len(s) > max_len:
            pos = np.flatnonzero(s == anchor_id)
            center = int(pos[0]) if len(pos) else len(s) // 2
            start = min(max(center - max_len // 2, 0), len(s) - max_len)
            s = s[start:start + max_len]
        X[i, :len(s)] = s
    return X


def load_pretrain(args, gold_vocab_path, anchor_id):
    """Slice BCCC -> (X, Y da nhan theo loai anchor). Gop cac slice trung noi dung."""
    with open(gold_vocab_path, encoding='utf-8') as f:
        gold = json.load(f)
    gold = gold.get('TOKEN', gold)
    with open(args.pretrain_vocab, encoding='utf-8') as f:
        pre = json.load(f)
    pre = pre.get('TOKEN', pre)
    unk = gold.get('<unk>', 1)
    remap = np.full(max(int(v) for v in pre.values()) + 1, unk, dtype=np.int64)
    for tok, i in pre.items():
        remap[int(i)] = gold.get(tok, unk)
    df = pd.read_csv(args.pretrain_csv, usecols=['indices', 'anchor_vuln_type', 'tokenization_source'])
    df = df[(df['tokenization_source'] == 'anchor_slice') & df['anchor_vuln_type'].notna()]
    types_ = sorted(df['anchor_vuln_type'].unique())
    merged = defaultdict(set)
    for s, t in zip(df['indices'].astype(str), df['anchor_vuln_type']):
        merged[s].add(types_.index(t))
    seqs, Y = [], np.zeros((len(merged), len(types_)), dtype=np.float32)
    n_unk = n_tok = 0
    for i, (s, ts) in enumerate(merged.items()):
        ids = np.fromstring(s, dtype=np.int64, sep=',')
        ids = np.where(ids < len(remap), remap[np.minimum(ids, len(remap) - 1)], unk)
        n_unk += int((ids == unk).sum())
        n_tok += len(ids)
        seqs.append(ids)
        Y[i, list(ts)] = 1.0
    print(f"tien huan luyen: {len(df)} slice BCCC -> {len(seqs)} chuoi khac nhau, {len(types_)} loai anchor, "
          f"<unk> sau khi doi vocab {100 * n_unk / max(n_tok, 1):.2f}%")
    return encode_sequences(seqs, args.max_len, anchor_id), Y


def load_weak(args, gold_vocab_path, anchor_id, types_):
    """Slice BCCC co hang A (duong) / N (am) -> (X, aux, y) cung bai toan voi bo nhan tay."""
    with open(gold_vocab_path, encoding='utf-8') as f:
        gold = json.load(f)
    gold = gold.get('TOKEN', gold)
    with open(args.weak_vocab, encoding='utf-8') as f:
        pre = json.load(f)
    pre = pre.get('TOKEN', pre)
    unk = gold.get('<unk>', 1)
    remap = np.full(max(int(v) for v in pre.values()) + 1, unk, dtype=np.int64)
    for tok, i in pre.items():
        remap[int(i)] = gold.get(tok, unk)
    df = pd.read_csv(args.weak_csv, usecols=['indices', 'anchor_vuln_type', 'anchor_tier', 'tokenization_source',
                                             'file_name', 'anchor_line'])
    pos_tiers = [t.strip() for t in args.weak_pos_tiers.split(',') if t.strip()]
    df = df[(df['tokenization_source'] == 'anchor_slice') & df['anchor_tier'].isin(pos_tiers + ['N'])]
    cls = df['anchor_vuln_type'].astype(str).str.replace('^Safe_', '', regex=True)
    df = df.assign(cls=cls, y=df['anchor_tier'].isin(pos_tiers).astype(int))
    df = df[df['cls'].isin(types_)]
    # lop chi co mau am (khong co luat duong du tin) -> bo, neu khong mo hinh chi hoc "loai nay luon an toan"
    has_pos = df.groupby('cls')['y'].max()
    df = df[df['cls'].map(has_pos) == 1]
    # 1 chuoi + 1 lop chi giu 1 dong; neu vua duong vua am thi bo (mau thuan)
    g = df.groupby(['indices', 'cls']).agg(min=('y', 'min'), max=('y', 'max'), file_name=('file_name', 'first'),
                                           anchor_line=('anchor_line', 'first')).reset_index()
    g = g[g['min'] == g['max']]
    seqs = []
    for s in g['indices'].astype(str):
        ids = np.fromstring(s, dtype=np.int64, sep=',')
        seqs.append(np.where(ids < len(remap), remap[np.minimum(ids, len(remap) - 1)], unk))
    aux = np.zeros((len(g), len(types_)), dtype=np.float32)
    aux[np.arange(len(g)), [types_.index(t) for t in g['cls']]] = 1.0
    y = g['max'].values.astype(np.int64)
    print(f"nhan theo hang: {len(g)} slice BCCC (duong {int(y.sum())}, am {int((1 - y).sum())}); theo lop: "
          + ', '.join(f"{t} +{int(((g['cls'] == t) & (y == 1)).sum())}/-{int(((g['cls'] == t) & (y == 0)).sum())}"
                      for t in sorted(g['cls'].unique())))
    text = np.array([' '.join(map(str, s)) for s in seqs], dtype=object)
    return (encode_sequences(seqs, args.max_len, anchor_id), aux, y, text,
            g['file_name'].values, g['anchor_line'].fillna(0).astype(int).values)


def pretrain_binary(name, cfg, Xw, auxw, yw, seed, args, device):
    """Hoc bai toan dich (anchor loai T co that khong) tren nhan hang A/N cua BCCC. Tra state_dict."""
    torch.manual_seed(seed)
    model = build_model(name, cfg).to(device)
    loader = DataLoader(TensorDataset(torch.as_tensor(Xw), torch.as_tensor(auxw), torch.as_tensor(yw).float()),
                        batch_size=args.batch_size, shuffle=True, generator=torch.Generator().manual_seed(seed))
    opt = torch.optim.AdamW(model.parameters(), lr=args.lr, weight_decay=1e-2)
    total = args.pretrain_epochs * len(loader)
    warm = max(1, min(500, total // 10))
    sched = torch.optim.lr_scheduler.LambdaLR(
        opt, lambda s: (s + 1) / warm if s < warm else 0.5 * (1 + math.cos(math.pi * (s - warm) / max(1, total - warm))))
    scaler = torch.amp.GradScaler(enabled=device.type == 'cuda')
    pos = float(yw.mean())
    crit = nn.BCEWithLogitsLoss(pos_weight=torch.tensor((1 - pos) / max(pos, 1e-6), device=device).sqrt())
    t0 = time.time()
    for ep in range(1, args.pretrain_epochs + 1):
        model.train()
        tot = n = 0
        for seq, a, t in loader:
            seq, a, t = seq.to(device), a.to(device), t.to(device)
            with torch.autocast(device_type=device.type, dtype=torch.float16, enabled=device.type == 'cuda'):
                loss = crit(model(seq, a).float().squeeze(-1), t)
            opt.zero_grad(set_to_none=True)
            scaler.scale(loss).backward()
            scaler.unscale_(opt)
            nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            scaler.step(opt)
            scaler.update()
            sched.step()
            tot += float(loss) * len(seq)
            n += len(seq)
        print(f"[hoc nhan hang A/N {name} seed {seed}] epoch {ep}/{args.pretrain_epochs} loss={tot / n:.4f} "
              f"({time.time() - t0:.0f}s)", flush=True)
    state = {k: v.detach().cpu().clone() for k, v in model.state_dict().items()}
    del model
    torch.cuda.empty_cache()
    return state


def predict_with_state(name, cfg, state, X, aux, idx_list, device, batch_size):
    model = build_model(name, cfg).to(device)
    model.load_state_dict(state)
    out = [predict(model, X[i], aux[i], device, batch_size) for i in idx_list]
    del model
    torch.cuda.empty_cache()
    return out


def pretrain_deep(name, cfg, Xp, Yp, seed, args, device):
    """Huan luyen truoc tren nhan yeu (loai anchor, da nhan). Tra state_dict (cpu)."""
    torch.manual_seed(seed)
    cfg_pre = types.SimpleNamespace(**{**vars(cfg), 'num_classes': Yp.shape[1]})
    model = build_model(name, cfg_pre).to(device)
    aux0 = torch.zeros(len(Xp), cfg.num_aux_features)     # khong cho biet loai anchor khi tien huan luyen
    loader = DataLoader(TensorDataset(torch.as_tensor(Xp), aux0, torch.as_tensor(Yp)), batch_size=args.batch_size,
                        shuffle=True, generator=torch.Generator().manual_seed(seed))
    opt = torch.optim.AdamW(model.parameters(), lr=args.lr, weight_decay=1e-2)
    total = args.pretrain_epochs * len(loader)
    warm = max(1, min(500, total // 10))
    sched = torch.optim.lr_scheduler.LambdaLR(
        opt, lambda s: (s + 1) / warm if s < warm else 0.5 * (1 + math.cos(math.pi * (s - warm) / max(1, total - warm))))
    scaler = torch.amp.GradScaler(enabled=device.type == 'cuda')
    crit = nn.BCEWithLogitsLoss()
    t0 = time.time()
    for ep in range(1, args.pretrain_epochs + 1):
        model.train()
        tot = n = 0
        for seq, a, t in loader:
            seq, a, t = seq.to(device), a.to(device), t.to(device)
            with torch.autocast(device_type=device.type, dtype=torch.float16, enabled=device.type == 'cuda'):
                loss = crit(model(seq, a).float(), t)
            opt.zero_grad(set_to_none=True)
            scaler.scale(loss).backward()
            scaler.unscale_(opt)
            nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            scaler.step(opt)
            scaler.update()
            sched.step()
            tot += float(loss) * len(seq)
            n += len(seq)
        print(f"[tien huan luyen {name} seed {seed}] epoch {ep}/{args.pretrain_epochs} loss={tot / n:.4f} "
              f"({time.time() - t0:.0f}s)", flush=True)
    state = {k: v.detach().cpu().clone() for k, v in model.state_dict().items()}
    del model
    torch.cuda.empty_cache()
    return state


# ------------------------------------------------------------------ mo hinh
def make_config(vocab_size, anchor_id, n_aux, max_len):
    return types.SimpleNamespace(
        vocab_size=vocab_size, embedding_dim=256, num_bilinear_heads=3, num_attn_sub_heads=2,
        num_layers=4, max_length=max_len, dropout=0.2, fft_gate_init_bias=-2.0, rope_base=10000.0,
        rope_scaling=None, special_tokens={"<pad>": 0}, aux_projection_dim=64, num_classes=1,
        num_aux_features=n_aux, selected_aux_names=[f"aux{i}" for i in range(n_aux)],
        anchor_token_id=anchor_id)


def build_model(name, cfg):
    for suffix in ('_pre', '_tier0', '_tier'):
        if name.endswith(suffix):
            name = name[:-len(suffix)]
    if name == 'baseline':
        from ModelAdapted_BilinearAttention_FFT_RoPE_FINAL_v5_22 import VulnerabilityDetectionBilinearFFTRoPE
        return VulnerabilityDetectionBilinearFFTRoPE(cfg)
    from model_agba import VulnerabilityDetectionAGBA
    return VulnerabilityDetectionAGBA(cfg)


@torch.no_grad()
def predict(model, X, aux, device, batch_size):
    model.eval()
    out = []
    for i in range(0, len(X), batch_size * 2):
        seq = torch.as_tensor(X[i:i + batch_size * 2]).to(device)
        a = torch.as_tensor(aux[i:i + batch_size * 2]).to(device)
        with torch.autocast(device_type=device.type, dtype=torch.float16, enabled=device.type == 'cuda'):
            out.append(torch.sigmoid(model(seq, a).float().squeeze(-1)).cpu())
    return torch.cat(out).numpy()


def train_deep(name, cfg, X, aux, y, tr, va, te, seed, args, device, init_state=None):
    torch.manual_seed(seed)
    np.random.seed(seed)
    torch.cuda.manual_seed_all(seed)
    model = build_model(name, cfg).to(device)
    if init_state is not None:
        # lay moi tham so trung ten + trung kich thuoc (bo lop dau ra va lop chieu aux neu khac)
        own = model.state_dict()
        model.load_state_dict({k: v for k, v in init_state.items() if k in own and own[k].shape == v.shape}, strict=False)
    ds = TensorDataset(torch.as_tensor(X[tr]), torch.as_tensor(aux[tr]), torch.as_tensor(y[tr]).float())
    loader = DataLoader(ds, batch_size=args.batch_size, shuffle=True, generator=torch.Generator().manual_seed(seed))
    opt = torch.optim.AdamW(model.parameters(), lr=args.lr, weight_decay=1e-2)
    total = args.epochs * len(loader)
    warm = max(1, min(200, total // 10))
    sched = torch.optim.lr_scheduler.LambdaLR(
        opt, lambda s: (s + 1) / warm if s < warm else 0.5 * (1 + math.cos(math.pi * (s - warm) / max(1, total - warm))))
    scaler = torch.amp.GradScaler(enabled=device.type == 'cuda')
    pos = float(y[tr].mean())
    crit = nn.BCEWithLogitsLoss(pos_weight=torch.tensor((1 - pos) / max(pos, 1e-6), device=device).sqrt())
    best_ap, best_state, best_ep = -1.0, None, 0
    for ep in range(1, args.epochs + 1):
        model.train()
        for seq, a, t in loader:
            seq, a, t = seq.to(device), a.to(device), t.to(device)
            with torch.autocast(device_type=device.type, dtype=torch.float16, enabled=device.type == 'cuda'):
                loss = crit(model(seq, a).float().squeeze(-1), t)
            opt.zero_grad(set_to_none=True)
            scaler.scale(loss).backward()
            scaler.unscale_(opt)
            nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            scaler.step(opt)
            scaler.update()
            sched.step()
        ap = average_precision_score(y[va], predict(model, X[va], aux[va], device, args.batch_size))
        if ap > best_ap:
            best_ap, best_ep = ap, ep
            best_state = {k: v.detach().cpu().clone() for k, v in model.state_dict().items()}
    model.load_state_dict(best_state)
    p_va = predict(model, X[va], aux[va], device, args.batch_size)
    p_te = predict(model, X[te], aux[te], device, args.batch_size)
    del model
    torch.cuda.empty_cache()
    return p_va, p_te, {'best_epoch': best_ep, 'val_ap': best_ap}


def train_prior(aux, y, tr, va, te):
    rate = (aux[tr] * y[tr, None]).sum(0) / np.maximum(aux[tr].sum(0), 1)
    return aux[va] @ rate, aux[te] @ rate, {}


def train_tfidf(seq_text, aux, y, tr, va, te):
    from scipy.sparse import csr_matrix, hstack
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.linear_model import LogisticRegression
    vec = TfidfVectorizer(token_pattern=r'\S+', ngram_range=(1, 3), min_df=2, sublinear_tf=True, max_features=300000)
    A = csr_matrix(aux)      # da nhan trong so san (linear_aux)
    Xtr = hstack([vec.fit_transform(seq_text[tr]), A[tr]]).tocsr()
    clf = LogisticRegression(C=3, max_iter=2000, class_weight='balanced').fit(Xtr, y[tr])
    f = lambda idx: clf.predict_proba(hstack([vec.transform(seq_text[idx]), A[idx]]).tocsr())[:, 1]
    return f(va), f(te), {}


# ------------------------------------------------------------------ cham diem
def best_threshold(y, p):
    pr, rc, th = precision_recall_curve(y, p)
    f1 = 2 * pr[:-1] * rc[:-1] / np.maximum(pr[:-1] + rc[:-1], 1e-9)
    return float(th[int(f1.argmax())]) if len(th) else 0.5


def prf(y, pred):
    tp = int((pred & (y == 1)).sum())
    p = tp / max(int(pred.sum()), 1)
    r = tp / max(int((y == 1).sum()), 1)
    return p, r, 2 * p * r / max(p + r, 1e-9)


def report(name, y, prob, pred, anchor_types, certain, min_slices=100, min_pos=20):
    rows = []
    for t in ['(tat ca)'] + sorted(set(anchor_types)):
        m = np.ones(len(y), bool) if t == '(tat ca)' else (anchor_types == t)
        if t != '(tat ca)' and (m.sum() < min_slices or y[m].sum() < min_pos):
            continue
        p, r, f = prf(y[m], pred[m])
        pb, rb, fb = prf(y[m], prob[m] >= best_threshold(y[m], prob[m]))
        c = m & certain       # duong + am CHAC CHAN (contract da xac nhan sach)
        ap_upper = float(average_precision_score(y[c], prob[c])) if 0 < y[c].sum() < c.sum() else float('nan')
        rows.append({'anchor': t, 'slice': int(m.sum()), 'duong': int(y[m].sum()), 'analyzer_P': float(y[m].mean()),
                     'am_chac_chan': int((c & (y == 0)).sum()), 'AP_tren': ap_upper,
                     'AP': float(average_precision_score(y[m], prob[m])), 'P': p, 'R': r, 'F1': f, 'F1_tot_nhat': fb})
    print(f"\n== {name}")
    print(f"  {'loai anchor':22s} {'slice':>6s} {'duong':>6s} {'analyzer P':>10s} | {'AP':>6s} {'AP_tren':>7s} | "
          f"{'P':>5s} {'R':>5s} {'F1':>5s} (nguong chon tren val) | F1 tot nhat")
    for r in rows:
        print(f"  {r['anchor']:22s} {r['slice']:6d} {r['duong']:6d} {100 * r['analyzer_P']:10.1f} | {r['AP']:6.3f} {r['AP_tren']:7.3f} | "
              f"{r['P']:5.2f} {r['R']:5.2f} {r['F1']:5.3f}{'':24s} | {r['F1_tot_nhat']:.3f}")
    return rows


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    base = os.path.join(here, 'external_benchmarks', 'handlabel_slices')
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--csv', default=os.path.join(base, 'handlabel_slices.csv'))
    ap.add_argument('--vocab', default=os.path.join(base, 'vocab_run.json'))
    ap.add_argument('--src', default=os.path.join(base, 'src', 'NonVulnerable'), help='thu muc file .sol da stage')
    ap.add_argument('--models', default='prior,tfidf,baseline,agba')
    ap.add_argument('--seeds', default='42')
    ap.add_argument('--folds', type=int, default=5)
    ap.add_argument('--epochs', type=int, default=12)
    ap.add_argument('--batch-size', type=int, default=32)
    ap.add_argument('--lr', type=float, default=2e-4)
    ap.add_argument('--max-len', type=int, default=512)
    ap.add_argument('--group-jaccard', type=float, default=0.7)
    ap.add_argument('--max-folds', type=int, default=0, help='chi chay N fold dau (chay thu)')
    ap.add_argument('--pretrain-csv', default=None, help='integrated_dataset_SLICED.csv cua BCCC (cho mo hinh *_pre)')
    ap.add_argument('--pretrain-vocab', default=None, help='vocab cua lan chay sinh --pretrain-csv')
    ap.add_argument('--pretrain-epochs', type=int, default=5)
    ap.add_argument('--weak-csv', default=None, help='CSV BCCC co cot anchor_tier (cho mo hinh *_tier, *_tier0)')
    ap.add_argument('--weak-vocab', default=None, help='vocab cua lan chay sinh --weak-csv')
    ap.add_argument('--weak-pos-tiers', default='A', help="hang duoc coi la mau duong: 'A' hoac 'A,B'")
    ap.add_argument('--weak-src', default=None, help='thu muc ma nguon BCCC cua --weak-csv (can khi --context)')
    ap.add_argument('--context', action='store_true', help='them 16 dau hieu ngu canh quanh anchor')
    ap.add_argument('--output', default=os.path.join(base, 'gold_slice_results.json'))
    args = ap.parse_args()

    device = torch.device('cuda' if torch.cuda.is_available() else 'cpu')
    df, X, aux, y, groups, types_, vocab_size, anchor_id = load_data(args)
    anchor_types = df['anchor_vuln_type'].fillna('').values
    seq_text = df['indices'].astype(str).str.replace(',', ' ').values
    type_aux = aux                                   # one-hot loai anchor (cho 'prior')
    certain = (y == 1) | (df['file_dasp'].fillna('').astype(str).values == '')
    ctx = context_features(df['file_name'], df['anchor_line'].fillna(0).astype(int),
                           lambda n: os.path.join(args.src, n)) if args.context else None
    aux_lin = linear_aux(type_aux, ctx)
    if ctx is not None:
        aux = np.hstack([type_aux, ctx]).astype(np.float32)
        print(f"ngu canh: {ctx.shape[1]} dau hieu; ty le bat: " + ', '.join(f"{n} {ctx[:, j].mean():.2f}" for j, n in enumerate(_CTX_NAMES)))
    cfg = make_config(vocab_size, anchor_id, aux.shape[1], args.max_len)
    models = [m.strip() for m in args.models.split(',') if m.strip()]
    seeds = [int(s) for s in args.seeds.split(',')]
    results = {'args': vars(args), 'n_slices': len(y), 'n_groups': int(groups.max()) + 1, 'runs': []}

    pre_data = None
    if any(m.endswith('_pre') for m in models):
        if not (args.pretrain_csv and args.pretrain_vocab):
            ap.error('mo hinh *_pre can --pretrain-csv va --pretrain-vocab')
        pre_data = load_pretrain(args, args.vocab, anchor_id)

    weak = None
    tfidf_weak = None
    if any(m.endswith(('_tier', '_tier0')) for m in models):
        if not (args.weak_csv and args.weak_vocab):
            ap.error('mo hinh *_tier / *_tier0 can --weak-csv va --weak-vocab')
        weak = list(load_weak(args, args.vocab, anchor_id, types_))
        weak_ctx = None
        if args.context:
            # KHONG dua ngu canh vao khi hoc tu nhan theo hang: hang A/N duoc DINH NGHIA bang chinh
            # cac dau hieu nay (vd file co SafeMath) -> mo hinh chi hoc lai quy tac cua analyzer
            # (do duoc: IntegerUO 0,59 -> 0,46). Cot ngu canh de 0; chi dung khi hoc tren nhan tay.
            weak_ctx = np.zeros((len(weak[2]), len(_CTX_NAMES)), dtype=np.float32)
        weak_lin = linear_aux(weak[1], weak_ctx)
        if weak_ctx is not None:
            weak[1] = np.hstack([weak[1], weak_ctx]).astype(np.float32)
        if 'tfidf_tier0' in models:
            from scipy.sparse import csr_matrix, hstack
            from sklearn.feature_extraction.text import TfidfVectorizer
            from sklearn.linear_model import LogisticRegression
            vec = TfidfVectorizer(token_pattern=r'\S+', ngram_range=(1, 3), min_df=2, sublinear_tf=True, max_features=300000)
            clf = LogisticRegression(C=3, max_iter=2000, class_weight='balanced').fit(
                hstack([vec.fit_transform(weak[3]), csr_matrix(weak_lin)]).tocsr(), weak[2])
            tfidf_weak = clf.predict_proba(hstack([vec.transform(seq_text), csr_matrix(aux_lin)]).tocsr())[:, 1]

    for seed in seeds:
        pre_state = {m: pretrain_deep(m, cfg, pre_data[0], pre_data[1], seed, args, device)
                     for m in models if m.endswith('_pre')}
        weak_state = {}
        for m in models:
            base = m[:-len('_tier0')] if m.endswith('_tier0') else m[:-len('_tier')] if m.endswith('_tier') else None
            if base in DEEP_MODELS and base not in weak_state:
                weak_state[base] = pretrain_binary(base, cfg, weak[0], weak[1], weak[2], seed, args, device)
        folds = list(StratifiedGroupKFold(args.folds, shuffle=True, random_state=seed).split(X, y, groups))
        if args.max_folds:
            folds = folds[:args.max_folds]
        prob = {m: np.full(len(y), np.nan) for m in models}
        pred = {m: np.zeros(len(y), bool) for m in models}
        info = {m: [] for m in models}
        for k, (trva, te) in enumerate(folds, 1):
            # val = 15% NHOM cua phan train (khong dung test de chon epoch/nguong)
            g = np.unique(groups[trva])
            val_groups = set(np.random.RandomState(seed * 100 + k).choice(g, max(1, int(0.15 * len(g))), replace=False))
            is_val = np.array([x in val_groups for x in groups[trva]])
            tr, va = trva[~is_val], trva[is_val]
            for m in models:
                t0 = time.time()
                if m == 'prior':
                    p_va, p_te, meta = train_prior(type_aux, y, tr, va, te)
                elif m == 'tfidf':
                    p_va, p_te, meta = train_tfidf(seq_text, aux_lin, y, tr, va, te)
                elif m == 'tfidf_tier0':
                    p_va, p_te, meta = tfidf_weak[va], tfidf_weak[te], {}
                elif m.endswith('_tier0'):
                    (p_va, p_te), meta = predict_with_state(m, cfg, weak_state[m[:-len('_tier0')]], X, aux, [va, te],
                                                            device, args.batch_size), {}
                elif m.endswith('_tier'):
                    p_va, p_te, meta = train_deep(m, cfg, X, aux, y, tr, va, te, seed, args, device,
                                                  init_state=weak_state[m[:-len('_tier')]])
                else:
                    p_va, p_te, meta = train_deep(m, cfg, X, aux, y, tr, va, te, seed, args, device,
                                                  init_state=pre_state.get(m))
                th = best_threshold(y[va], p_va)
                prob[m][te], pred[m][te] = p_te, p_te >= th
                meta.update(fold=k, threshold=th, test_ap=float(average_precision_score(y[te], p_te)),
                            seconds=time.time() - t0)
                info[m].append(meta)
                print(f"[seed {seed} fold {k}/{len(folds)}] {m:9s} train={len(tr)} val={len(va)} test={len(te)} "
                      f"AP_test={meta['test_ap']:.3f} nguong={th:.2f} "
                      f"{'epoch=' + str(meta['best_epoch']) if 'best_epoch' in meta else ''} ({meta['seconds']:.0f}s)", flush=True)
        done = ~np.isnan(prob[models[0]])
        for m in models:
            rows = report(f"{m} (seed {seed}, {int(done.sum())} slice out-of-fold)", y[done], prob[m][done],
                          pred[m][done], anchor_types[done], certain[done])
            results['runs'].append({'model': m, 'seed': seed, 'folds': info[m], 'table': rows})
        with open(args.output, 'w', encoding='utf-8') as f:
            json.dump(results, f, indent=1)

    if len(seeds) > 1:
        print("\n== Trung binh qua cac seed (dong '(tat ca)')")
        for m in models:
            ap_ = [r['table'][0]['AP'] for r in results['runs'] if r['model'] == m]
            f1_ = [r['table'][0]['F1'] for r in results['runs'] if r['model'] == m]
            print(f"  {m:9s} AP {np.mean(ap_):.3f} +- {np.std(ap_):.3f} | F1 {np.mean(f1_):.3f} +- {np.std(f1_):.3f}")
    print(f"\nDa ghi {args.output}")


if __name__ == '__main__':
    main()

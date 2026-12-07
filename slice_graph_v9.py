"""
slice_graph_v9.py - per-slice program-graph input for model_graph_bilinear (D268). Read-only w.r.t. the pipeline.
=================================================================================================================
Expected saved slice-text record (hints/_slice_text/<code_sha1>.json -> "slices"[k]), once the PDG edge export lands:
    {"anchor_line": int, "vuln_type": str, "text": str,
     "line_order": [src_line, ...],                        # source line of each text line that carries code, in order
     "edges": [[src_line, dst_line, kind], ...],           # kind in EDGE_KINDS; lines are SOURCE line numbers
     "token_lines": [src_line, ...]   (optional)           # one per token of `indices`, if the exporter provides it}
Anything missing is handled:
  - no "edges"      -> stub_edges(): consecutive-line 'cfg' edges, flagged stub=True (smoke tests only, never results);
  - no "line_order" -> the CSV slice_lines (sorted);
  - no "token_lines"-> punct_line_split(): a new statement line starts after ';' '{' '}' (vocab_v9 ids), k-th segment
                       -> k-th line of line_order (clipped). On c4 #segments vs #slice_lines correlate r = 0.90.
Unknown kinds and edges to lines outside the slice are dropped and counted (SliceGraph.dropped).
"""
from dataclasses import dataclass, field
from typing import List, Optional, Sequence

import numpy as np
import torch

from model_graph_bilinear import EDGE_KINDS, line_relation_matrix

# vocab_v9 ids (vocab_v9.json md5 8f47787d): ';' 4531, '{' 4528, '}' 4529; <sos> 2, <eos> 3, VULN_START 29, VULN_END 30
STMT_END_IDS = (4531, 4528, 4529)
NO_LINE_IDS = (0, 2, 3)


@dataclass
class SliceGraph:
    line_order: List[int]
    edges: List[tuple]                      # (src_local, dst_local, kind), local ids 1..L
    stub: bool = False
    dropped: int = 0
    kinds_seen: dict = field(default_factory=dict)

    @property
    def n_lines(self):
        return len(self.line_order)


def stub_edges(line_order):
    return [[a, b, 'cfg'] for a, b in zip(line_order[:-1], line_order[1:])]


def parse_slice_graph(record: Optional[dict], slice_lines: Optional[Sequence[int]] = None) -> SliceGraph:
    rec = record or {}
    lo = rec.get('line_order')
    if not lo:
        lo = sorted({int(x) for x in (slice_lines or [])})
    lo = [int(x) for x in lo]
    pos = {}
    for i, l in enumerate(lo):
        pos.setdefault(l, i + 1)
    raw, stub = rec.get('edges'), False
    if raw is None:
        raw, stub = stub_edges(lo), True
    out, dropped, seen = [], 0, {}
    for e in raw:
        if len(e) < 3:
            dropped += 1
            continue
        s, d, k = int(e[0]), int(e[1]), str(e[2])
        seen[k] = seen.get(k, 0) + 1
        if k not in EDGE_KINDS or s not in pos or d not in pos:
            dropped += 1
            continue
        out.append((pos[s], pos[d], k))
    return SliceGraph(lo, out, stub, dropped, seen)


def punct_line_split(ids: np.ndarray, n_lines: int) -> np.ndarray:
    """Stub token -> local line id (1..n_lines; 0 for <pad>/<sos>/<eos>)."""
    ids = np.asarray(ids)
    if n_lines <= 0:
        return np.zeros(len(ids), np.int64)
    ends = np.isin(ids, STMT_END_IDS).astype(np.int64)
    seg = np.concatenate([[0], np.cumsum(ends)[:-1]])          # token after a statement end starts a new segment
    li = np.minimum(seg, n_lines - 1) + 1
    li[np.isin(ids, NO_LINE_IDS)] = 0
    return li.astype(np.int64)


def token_line_ids(ids, graph: SliceGraph, token_lines=None):
    if token_lines is not None and len(token_lines) == len(ids):
        pos = {l: i + 1 for i, l in reversed(list(enumerate(graph.line_order)))}
        return np.array([pos.get(int(l), 0) for l in token_lines], np.int64)
    return punct_line_split(ids, graph.n_lines)


def control_depth(n_lines, edges):
    """Longest chain of 'control' edges (DAG longest path; cycles cut by visiting order)."""
    ch = {}
    for s, d, k in edges:
        if k == 'control' and s != d:
            ch.setdefault(s, []).append(d)
    memo, stack = {}, set()

    def dfs(u):
        if u in memo:
            return memo[u]
        if u in stack:
            return 0
        stack.add(u)
        v = 1 + max((dfs(w) for w in ch.get(u, [])), default=0)
        stack.discard(u)
        memo[u] = v
        return v
    return max((dfs(u) for u in ch), default=1) - 1


def graph_features(graph: SliceGraph, ast_ok):
    """Structural side features for FeatureSpec. NO length features (D111), NO anchor type / slice method (D278).
    Stub graphs give counts of the stub - smoke only."""
    cnt = {k: 0 for k in EDGE_KINDS}
    for _, _, k in graph.edges:
        cnt[k] += 1
    callees = {d for s, d, k in graph.edges if k == 'call'}
    return {'ast_mode': 'full_ast' if str(ast_ok) in ('1', '1.0', 'True') else 'parse_only',
            'n_data_edges': cnt['data'], 'n_control_edges': cnt['control'],
            'max_control_depth': control_depth(graph.n_lines, graph.edges), 'n_callees': len(callees),
            'n_modifier_edges': cnt['modifier']}


def crop_window(ids, line_ids, max_len, anchor_id):
    """Same crop as train_gold_slices.encode_sequences (centred on the first anchor), applied to ids AND line ids."""
    if len(ids) > max_len:
        p = np.flatnonzero(ids == anchor_id)
        c = int(p[0]) if len(p) else len(ids) // 2
        st = min(max(c - max_len // 2, 0), len(ids) - max_len)
        ids, line_ids = ids[st:st + max_len], line_ids[st:st + max_len]
    return ids, line_ids


def collate_graph(items, max_len, pad_id=0):
    """items: list of (ids, line_ids, line_rel np (L+1, L+1)) -> seq (B, N), line_ids (B, N), line_rel (B, Lmax+1, Lmax+1).
    N = longest item (<= max_len); line ids beyond a row's own L never occur, padding rows/cols of line_rel are 0."""
    B = len(items)
    N = max(1, max(len(i[0]) for i in items))
    L = max(i[2].shape[0] for i in items)
    seq = np.full((B, N), pad_id, np.int64)
    li = np.zeros((B, N), np.int64)
    rel = np.zeros((B, L, L), np.int64)
    for b, (ids, lid, R) in enumerate(items):
        seq[b, :len(ids)] = ids
        li[b, :len(lid)] = lid
        rel[b, :R.shape[0], :R.shape[1]] = R
    return torch.from_numpy(seq), torch.from_numpy(li), torch.from_numpy(rel)


def build_item(ids, graph: SliceGraph, max_len, anchor_id, token_lines=None):
    ids = np.asarray(ids, np.int64)
    li = token_line_ids(ids, graph, token_lines)
    ids, li = crop_window(ids, li, max_len, anchor_id)
    return ids, li, line_relation_matrix(graph.n_lines, graph.edges)

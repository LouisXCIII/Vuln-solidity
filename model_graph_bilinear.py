"""
model_graph_bilinear.py - Directed graph-biased bilinear attention (VulnMHA / Model 2 line) + feature-token branch (D268)
=========================================================================================================================
New file; nothing existing is modified. Thesis identity kept: bilinear QAQ^T score with TIED Q = K (VulnMHA, PHULUC A.4),
3 bilinear heads x 2 sub-heads, RoPE, FFT fusion, gated aux fusion, post-LN (Model 2, PHULUC A.5).

Score of sub-head h between tokens i (query) and j (key):

    s_ij = q_i^T A_h R(j - i) q_j / tau_h                      (commuting A: exact relative position, model_rope_commuting)
         + sum_r  bit_r(rel(i, j)) * b_h[r]                    (multi-relation: bitmask -> SUM of learned per-head biases)
         + b_h^dir[sign(j - i)]                                (direction in the sequence: before / self / after)
         + b_h^dist[bucket(j - i)]                             (optional T5-style signed log bucket)

rel(i, j) is the LINE-level relation of line(i), line(j) (each token inherits the line of its statement):
    bit 0                   same line (both tokens on the same statement line)
    bit 1 + 2k              edge  line(i) -> line(j) of kind k   (i is the source: "forward")
    bit 2 + 2k              edge  line(j) -> line(i) of kind k   (i is the target: "reverse")
    kinds k = data, control, cfg, call, callee_return, modifier  (13 bits, 8192 combinations)
Forward and reverse bits are different parameters, so the bias is DIRECTED: b(i->j) != b(j->i) in general.
Tokens with no line (line id 0: <sos>/<eos>/pad/markers when unmapped) have rel = 0 -> bias 0.

Self-attention collapse (MODEL_CODE_REVIEW #1): with tied Q = K the diagonal is the argmax of every row. Default
self_mode='mask' gives the diagonal a large finite penalty (Reformer; -1e4 so a single-token row is still defined);
'bias' learns a per-head self bias initialised at -2; 'none' = original behaviour (only for ablation).

The relative property holds for the WHOLE score (content + direction + distance + graph): s_ij depends only on
(j - i), the tokens and rel(i, j). test_model_graph_bilinear.py checks shift invariance, direction, masking, gradients.

Feature tokens (FT-Transformer style, Gorishniy et al. 2021): each side feature is one token = column embedding +
value embedding (categoricals: one table per column; counts: log2 bucket table per column). They are NOT concatenated
to the code sequence (that would give them an absolute RoPE position and break the relative property); instead a
one-layer encoder mixes them and the anchor-marker readout cross-attends to them (FeatureTokenBranch).
D111: length features are banned; FeatureSpec raises on any name in BANNED_FEATURES.
D278: the analyzer anchor TYPE is never a model input (it is the analyzer's verdict -> label shortcut by construction).
  - FeatureSpec raises on ANCHOR_KIND_FEATURES (anchor_type; slice_method, because 'window' is 87 % FunctionEntry on c4).
  - GraphBilinearVulnModel: `auxiliary` (anchor one-hot) is used ONLY to route the returned scalar to the anchor's own
    class column (which question is asked; the per-column logits in two_tier_out do not depend on it). It enters the
    representation only with gb_anchor_input=True (the pre-registered '+anchor_type' ablation arm).
  - gb_mask_token_ids: token ids replaced by <unk> before the embedding (anchor-type tags if a tokenizer ever emits
    them; vocab_v9 has none, see D278 report; also usable for <SOLC_*>).
"""
import math
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence

import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F

from ModelAdapted_BilinearAttention_FFT_RoPE_FINAL_v5_22 import (RotaryPositionalEmbedding, SpectralFFTFusion,
                                                                  ThreeHeadBilinearFFTRoPEAttention)

EDGE_KINDS = ('data', 'control', 'cfg', 'call', 'callee_return', 'modifier')
N_REL_BITS = 1 + 2 * len(EDGE_KINDS)
SELF_PENALTY = -1.0e4

# D111 + MODEL_CODE_REVIEW #2: never as model input
BANNED_FEATURES = frozenset({'sequence_length', 'sliced_code_length', 'struct_num_tokens', 'struct_code_length',
                             'struct_num_lines', 'original_code_length', 'num_tokens', 'n_tokens', 'n_lines',
                             'slice_len', 'length'})
# D278: anchor kind (analyzer verdict) - never a model input
ANCHOR_KIND_FEATURES = frozenset({'anchor_type', 'anchor_vuln_type', 'anchor_pattern_id', 'anchor_tier', 'slice_method',
                                  'vuln_type', 'label'})


# ----------------------------------------------------------------------------------------------------------------------
# relation encoding
# ----------------------------------------------------------------------------------------------------------------------
def rel_bit_matrix(n_bits=N_REL_BITS):
    """(2^n_bits, n_bits) float: row m = binary expansion of bitmask m."""
    m = torch.arange(2 ** n_bits).unsqueeze(1)
    return ((m >> torch.arange(n_bits).unsqueeze(0)) & 1).float()


def line_relation_matrix(n_lines, edges, kinds=EDGE_KINDS):
    """Line-level bitmask matrix, (n_lines + 1, n_lines + 1) int64, indexed by LOCAL line id (1..n_lines; 0 = no line).
    edges: iterable of (src_local, dst_local, kind_name). Unknown kinds / out-of-range ids are ignored."""
    R = np.zeros((n_lines + 1, n_lines + 1), np.int64)
    idx = np.arange(1, n_lines + 1)
    R[idx, idx] |= 1                                   # same line
    kid = {k: i for i, k in enumerate(kinds)}
    for s, d, k in edges:
        if k not in kid or not (1 <= s <= n_lines and 1 <= d <= n_lines):
            continue
        b = kid[k]
        R[s, d] |= 1 << (1 + 2 * b)                    # forward: row is the source
        R[d, s] |= 1 << (2 + 2 * b)                    # reverse: row is the target
    return R


def token_relations(line_ids, line_rel):
    """line_ids (B, N) long in [0, L]; line_rel (B, L+1, L+1) long -> (B, N, N) long bitmask per token pair."""
    B, N = line_ids.shape
    b = torch.arange(B, device=line_ids.device).view(B, 1, 1)
    return line_rel[b, line_ids.unsqueeze(2), line_ids.unsqueeze(1)]


def t5_bucket(rel, num_buckets=32, max_distance=128):
    """Signed T5 relative bucket of rel = j - i -> [0, num_buckets)."""
    nb = num_buckets // 2
    ret = (rel > 0).long() * nb
    n = rel.abs()
    max_exact = nb // 2
    is_small = n < max_exact
    large = max_exact + (torch.log(n.float().clamp_min(1) / max_exact) / math.log(max_distance / max_exact)
                         * (nb - max_exact)).long()
    large = large.clamp_max(nb - 1)
    return ret + torch.where(is_small, n, large)


# ----------------------------------------------------------------------------------------------------------------------
# attention head
# ----------------------------------------------------------------------------------------------------------------------
class GraphBiasedBilinearHead(nn.Module):
    """Tied Q = K bilinear head, A commuting with RoPE (2x2 scale-rotation blocks), plus directed graph bias.
    forward(x, key_mask, rel_tok=None) -> (out (B, N, head_dim), attn (B, sh, N, N))."""

    def __init__(self, input_dim, head_dim, num_sub_heads=2, dropout=0.2, rope_base=10000.0, rope_scaling=None,
                 max_seq_len=1024, use_graph=True, use_dir=True, use_dist=False, dist_buckets=32,
                 self_mode='mask', n_rel_bits=N_REL_BITS, use_sdpa=False):
        super().__init__()
        assert head_dim % num_sub_heads == 0
        assert self_mode in ('mask', 'bias', 'none')
        self.use_sdpa = use_sdpa                    # fused scaled_dot_product_attention path (math-equivalent, faster)
        self.sh, self.head_dim = num_sub_heads, head_dim
        self.sd = head_dim // num_sub_heads
        self.half = self.sd // 2
        self.q_proj = nn.Linear(input_dim, head_dim)           # Q = K (tied)
        self.v_proj = nn.Linear(input_dim, head_dim)
        self.rope = RotaryPositionalEmbedding(dim=self.sd, max_seq_len=max_seq_len, base=rope_base, scaling=rope_scaling)
        self.log_rho = nn.Parameter(torch.zeros(num_sub_heads, self.half))
        self.phi = nn.Parameter(torch.empty(num_sub_heads, self.half).uniform_(-0.1, 0.1))
        self.log_temperature = nn.Parameter(torch.full((num_sub_heads,), math.log(math.sqrt(self.sd))))
        self.use_graph, self.use_dir, self.use_dist, self.self_mode = use_graph, use_dir, use_dist, self_mode
        self.n_rel_bits = n_rel_bits
        if use_graph:
            self.rel_bias = nn.Parameter(torch.zeros(n_rel_bits, num_sub_heads))
            self.register_buffer('rel_bits', rel_bit_matrix(n_rel_bits), persistent=False)
        if use_dir:
            self.dir_bias = nn.Parameter(torch.zeros(num_sub_heads, 3))
        if use_dist:
            self.dist_buckets = dist_buckets
            self.dist_bias = nn.Parameter(torch.zeros(num_sub_heads, dist_buckets))
        if self_mode == 'bias':
            self.self_bias = nn.Parameter(torch.full((num_sub_heads,), -2.0))
        self.dropout = nn.Dropout(dropout)

    def _apply_A(self, k):
        h = self.half
        rho = self.log_rho.exp().view(1, self.sh, 1, h)
        c, s = self.phi.cos().view(1, self.sh, 1, h), self.phi.sin().view(1, self.sh, 1, h)
        ev, od = k[..., 0:2 * h:2], k[..., 1:2 * h:2]
        out = torch.stack([rho * (ev * c - od * s), rho * (ev * s + od * c)], dim=-1).flatten(-2)
        if k.shape[-1] > 2 * h:
            out = torch.cat([out, k[..., 2 * h:]], dim=-1)
        return out

    def content_scores(self, x):
        B, N, _ = x.shape
        Q = self.q_proj(x)
        if Q.dtype in (torch.float16, torch.bfloat16):
            Q = Q.float()                                                           # fp32 scores (MODEL_ALGO A9)
        Q = Q.view(B, N, self.sh, self.sd).transpose(1, 2)
        Qr, Kr = self.rope(Q, Q)
        s = torch.einsum('bhid,bhjd->bhij', Qr, self._apply_A(Kr).to(Qr.dtype))
        return s / self.log_temperature.exp().to(s.dtype).view(1, self.sh, 1, 1)

    def bias(self, N, device, rel_tok=None):
        """All non-content terms, (B or 1, sh, N, N) float32."""
        pos = torch.arange(N, device=device)
        d = pos.view(1, N) - pos.view(N, 1)                    # j - i
        out = torch.zeros(1, self.sh, N, N, device=device)
        if self.use_dir:
            out = out + self.dir_bias[:, (torch.sign(d) + 1)].unsqueeze(0)
        if self.use_dist:
            out = out + self.dist_bias[:, t5_bucket(d, self.dist_buckets)].unsqueeze(0)
        if self.self_mode == 'bias':
            out = out + torch.diag_embed(self.self_bias.view(self.sh, 1).expand(self.sh, N)).unsqueeze(0)
        if self.use_graph and rel_tok is not None:
            table = self.rel_bits @ self.rel_bias                 # (2^bits, sh): sum of the biases of the set bits
            out = out + F.embedding(rel_tok, table).permute(0, 3, 1, 2)
        return out

    def scores(self, x, rel_tok=None):
        c = self.content_scores(x)
        s = c + self.bias(x.shape[1], x.device, rel_tok).to(c.dtype)
        if self.self_mode == 'mask':
            eye = torch.eye(x.shape[1], dtype=torch.bool, device=x.device)
            s = s.masked_fill(eye, SELF_PENALTY)
        return s

    def forward(self, x, key_mask=None, rel_tok=None):
        B, N, _ = x.shape
        V = self.v_proj(x).view(B, N, self.sh, self.sd).transpose(1, 2)
        if self.use_sdpa:
            # math-equivalent fused path: fold A into K so scores = (Qr/temp) . (A Kr)^T, graph/dir/self terms -> additive mask
            Q = self.q_proj(x).view(B, N, self.sh, self.sd).transpose(1, 2)
            Qr, Kr = self.rope(Q, Q)
            temp = self.log_temperature.exp().view(1, self.sh, 1, 1)
            Qs = (Qr / temp).to(V.dtype)
            Kp = self._apply_A(Kr).to(V.dtype)
            M = self.bias(N, x.device, rel_tok).to(torch.float32)              # (1 or B, sh, N, N)
            if self.self_mode == 'mask':
                M = M.masked_fill(torch.eye(N, dtype=torch.bool, device=x.device), SELF_PENALTY)
            if M.shape[0] == 1:
                M = M.expand(B, -1, -1, -1)
            if key_mask is not None:
                M = M.masked_fill(~key_mask[:, None, None, :], float('-inf'))
            p = self.dropout.p if self.training else 0.0
            out = F.scaled_dot_product_attention(Qs, Kp, V, attn_mask=M.to(V.dtype), dropout_p=p, scale=1.0).nan_to_num(0.0)
            return out.transpose(1, 2).reshape(B, N, self.head_dim), None
        s = self.scores(x, rel_tok)
        if key_mask is not None:                                 # (B, N) bool, True = real token
            s = s.masked_fill(~key_mask[:, None, None, :], float('-inf'))
        attn = F.softmax(s, dim=-1).nan_to_num(0.0)
        out = torch.einsum('bhij,bhjd->bhid', self.dropout(attn).to(V.dtype), V)
        return out.transpose(1, 2).reshape(B, N, self.head_dim), attn


class GraphBilinearLayer(nn.Module):
    """3 graph-biased bilinear heads -> concat -> FFT fusion (padding zeroed first) -> out proj (Model 2 layer shape)."""

    def __init__(self, D, num_heads=3, num_sub_heads=2, max_seq_len=512, dropout=0.2, gate_init_bias=-2.0,
                 rope_base=10000.0, rope_scaling=None, use_fft=True, **head_kw):
        super().__init__()
        dims = ThreeHeadBilinearFFTRoPEAttention._compute_head_dims(D, num_heads, num_sub_heads)
        self.heads = nn.ModuleList([GraphBiasedBilinearHead(D, hd, num_sub_heads, dropout, rope_base, rope_scaling,
                                                            max_seq_len, **head_kw) for hd in dims])
        self.concat_proj = nn.Linear(sum(dims), D)
        self.fft = SpectralFFTFusion(D, max_seq_len=max_seq_len, gate_init_bias=gate_init_bias, dropout=dropout) if use_fft else None
        self.out_proj = nn.Linear(D, D)
        self.dropout = nn.Dropout(dropout)

    def forward(self, x, key_mask, rel_tok=None):
        outs, maps = [], []
        for h in self.heads:
            o, a = h(x, key_mask, rel_tok)
            outs.append(o)
            maps.append(a)
        y = self.concat_proj(torch.cat(outs, -1))
        if self.fft is not None:
            y = self.fft(y * key_mask.unsqueeze(-1).to(y.dtype))
        return self.dropout(self.out_proj(y)), maps


# ----------------------------------------------------------------------------------------------------------------------
# feature tokens
# ----------------------------------------------------------------------------------------------------------------------
COUNT_BUCKETS = 10          # 0, 1, 2-3, 4-7, ..., >= 256  (log2 buckets)


def count_bucket(v):
    v = np.asarray(v, np.float64)
    return np.clip(np.where(v <= 0, 0, np.floor(np.log2(np.maximum(v, 1))) + 1), 0, COUNT_BUCKETS - 1).astype(np.int64)


@dataclass
class FeatureSpec:
    """categorical: {name: [values]} (index 0 reserved for unknown); counts: [names] (log2-bucketed)."""
    categorical: Dict[str, List[str]] = field(default_factory=dict)
    counts: List[str] = field(default_factory=list)

    def __post_init__(self):
        names = list(self.categorical) + list(self.counts)
        bad = sorted(n for n in names if n.lower() in BANNED_FEATURES)
        if bad:
            raise ValueError(f'D111: banned length features as model input: {bad}')
        bad = sorted(n for n in names if n.lower() in ANCHOR_KIND_FEATURES)
        if bad:
            raise ValueError(f'D278: anchor-kind features are not model inputs: {bad}')

    @property
    def names(self):
        return list(self.categorical) + list(self.counts)

    def encode(self, rows: Sequence[dict]):
        """rows: list of {feature: value} -> (n, F) long value ids (per-column vocab)."""
        out = np.zeros((len(rows), len(self.names)), np.int64)
        for i, r in enumerate(rows):
            for j, (n, vals) in enumerate(self.categorical.items()):
                v = r.get(n)
                out[i, j] = vals.index(v) + 1 if v in vals else 0
            for j, n in enumerate(self.counts):
                out[i, len(self.categorical) + j] = count_bucket(r.get(n, 0) or 0)
        return out

    def cardinalities(self):
        return [len(v) + 1 for v in self.categorical.values()] + [COUNT_BUCKETS] * len(self.counts)


DEFAULT_FEATURE_SPEC = dict(
    categorical={'ast_mode': ['full_ast', 'parse_only']},          # D278: no anchor_type / slice_method
    counts=['n_data_edges', 'n_control_edges', 'max_control_depth', 'n_callees', 'n_modifier_edges'])


class FeatureTokenBranch(nn.Module):
    """Feature tokens = column embedding + value embedding; 1 Transformer layer; readout cross-attends to them."""

    def __init__(self, cardinalities, D, n_heads=4, dropout=0.1):
        super().__init__()
        self.col = nn.Parameter(torch.randn(len(cardinalities), D) * 0.02)
        self.val = nn.ModuleList([nn.Embedding(c, D) for c in cardinalities])
        for e in self.val:
            nn.init.normal_(e.weight, std=0.02)
        self.norm = nn.LayerNorm(D)
        self.enc = nn.TransformerEncoderLayer(D, n_heads, 2 * D, dropout, batch_first=True, norm_first=True)
        self.cross = nn.MultiheadAttention(D, n_heads, dropout=dropout, batch_first=True)
        self.out_norm = nn.LayerNorm(D)

    def tokens(self, feats):
        t = torch.stack([self.val[j](feats[:, j]) for j in range(feats.shape[1])], 1) + self.col.unsqueeze(0)
        return self.enc(self.norm(t))

    def forward(self, readout, feats):
        """readout (B, D), feats (B, F) long -> (B, D) readout + cross-attended feature summary."""
        T = self.tokens(feats)
        c, _ = self.cross(readout.unsqueeze(1), T, T, need_weights=False)
        return self.out_norm(readout + c.squeeze(1))


# ----------------------------------------------------------------------------------------------------------------------
# full model
# ----------------------------------------------------------------------------------------------------------------------
class GraphBilinearVulnModel(nn.Module):
    """Model-2-shaped classifier with graph-biased commuting bilinear heads.
    config fields (SimpleNamespace, superset of train_gold_slices.make_config):
      vocab_size, embedding_dim, num_bilinear_heads, num_attn_sub_heads, num_layers, max_length, dropout,
      fft_gate_init_bias, rope_base, rope_scaling, special_tokens, aux_projection_dim, num_classes, num_aux_features,
      anchor_token_id, [end_token_id], [m2_two_tier_groups, m2_group_map, m2_aux_to_fine],
      gb_use_graph(True) gb_use_dir(True) gb_use_dist(False) gb_self_mode('mask') gb_use_fft(True)
      gb_pool('mean+marker' | 'mean' | 'marker') gb_feature_cards(None = no feature branch)
      gb_anchor_input(False: D278, auxiliary = routing only) gb_mask_token_ids([])
    forward(sequences, auxiliary, line_ids=None, line_rel=None, feats=None)."""

    def __init__(self, config):
        super().__init__()
        self.config = c = config
        D = c.embedding_dim
        self.pad_id = c.special_tokens['<pad>']
        self.start_id = getattr(c, 'anchor_token_id', None)
        self.end_id = getattr(c, 'end_token_id', None)
        self.token_embedding = nn.Embedding(c.vocab_size, D, padding_idx=self.pad_id)
        nn.init.normal_(self.token_embedding.weight, std=0.02)              # M3 scale fix applied here too
        with torch.no_grad():
            self.token_embedding.weight[self.pad_id].zero_()
        self.emb_norm = nn.LayerNorm(D)
        head_kw = dict(use_graph=getattr(c, 'gb_use_graph', True), use_dir=getattr(c, 'gb_use_dir', True),
                       use_dist=getattr(c, 'gb_use_dist', False), self_mode=getattr(c, 'gb_self_mode', 'mask'),
                       use_sdpa=getattr(c, 'gb_sdpa', False))
        self.layers = nn.ModuleList([GraphBilinearLayer(D, c.num_bilinear_heads, c.num_attn_sub_heads, c.max_length,
                                                        c.dropout, c.fft_gate_init_bias, c.rope_base, c.rope_scaling,
                                                        use_fft=getattr(c, 'gb_use_fft', True), **head_kw)
                                     for _ in range(c.num_layers)])
        self.layer_norms = nn.ModuleList([nn.LayerNorm(D) for _ in range(c.num_layers)])
        self.feedforwards = nn.ModuleList([nn.Sequential(nn.Linear(D, 4 * D), nn.GELU(), nn.Dropout(c.dropout),
                                                         nn.Linear(4 * D, D), nn.Dropout(c.dropout))
                                           for _ in range(c.num_layers)])
        self.ff_norms = nn.ModuleList([nn.LayerNorm(D) for _ in range(c.num_layers)])
        self.pool_mode = getattr(c, 'gb_pool', 'mean+marker')
        if self.pool_mode == 'mean+marker':
            self.pool_proj = nn.Linear(2 * D, D)
        cards = getattr(c, 'gb_feature_cards', None)
        self.features = FeatureTokenBranch(cards, D, dropout=c.dropout) if cards else None
        self.anchor_input = bool(getattr(c, 'gb_anchor_input', False))
        mask_ids = list(getattr(c, 'gb_mask_token_ids', []) or [])
        self.register_buffer('mask_token_ids', torch.tensor(mask_ids, dtype=torch.long), persistent=False)
        self.unk_id = c.special_tokens.get('<unk>', 1)
        A = c.aux_projection_dim if self.anchor_input else 0
        if self.anchor_input:                                                # '+anchor_type' ablation only
            self.aux_processor = nn.Sequential(nn.Linear(c.num_aux_features, A), nn.ReLU(), nn.Dropout(c.dropout),
                                               nn.Linear(A, A), nn.ReLU())
            self.gate = nn.Sequential(nn.Linear(D + A, D + A), nn.Sigmoid())
        self.classifier = nn.Sequential(nn.Linear(D + A, (D + A) // 2), nn.ReLU(), nn.Dropout(c.dropout),
                                        nn.Linear((D + A) // 2, c.num_classes))
        self.two_tier_groups = int(getattr(c, 'm2_two_tier_groups', 0))
        if self.two_tier_groups > 0:                                         # identical contract to Model 2 (D171)
            gm, af = list(c.m2_group_map), list(c.m2_aux_to_fine)
            assert len(gm) == c.num_classes and len(af) == c.num_aux_features
            Af = torch.zeros(c.num_aux_features, c.num_classes)
            for k, f in enumerate(af):
                if f is not None and int(f) >= 0:
                    Af[k, int(f)] = 1.0
            self.register_buffer('aux_to_fine', Af, persistent=False)
            self.group_head = nn.Linear((D + A) // 2, self.two_tier_groups)
            self.two_tier_out = None
        self.dropout = nn.Dropout(c.dropout)

    def marker_mask(self, seq, key_mask):
        """(B, N) bool span VULN_START..VULN_END inclusive; rows without a start marker fall back to key_mask."""
        if self.start_id is None:
            return key_mask
        N = seq.shape[1]
        pos = torch.arange(N, device=seq.device).unsqueeze(0)
        is_s = seq == self.start_id
        s = torch.where(is_s.any(1), is_s.float().argmax(1), torch.full_like(seq[:, 0], -1))
        if self.end_id is not None:
            is_e = (seq == self.end_id) & (pos >= s.unsqueeze(1))
            e = torch.where(is_e.any(1), is_e.float().argmax(1), s)
        else:
            e = s
        m = (pos >= s.unsqueeze(1)) & (pos <= e.unsqueeze(1)) & (s.unsqueeze(1) >= 0)
        return torch.where(m.any(1, keepdim=True), m, key_mask)

    def encode(self, sequences, line_ids=None, line_rel=None):
        key_mask = sequences != self.pad_id
        rel_tok = token_relations(line_ids, line_rel) if (line_ids is not None and line_rel is not None) else None
        if self.mask_token_ids.numel():
            sequences = torch.where(torch.isin(sequences, self.mask_token_ids), torch.full_like(sequences, self.unk_id),
                                    sequences)
        x = self.dropout(self.emb_norm(self.token_embedding(sequences)))
        for i, layer in enumerate(self.layers):
            a, _ = layer(x, key_mask, rel_tok)
            x = self.layer_norms[i](x + a)
            x = self.ff_norms[i](x + self.feedforwards[i](x))
        return x, key_mask

    def readout(self, x, sequences, key_mask):
        def mpool(m):
            m = m.unsqueeze(-1).to(x.dtype)
            return (x * m).sum(1) / m.sum(1).clamp_min(1)
        if self.pool_mode == 'mean':
            return mpool(key_mask)
        mk = mpool(self.marker_mask(sequences, key_mask))
        if self.pool_mode == 'marker':
            return mk
        return self.pool_proj(torch.cat([mpool(key_mask), mk], -1))

    def forward(self, sequences, auxiliary, line_ids=None, line_rel=None, feats=None):
        x, key_mask = self.encode(sequences, line_ids, line_rel)
        r = self.readout(x, sequences, key_mask)
        if self.features is not None and feats is not None:
            r = self.features(r, feats)
        if self.anchor_input:
            aux = self.aux_processor(auxiliary)
            g = self.gate(torch.cat([r, aux], -1))
            D = self.config.embedding_dim
            gated = torch.cat([g[:, :D] * r, g[:, D:] * aux], -1)
        else:
            gated = r                                                        # D278: anchor type never enters
        if self.two_tier_groups > 0:
            h = self.classifier[:-1](gated)
            fine, grp = self.classifier[-1](h), self.group_head(h)
            sel = auxiliary.to(fine.dtype) @ self.aux_to_fine.to(fine.dtype)
            has = sel.sum(1, keepdim=True) > 0
            self.two_tier_out = (fine, grp)
            return torch.where(has, (fine * sel).sum(1, keepdim=True), fine.max(1, keepdim=True).values)
        return self.classifier(gated)

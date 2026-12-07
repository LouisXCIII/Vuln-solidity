"""
model_fixes_v9.py - fixes for the known model bugs (MODEL_CODE_REVIEW.md, D205) as NEW code; originals untouched (D268).
=======================================================================================================================
  seed_everything            M1 #7 / harness 4.4: python, numpy, torch, cuda seeds + deterministic cuDNN.
  V9 label space             10 classes (class_map_v9_proposal.CL10) + OWASP groups, anchor-type aux one-hot.
  LSTMAdapterV9              M1 #2, #6: per-anchor multi-label (num_classes = 10 fine) + two-tier tail; aux = anchor-type
                             one-hot ONLY (banned length features rejected); pad row zeroed; forget-gate bias 1.
  AGBAFixed                  M3 #4: token embedding std 0.02 (pad row 0) + LayerNorm on the embedding sum; two-tier tail.
  SelfMaskedCommutingHead    review #1 (+ M2 RoPE-before-bilinear, A5): commuting tied head with diagonal penalty.
  build_m2_commuting(cfg)    Model 2 with every BilinearHeadRoPE swapped for SelfMaskedCommutingHead (same dims).
D278: the anchor TYPE is never a model input. For every model here the `auxiliary` argument of forward(seq, aux) is the
anchor one-hot used ONLY to route the returned scalar to the anchor's own class column (two_tier_out does not depend on
it). LSTMAdapterV9 takes optional structural side features instead (aux_mode='struct'); agba_fixed / build_m2_commuting
feed zeros to their aux branch unless anchor_input=True (the pre-registered '+anchor_type' ablation).
"""
import os
import random
import types

import numpy as np
import torch
import torch.nn as nn

from model_graph_bilinear import ANCHOR_KIND_FEATURES, BANNED_FEATURES, SELF_PENALTY
from model_rope_commuting import CommutingBilinearHeadRoPE

CL10 = ['IntegerOU', 'DoS', 'Reentrancy', 'CallToUnknown', 'DoSGas', 'UncheckedCall', 'TOD', 'Timestamp',
        'UnusedReturn', 'AccessControl']                                           # class_map_v9_proposal.CL10
ANCHOR_TYPES_V9 = ['FunctionEntry', 'IntegerUO', 'GasException', 'Timestamp', 'CallToUnknown',
                   'TransactionOrderDependence', 'UnusedReturn', 'MishandledException', 'Reentrancy',
                   'DenialOfService', 'BadRandomness', 'WeakAccessMod', 'ExternalBug']
ANCHOR_TO_CLASS = {'IntegerUO': 'IntegerOU', 'DenialOfService': 'DoS', 'Reentrancy': 'Reentrancy',
                   'CallToUnknown': 'CallToUnknown', 'GasException': 'DoSGas', 'MishandledException': 'UncheckedCall',
                   'TransactionOrderDependence': 'TOD', 'Timestamp': 'Timestamp', 'UnusedReturn': 'UnusedReturn',
                   'WeakAccessMod': 'AccessControl'}   # BadRandomness: per-slice time-source rule (labeller); here none
GROUPS_V9 = ['SC01', 'SC05', 'SC06', 'SC08', 'SC10']
CLASS_TO_GROUP_V9 = {'AccessControl': 'SC01', 'TOD': 'SC01', 'Reentrancy': 'SC05', 'IntegerOU': 'SC08',
                     'DoS': 'SC10', 'DoSGas': 'SC10', 'UncheckedCall': 'SC06', 'UnusedReturn': 'SC06',
                     'CallToUnknown': 'SC06', 'Timestamp': None}


def v9_two_tier_maps(anchor_types=ANCHOR_TYPES_V9, classes=CL10, groups=GROUPS_V9):
    gm = [groups.index(CLASS_TO_GROUP_V9[c]) if CLASS_TO_GROUP_V9.get(c) else -1 for c in classes]
    af = [classes.index(ANCHOR_TO_CLASS[t]) if t in ANCHOR_TO_CLASS else -1 for t in anchor_types]
    return gm, af


def seed_everything(seed, deterministic=True):
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)
    torch.cuda.manual_seed_all(seed)
    os.environ.setdefault('PYTHONHASHSEED', str(seed))
    if deterministic:
        torch.backends.cudnn.deterministic = True
        torch.backends.cudnn.benchmark = False


STRUCT_FEATURES = ['n_data_edges', 'n_control_edges', 'max_control_depth', 'n_callees', 'n_modifier_edges', 'ast_full']


def struct_vector(feat_rows):
    """graph_features() dicts -> (n, 6) float32: log1p counts + ast_full flag. No length / anchor-kind features."""
    out = np.zeros((len(feat_rows), len(STRUCT_FEATURES)), np.float32)
    for i, r in enumerate(feat_rows):
        for j, n in enumerate(STRUCT_FEATURES[:-1]):
            out[i, j] = np.log1p(float(r.get(n, 0) or 0))
        out[i, -1] = float(r.get('ast_mode') == 'full_ast')
    return out


def check_aux_names(names):
    low = [str(n).lower() for n in names]
    bad = sorted(n for n, l in zip(names, low) if l in BANNED_FEATURES)
    if bad:
        raise ValueError(f'D111: banned length features as model input: {bad}')
    bad = sorted(n for n, l in zip(names, low) if l in ANCHOR_KIND_FEATURES or l.startswith('anchor'))
    if bad:
        raise ValueError(f'D278: anchor-kind features are not model inputs: {bad}')


class _TwoTierTail(nn.Module):
    """Shared two-tier contract (same as Model 2 D171): fine logits (B, C) + group logits (B, G) in self.two_tier_out;
    returned score = own-class logit for analyzer rows, max fine logit for function rows."""

    def _init_tail(self, hid, n_aux, cfg):
        self.two_tier_groups = int(getattr(cfg, 'm2_two_tier_groups', 0))
        if self.two_tier_groups:
            Af = torch.zeros(n_aux, cfg.num_classes)
            for k, f in enumerate(cfg.m2_aux_to_fine):
                if f is not None and int(f) >= 0:
                    Af[k, int(f)] = 1.0
            self.register_buffer('aux_to_fine', Af, persistent=False)
            self.group_head = nn.Linear(hid, self.two_tier_groups)
            self.two_tier_out = None

    def _tail(self, h, fine, auxiliary):
        if not self.two_tier_groups:
            return fine
        self.two_tier_out = (fine, self.group_head(h))
        return route_score(fine, auxiliary, self.aux_to_fine)


def route_score(fine, route_onehot, aux_to_fine):
    """Output routing only (not an input): own-class logit for analyzer rows, max fine logit otherwise."""
    sel = route_onehot.to(fine.dtype) @ aux_to_fine.to(fine.dtype)
    has = sel.sum(1, keepdim=True) > 0
    return torch.where(has, (fine * sel).sum(1, keepdim=True), fine.max(1, keepdim=True).values)


class NoAnchorInput(nn.Module):
    """D278 wrapper for models whose forward feeds `auxiliary` into the representation (Model 2 family): the inner
    model sees zeros; the routing of the returned scalar uses the real one-hot."""

    def __init__(self, inner, aux_to_fine):
        super().__init__()
        self.inner = inner
        self.register_buffer('aux_to_fine', aux_to_fine.clone(), persistent=False)

    @property
    def two_tier_out(self):
        return self.inner.two_tier_out

    def forward(self, sequences, auxiliary):
        out = self.inner(sequences, torch.zeros_like(auxiliary))
        if getattr(self.inner, 'two_tier_groups', 0):
            return route_score(self.inner.two_tier_out[0], auxiliary, self.aux_to_fine)
        return out


class LSTMAdapterV9(_TwoTierTail):
    """Model 1 (VulnLSTM, thesis A.3) behind the harness interface forward(sequences, auxiliary, struct=None).
    D278: NO anchor one-hot input. aux_mode='none' (default): tokens only; 'struct': STRUCT_FEATURES via `struct`.
    `auxiliary` = anchor one-hot for output routing only."""

    def __init__(self, cfg, aux_names=None, aux_mode='none'):
        super().__init__()
        import FinalLSTM_Vulnerability_Enhanced_FIXED as L
        assert aux_mode in ('none', 'struct')
        self.aux_mode = aux_mode
        names = list(aux_names) if aux_names is not None else (STRUCT_FEATURES if aux_mode == 'struct' else [])
        check_aux_names(names)
        c = types.SimpleNamespace(vocab_size=cfg.vocab_size, max_length=cfg.max_length, special_tokens=cfg.special_tokens,
                                  num_classes=cfg.num_classes, selected_aux_indices=list(range(len(names))))
        self.m = L.VulnLSTM(c, L.ModelConfig(use_aux=aux_mode == 'struct'))
        head = self.m.classifier
        self.m.classifier = head[:-1]                 # VulnLSTM now returns the 256-d penultimate representation
        self.fine = head[-1]
        self.pad = cfg.special_tokens['<pad>']
        with torch.no_grad():
            self.m.embedding.token_embedding.weight[self.pad].zero_()          # review 2.5
            for n, p in self.m.lstm.named_parameters():
                if n.startswith('bias_ih'):
                    H = p.shape[0] // 4
                    p[H:2 * H] = 1.0                                          # forget gate
        self._init_tail(self.fine.in_features, cfg.num_aux_features, cfg)

    def forward(self, sequences, auxiliary, struct=None):
        if self.aux_mode == 'struct' and struct is None:
            raise ValueError("aux_mode='struct' needs struct features")
        h = self.m(sequences, struct, (sequences != self.pad).long())
        return self._tail(h, self.fine(h), auxiliary)


def agba_fixed(cfg, anchor_input=False):
    """VulnerabilityDetectionAGBA with the scale fix (review 3.1a) and the two-tier tail (3.1b)."""
    from model_agba import VulnerabilityDetectionAGBA, find_anchor, signed_log_bucket, NUM_DIST_BUCKETS

    class AGBAFixed(VulnerabilityDetectionAGBA, _TwoTierTail):
        def __init__(self, config):
            VulnerabilityDetectionAGBA.__init__(self, config)
            D = config.embedding_dim
            nn.init.normal_(self.token_embedding.weight, std=0.02)
            with torch.no_grad():
                self.token_embedding.weight[self.pad_id].zero_()
            self.emb_norm = nn.LayerNorm(D)
            self._init_tail((D + config.aux_projection_dim) // 2, config.num_aux_features, config)

        def forward(self, sequences, auxiliary):
            B, N = sequences.shape
            token_mask = sequences != self.pad_id
            attn_mask = token_mask[:, None, None, :]
            anchor_pos = find_anchor(sequences, self.anchor_id)
            rel = torch.arange(N, device=sequences.device).unsqueeze(0) - anchor_pos.unsqueeze(1)
            has_anchor = (anchor_pos >= 0).unsqueeze(1)
            buckets = torch.where(has_anchor, signed_log_bucket(rel), torch.full_like(rel, 2 * NUM_DIST_BUCKETS + 1))
            logd = torch.where(has_anchor, torch.log1p(rel.abs().float()), torch.zeros_like(rel, dtype=torch.float))
            x = self.dropout(self.emb_norm(self.token_embedding(sequences) + self.anchor_dist_embedding(buckets)))
            for i in range(len(self.layers)):
                x = x + self.layers[i](self.attn_norms[i](x), attn_mask, token_mask, logd)
                x = x + self.feedforwards[i](self.ff_norms[i](x))
            x = self.final_norm(x)
            t = self.pooling(x, token_mask, anchor_pos)
            a = self.aux_processor(auxiliary if anchor_input else torch.zeros_like(auxiliary))   # D278
            g = self.gate(torch.cat([t, a], -1))
            D = self.config.embedding_dim
            gated = torch.cat([g[:, :D] * t, g[:, D:] * a], -1)
            h = self.classifier[:-1](gated)
            return self._tail(h, self.classifier[-1](h), auxiliary)

    return AGBAFixed(cfg)


class SelfMaskedCommutingHead(CommutingBilinearHeadRoPE):
    """CommutingBilinearHeadRoPE + finite diagonal penalty (review #1). Still exactly shift-invariant."""

    def forward(self, x, mask=None):
        B, N, _ = x.shape
        V = self.v_proj(x).view(B, N, self.num_sub_heads, self.sub_head_dim).transpose(1, 2)
        s = self.scores(x)
        s = s.float() if s.dtype in (torch.float16, torch.bfloat16) else s
        s = s.masked_fill(torch.eye(N, dtype=torch.bool, device=x.device), SELF_PENALTY)
        if mask is not None:
            s = s.masked_fill(mask == 0, float('-inf'))
        attn = self.dropout(torch.softmax(s, -1).nan_to_num(0.0)).to(V.dtype)
        out = torch.einsum('bhij,bhjd->bhid', attn, V)
        return out.transpose(1, 2).contiguous().view(B, N, self.head_dim), attn


def build_m2_commuting(cfg, anchor_input=False):
    """Model 2 (v5_22) with the RoPE-ordering fix: each head -> SelfMaskedCommutingHead of the same head_dim."""
    from ModelAdapted_BilinearAttention_FFT_RoPE_FINAL_v5_22 import VulnerabilityDetectionBilinearFFTRoPE
    m = VulnerabilityDetectionBilinearFFTRoPE(cfg)
    for layer in m.layers:
        layer.heads = nn.ModuleList([SelfMaskedCommutingHead(cfg.embedding_dim, h.head_dim, h.num_sub_heads,
                                                             cfg.dropout, cfg.rope_base, cfg.rope_scaling, cfg.max_length)
                                     for h in layer.heads])
    if anchor_input or not int(getattr(cfg, 'm2_two_tier_groups', 0)):
        return m if anchor_input else NoAnchorInput(m, torch.zeros(cfg.num_aux_features, cfg.num_classes))
    return NoAnchorInput(m, m.aux_to_fine)

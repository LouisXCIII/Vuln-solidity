"""
model_agba.py - AGBA: Anchor-Guided Bilinear Attention (2026-11-10)
================================================================================
Mo rong Model 2 (Bilinear FFT-RoPE, PHULUC A.5 / Thuat toan 7-10) bang thong tin
ma pipeline du lieu da co san nhung mo hinh chua dung: VI TRI ANCHOR (token
VULN_START danh dau dong nghi van do slicer chen vao). Giu nguyen loi dong gop
cua Model 2 - low-rank bilinear score Q U V^T K^T / tau, RoPE, spectral FFT
fusion, gated fusion voi dac trung phu tro - va them 4 thanh phan:

 (1) Anchor-distance embedding: moi token cong them embedding cua khoang cach
     (co dau, chia bucket log) toi anchor. Model 2 chi biet vi tri TUONG DOI
     giua cac token (RoPE), khong biet token nao gan dong nghi van.

 (2) Anchor-locality bias trong bilinear score (moi sub-head):
         S_ij = (RoPE(q_i) U)(RoPE(k_j) V)^T / tau_h  -  s_h * log(1 + |j - a|)
     s_h hoc duoc, khoi tao khac nhau giua cac head (head 0: s=0 = global nhu
     cu, cac head sau tap trung dan quanh anchor) - giong ALiBi nhung do quanh
     anchor a thay vi quanh query i. Khong co anchor -> bias hang so -> khong
     anh huong (softmax bat bien voi hang so).

 (3) Masked spectral FFT fusion: Model 2 lam rFFT tren CA phan padding (vi tri
     pad sau LayerNorm = bias beta != 0) va FFT la tich chap VONG -> noi dung
     pad (va cuoi chuoi) tron vao token that, ket qua phu thuoc do dai pad.
     AGBA zero pad truoc rFFT va sau irFFT.

 (4) Anchor-query attention pooling thay masked mean pooling: 2 query (trang
     thai an tai anchor + 1 query toan cuc hoc duoc) attend len toan chuoi,
     noi them mean-pool. Mean pooling lam loang tin hieu dong nghi van trong
     slice dai (header contract + bien trang thai + ham); trong PHULUC, mo
     hinh tot nhat (VulnLSTM) chinh la mo hinh co attention pooling.

Ngoai ra dung Pre-Norm (on dinh hon Post-Norm khi xep nhieu lop).

Giao dien giong VulnerabilityDetectionBilinearFFTRoPE: forward(sequences,
auxiliary) -> logits, config cung truong + anchor_token_id.
"""
import math

import torch
import torch.nn as nn
import torch.nn.functional as F

from ModelAdapted_BilinearAttention_FFT_RoPE_FINAL_v5_22 import (
    RotaryPositionalEmbedding,
    ThreeHeadBilinearFFTRoPEAttention,
)

NUM_DIST_BUCKETS = 16  # moi phia (truoc/sau anchor); +1 bucket "khong co anchor"


def signed_log_bucket(rel, num_buckets=NUM_DIST_BUCKETS):
    """rel = i - a (B, L) -> bucket trong [0, 2*num_buckets]; 0..nb-1 truoc anchor,
    nb = chinh anchor, nb+1..2nb sau anchor. Bucket log: gan anchor phan giai cao."""
    mag = torch.log2(rel.abs().float() + 1.0).floor().long().clamp(max=num_buckets - 1)
    bucket = torch.where(rel < 0, num_buckets - 1 - mag, num_buckets + 1 + mag)
    return torch.where(rel == 0, torch.full_like(bucket, num_buckets), bucket)


def find_anchor(sequences, anchor_id):
    """Vi tri VULN_START dau tien moi chuoi (B,), -1 neu khong co."""
    hit = sequences == anchor_id
    has = hit.any(dim=1)
    pos = hit.float().argmax(dim=1)
    return torch.where(has, pos, torch.full_like(pos, -1))


class AnchorBilinearHeadRoPE(nn.Module):
    """Low-rank bilinear + RoPE head (nhu BilinearHeadRoPE cua Model 2) + anchor-locality bias."""

    def __init__(self, input_dim, head_dim, num_sub_heads=2, dropout=0.2, rank_ratio=0.5,
                 rope_base=10000.0, rope_scaling=None, max_seq_len=1024, slope_init=None):
        super().__init__()
        assert head_dim % num_sub_heads == 0
        self.num_sub_heads = num_sub_heads
        self.sub_head_dim = head_dim // num_sub_heads
        self.head_dim = head_dim
        self.q_proj = nn.Linear(input_dim, head_dim)
        self.k_proj = nn.Linear(input_dim, head_dim)
        self.v_proj = nn.Linear(input_dim, head_dim)
        self.rope = RotaryPositionalEmbedding(dim=self.sub_head_dim, max_seq_len=max_seq_len,
                                              base=rope_base, scaling=rope_scaling)
        rank = max(4, int(self.sub_head_dim * rank_ratio))
        self.A_U = nn.Parameter(torch.empty(num_sub_heads, self.sub_head_dim, rank))
        self.A_V = nn.Parameter(torch.empty(num_sub_heads, self.sub_head_dim, rank))
        nn.init.xavier_uniform_(self.A_U)
        nn.init.xavier_uniform_(self.A_V)
        self.log_temperature = nn.Parameter(
            torch.full((num_sub_heads,), math.log(math.sqrt(self.sub_head_dim))))
        if slope_init is None:
            slope_init = [0.0] * num_sub_heads
        self.anchor_slope = nn.Parameter(torch.tensor(slope_init, dtype=torch.float32))
        self.dropout = nn.Dropout(dropout)

    def forward(self, x, mask, anchor_logdist):
        """x (B,N,D); mask (B,1,1,N) 1=token; anchor_logdist (B,N) = log(1+|j-a|), 0 neu khong anchor."""
        B, N, _ = x.shape
        Q = self.q_proj(x).view(B, N, self.num_sub_heads, self.sub_head_dim).transpose(1, 2)
        K = self.k_proj(x).view(B, N, self.num_sub_heads, self.sub_head_dim).transpose(1, 2)
        V = self.v_proj(x).view(B, N, self.num_sub_heads, self.sub_head_dim).transpose(1, 2)
        Q, K = self.rope(Q, K)
        QU = torch.einsum('bhid,hdr->bhir', Q, self.A_U)
        KV = torch.einsum('bhjd,hdr->bhjr', K, self.A_V)
        scores = torch.einsum('bhir,bhjr->bhij', QU, KV)
        scores = scores / self.log_temperature.exp().view(1, -1, 1, 1)
        scores = scores - self.anchor_slope.view(1, -1, 1, 1) * anchor_logdist[:, None, None, :]
        scores = scores.masked_fill(mask == 0, float('-inf'))
        attn = F.softmax(scores, dim=-1).nan_to_num(0.0)
        out = torch.einsum('bhij,bhjd->bhid', self.dropout(attn), V)
        return out.transpose(1, 2).reshape(B, N, self.head_dim), attn


class MaskedSpectralFFTFusion(nn.Module):
    """Spectral FFT fusion cua Model 2 (Thuat toan 8) nhung bo qua padding."""

    def __init__(self, embed_dim, max_seq_len=1024, gate_init_bias=-2.0, dropout=0.2):
        super().__init__()
        self.fft_len = max_seq_len
        bins = max_seq_len // 2 + 1
        self.filter_real = nn.Parameter(torch.ones(bins, embed_dim))
        self.filter_imag = nn.Parameter(torch.zeros(bins, embed_dim))
        nn.init.normal_(self.filter_imag, std=0.01)
        self.pre_norm = nn.LayerNorm(embed_dim)
        self.gate_proj = nn.Linear(embed_dim, embed_dim)
        nn.init.zeros_(self.gate_proj.weight)
        nn.init.constant_(self.gate_proj.bias, gate_init_bias)
        self.dropout = nn.Dropout(dropout)

    def forward(self, x, token_mask):
        B, N, D = x.shape
        m = token_mask.unsqueeze(-1).to(x.dtype)
        xf = (self.pre_norm(x) * m).float()
        # FFT o do dai CO DINH fft_len (zero-pad): moi bin luon ung voi cung 1 tan so,
        # ket qua khong phu thuoc so pad cua batch (Model 2 dung n=N -> bin k mang
        # nghia khac nhau khi N doi).
        n = max(self.fft_len, N)
        freq = torch.fft.rfft(xf, n=n, dim=1)
        filt = torch.complex(self.filter_real, self.filter_imag)
        if freq.shape[1] != filt.shape[0]:
            filt = filt[:freq.shape[1]] if freq.shape[1] < filt.shape[0] else F.pad(
                filt, (0, 0, 0, freq.shape[1] - filt.shape[0]), value=1.0)
        y = torch.fft.irfft(freq * filt.unsqueeze(0), n=n, dim=1)[:, :N].to(x.dtype)
        y = self.dropout(y) * m
        gate = torch.sigmoid(self.gate_proj(x))
        return gate * y + (1 - gate) * x


class AnchorGuidedAttentionLayer(nn.Module):
    """Thuat toan 9 cua Model 2 voi AnchorBilinearHeadRoPE + MaskedSpectralFFTFusion."""

    def __init__(self, embed_dim, num_bilinear_heads=3, num_sub_heads=2, max_seq_len=1024,
                 dropout=0.2, gate_init_bias=-2.0, rope_base=10000.0, rope_scaling=None):
        super().__init__()
        head_dims = ThreeHeadBilinearFFTRoPEAttention._compute_head_dims(
            embed_dim, num_bilinear_heads, num_sub_heads)
        n_total = num_bilinear_heads * num_sub_heads
        # Head 0 toan cuc (s=0), cac head sau tap trung dan quanh anchor (s tang dan).
        slopes = [0.0] + [0.5 * (i / max(1, n_total - 1)) for i in range(1, n_total)]
        self.heads = nn.ModuleList([
            AnchorBilinearHeadRoPE(embed_dim, hd, num_sub_heads, dropout, 0.5, rope_base,
                                   rope_scaling, max_seq_len,
                                   slope_init=slopes[k * num_sub_heads:(k + 1) * num_sub_heads])
            for k, hd in enumerate(head_dims)
        ])
        self.concat_proj = nn.Linear(sum(head_dims), embed_dim)
        self.fft_fusion = MaskedSpectralFFTFusion(embed_dim, max_seq_len, gate_init_bias, dropout)
        self.out_proj = nn.Linear(embed_dim, embed_dim)
        self.dropout = nn.Dropout(dropout)

    def forward(self, x, attn_mask, token_mask, anchor_logdist):
        outs = [head(x, attn_mask, anchor_logdist)[0] for head in self.heads]
        fused = self.fft_fusion(self.concat_proj(torch.cat(outs, dim=-1)), token_mask)
        return self.dropout(self.out_proj(fused))


class AnchorQueryPooling(nn.Module):
    """2 query (trang thai tai anchor, query toan cuc hoc duoc) attend len chuoi + mean pool."""

    def __init__(self, embed_dim, num_heads=4, dropout=0.2):
        super().__init__()
        self.global_query = nn.Parameter(torch.randn(1, 1, embed_dim) * 0.02)
        self.no_anchor_query = nn.Parameter(torch.randn(1, 1, embed_dim) * 0.02)
        self.attn = nn.MultiheadAttention(embed_dim, num_heads, dropout=dropout, batch_first=True)
        self.proj = nn.Sequential(nn.Linear(3 * embed_dim, embed_dim), nn.GELU(), nn.Dropout(dropout))

    def forward(self, h, token_mask, anchor_pos):
        B, N, D = h.shape
        idx = anchor_pos.clamp(min=0)
        h_anchor = h[torch.arange(B, device=h.device), idx].unsqueeze(1)
        has_anchor = (anchor_pos >= 0).view(B, 1, 1)
        q_anchor = torch.where(has_anchor, h_anchor, self.no_anchor_query.expand(B, 1, D))
        queries = torch.cat([q_anchor, self.global_query.expand(B, 1, D)], dim=1)
        pooled, _ = self.attn(queries, h, h, key_padding_mask=~token_mask)
        m = token_mask.unsqueeze(-1).to(h.dtype)
        mean = (h * m).sum(1) / m.sum(1).clamp(min=1)
        return self.proj(torch.cat([pooled[:, 0], pooled[:, 1], mean], dim=-1))


class VulnerabilityDetectionAGBA(nn.Module):
    def __init__(self, config):
        super().__init__()
        self.config = config
        D = config.embedding_dim
        self.pad_id = config.special_tokens["<pad>"]
        self.anchor_id = config.anchor_token_id
        self.token_embedding = nn.Embedding(config.vocab_size, D, padding_idx=self.pad_id)
        # 2*NUM_DIST_BUCKETS+1 bucket khoang cach + 1 bucket "khong co anchor"
        self.anchor_dist_embedding = nn.Embedding(2 * NUM_DIST_BUCKETS + 2, D)
        nn.init.normal_(self.anchor_dist_embedding.weight, std=0.02)
        self.layers = nn.ModuleList([
            AnchorGuidedAttentionLayer(D, config.num_bilinear_heads, config.num_attn_sub_heads,
                                       config.max_length, config.dropout, config.fft_gate_init_bias,
                                       config.rope_base, config.rope_scaling)
            for _ in range(config.num_layers)
        ])
        self.attn_norms = nn.ModuleList([nn.LayerNorm(D) for _ in range(config.num_layers)])
        self.ff_norms = nn.ModuleList([nn.LayerNorm(D) for _ in range(config.num_layers)])
        self.feedforwards = nn.ModuleList([
            nn.Sequential(nn.Linear(D, 4 * D), nn.GELU(), nn.Dropout(config.dropout),
                          nn.Linear(4 * D, D), nn.Dropout(config.dropout))
            for _ in range(config.num_layers)
        ])
        self.final_norm = nn.LayerNorm(D)
        self.pooling = AnchorQueryPooling(D, num_heads=4, dropout=config.dropout)
        A = config.aux_projection_dim
        self.aux_processor = nn.Sequential(
            nn.Linear(config.num_aux_features, A), nn.ReLU(), nn.Dropout(config.dropout),
            nn.Linear(A, A), nn.ReLU())
        self.gate = nn.Sequential(nn.Linear(D + A, D + A), nn.Sigmoid())
        self.classifier = nn.Sequential(
            nn.Linear(D + A, (D + A) // 2), nn.ReLU(), nn.Dropout(config.dropout),
            nn.Linear((D + A) // 2, config.num_classes))
        self.dropout = nn.Dropout(config.dropout)

    def forward(self, sequences, auxiliary):
        B, N = sequences.shape
        token_mask = sequences != self.pad_id
        attn_mask = token_mask[:, None, None, :]
        anchor_pos = find_anchor(sequences, self.anchor_id)
        positions = torch.arange(N, device=sequences.device).unsqueeze(0)
        rel = positions - anchor_pos.unsqueeze(1)
        has_anchor = (anchor_pos >= 0).unsqueeze(1)
        buckets = torch.where(has_anchor, signed_log_bucket(rel),
                              torch.full_like(rel, 2 * NUM_DIST_BUCKETS + 1))
        anchor_logdist = torch.where(has_anchor, torch.log1p(rel.abs().float()),
                                     torch.zeros_like(rel, dtype=torch.float))

        x = self.dropout(self.token_embedding(sequences) + self.anchor_dist_embedding(buckets))
        for i in range(len(self.layers)):
            x = x + self.layers[i](self.attn_norms[i](x), attn_mask, token_mask, anchor_logdist)
            x = x + self.feedforwards[i](self.ff_norms[i](x))
        x = self.final_norm(x)

        text_repr = self.pooling(x, token_mask, anchor_pos)
        aux_repr = self.aux_processor(auxiliary)
        combined = torch.cat([text_repr, aux_repr], dim=-1)
        g = self.gate(combined)
        D = self.config.embedding_dim
        gated = torch.cat([g[:, :D] * text_repr, g[:, D:] * aux_repr], dim=-1)
        return self.classifier(gated)

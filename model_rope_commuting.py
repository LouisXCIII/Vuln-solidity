"""
model_rope_commuting.py - Bilinear head giu DUNG tinh chat vi tri tuong doi cua RoPE (2026-11-11)
================================================================================
VAN DE o Model 2 (PHULUC A.5, cong thuc 26-27; BilinearHeadRoPE): RoPE duoc ap len
Q, K TRUOC roi moi nhan ma tran bilinear A = U V^T:
        s_ij = (R(i) q_i)^T A (R(j) k_j) = q_i^T R(i)^T A R(j) k_j
Cong thuc (26) "q'_i^T k'_j = q_i^T R(i-j) k_j" chi dung khi A = I. Voi A bat ky,
R(i)^T A R(j) KHONG con la ham cua (i - j): cung 1 cap token, cung khoang cach,
dat o vi tri khac trong chuoi thi diem khac (test_rope_shift_invariance.py do duoc).

DIEU KIEN DUNG: s_ij chi phu thuoc (i - j) <=> A giao hoan voi moi R(t)
<=> A la ma tran KHOI 2x2 theo dung cac cap chieu cua RoPE, moi khoi co dang
        A_b = rho_b * [[cos phi_b, -sin phi_b], [sin phi_b, cos phi_b]]
(co gian rho_b + xoay phi_b). Khi do  s_ij = q_i^T A R(j - i) k_j.

Neu Q != K thi A dang nay bi nuot vao W_K (khong them gi). Vi vay lop nay DUNG
CHUNG Q = K (nhu VulnMHA, PHULUC A.4): khi do diem tu nhien doi xung
(q_i^T q_j = q_j^T q_i) va chinh goc phi_b pha doi xung do - bilinear co viec that:
        s_ij = q_i^T A R(j - i) q_j / tau,   s_ij != s_ji khi phi_b != 0
So tham so cua A: 2 * (ds // 2) moi sub-head (thay vi 2 * ds * r cua U, V).

Giao dien giong BilinearHeadRoPE: forward(x, mask) -> (out, attn).
"""
import math

import torch
import torch.nn as nn
import torch.nn.functional as F

from ModelAdapted_BilinearAttention_FFT_RoPE_FINAL_v5_22 import RotaryPositionalEmbedding


class CommutingBilinearHeadRoPE(nn.Module):
    def __init__(self, input_dim, head_dim, num_sub_heads=2, dropout=0.2,
                 rope_base=10000.0, rope_scaling=None, max_seq_len=1024):
        super().__init__()
        assert head_dim % num_sub_heads == 0, \
            f"head_dim={head_dim} must be divisible by num_sub_heads={num_sub_heads}"
        self.input_dim = input_dim
        self.head_dim = head_dim
        self.num_sub_heads = num_sub_heads
        self.sub_head_dim = head_dim // num_sub_heads
        self.half_dim = self.sub_head_dim // 2

        self.q_proj = nn.Linear(input_dim, head_dim)      # Q = K (dung chung)
        self.v_proj = nn.Linear(input_dim, head_dim)
        self.rope = RotaryPositionalEmbedding(dim=self.sub_head_dim, max_seq_len=max_seq_len,
                                              base=rope_base, scaling=rope_scaling)
        # A = blockdiag(rho_b * Rot(phi_b)); khoi tao rho = 1, phi nho ngau nhien (gan A = I)
        self.log_rho = nn.Parameter(torch.zeros(num_sub_heads, self.half_dim))
        self.phi = nn.Parameter(torch.empty(num_sub_heads, self.half_dim).uniform_(-0.1, 0.1))
        self.log_temperature = nn.Parameter(
            torch.full((num_sub_heads,), math.log(math.sqrt(self.sub_head_dim))))
        self.dropout = nn.Dropout(dropout)

    def _apply_A(self, k):
        """k: (B, sh, N, sd) -> A k, A la khoi 2x2 co gian + xoay tren cac cap (2b, 2b+1)."""
        half = self.half_dim
        rho = self.log_rho.exp().view(1, self.num_sub_heads, 1, half)
        cos, sin = self.phi.cos().view(1, self.num_sub_heads, 1, half), self.phi.sin().view(1, self.num_sub_heads, 1, half)
        even, odd = k[..., 0:2 * half:2], k[..., 1:2 * half:2]
        out = torch.stack([rho * (even * cos - odd * sin), rho * (even * sin + odd * cos)], dim=-1).flatten(-2)
        if k.shape[-1] > 2 * half:      # chieu le: RoPE giu nguyen -> A cung giu nguyen
            out = torch.cat([out, k[..., 2 * half:]], dim=-1)
        return out

    def scores(self, x):
        """Diem attention TRUOC mask/softmax: (B, sh, N, N)."""
        B, N, _ = x.shape
        Q = self.q_proj(x).view(B, N, self.num_sub_heads, self.sub_head_dim).transpose(1, 2)
        Qr, Kr = self.rope(Q, Q)
        s = torch.einsum('b h i d, b h j d -> b h i j', Qr, self._apply_A(Kr))
        return s / self.log_temperature.exp().view(1, self.num_sub_heads, 1, 1)

    def forward(self, x, mask=None):
        B, N, _ = x.shape
        V = self.v_proj(x).view(B, N, self.num_sub_heads, self.sub_head_dim).transpose(1, 2)
        scores = self.scores(x)
        if mask is not None:
            scores = scores.masked_fill(mask == 0, float('-inf'))
        attn = self.dropout(F.softmax(scores, dim=-1).nan_to_num(0.0))
        out = torch.einsum('b h i j, b h j d -> b h i d', attn, V)
        return out.transpose(1, 2).contiguous().view(B, N, self.head_dim), attn

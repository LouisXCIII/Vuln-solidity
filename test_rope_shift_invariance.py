#!/usr/bin/env python3
"""
test_rope_shift_invariance.py
================================================================================
(2026-11-11) Kiem tra tinh chat "vi tri TUONG DOI" cua diem attention.

Y tuong: lay 1 doan token c (do dai n). Tinh diem attention s[i, j] giua cac token
cua c khi c nam o DAU chuoi, roi chen t token bat ky vao truoc (c bi day lui t vi
tri) va tinh lai s'[t + i, t + j]. Neu mo hinh chi dung vi tri tuong doi (dung nhu
cong thuc 26 cua PHULUC) thi hai ma tran diem phai BANG NHAU voi moi t.

  - BilinearHeadRoPE (Model 2, RoPE truoc roi moi nhan A = U V^T): KHONG bang.
  - CommutingBilinearHeadRoPE (Q = K, A la khoi 2x2 giao hoan voi RoPE): bang.

Chay:  python3 test_rope_shift_invariance.py      (hoac: pytest test_rope_shift_invariance.py)
Khong can GPU, khong can du lieu.
================================================================================
"""
import torch

from ModelAdapted_BilinearAttention_FFT_RoPE_FINAL_v5_22 import BilinearHeadRoPE
from model_rope_commuting import CommutingBilinearHeadRoPE

INPUT_DIM, HEAD_DIM, SUB_HEADS, N_CONTENT = 256, 84, 2, 24       # head_dim nhu Model 2 (D=256, 3 head)
SHIFTS = (1, 7, 100)


def original_scores(head, x):
    """Diem truoc mask/softmax cua BilinearHeadRoPE - dung y cac buoc trong forward()."""
    B, N, _ = x.shape
    Q = head.q_proj(x).view(B, N, head.num_sub_heads, head.sub_head_dim).transpose(1, 2)
    K = head.k_proj(x).view(B, N, head.num_sub_heads, head.sub_head_dim).transpose(1, 2)
    Q, K = head.rope(Q, K)
    if head.use_low_rank:
        QU = torch.einsum('b h i d, h d r -> b h i r', Q, head.A_U)
        KV = torch.einsum('b h j d, h d r -> b h j r', K, head.A_V)
        scores = torch.einsum('b h i r, b h j r -> b h i j', QU, KV)
    else:
        QA = torch.einsum('b h i d, h d e -> b h i e', Q, head.A)
        scores = torch.einsum('b h i d, b h j d -> b h i j', QA, K)
    return scores / head.log_temperature.exp().view(1, head.num_sub_heads, 1, 1)


def shift_error(score_fn, seed=0):
    """{t: sai lech tuong doi lon nhat} giua diem cua doan c o dau chuoi va khi bi day lui t vi tri."""
    g = torch.Generator().manual_seed(seed)
    c = torch.randn(2, N_CONTENT, INPUT_DIM, generator=g, dtype=torch.float64)
    base = score_fn(c)
    out = {}
    for t in SHIFTS:
        prefix = torch.randn(2, t, INPUT_DIM, generator=g, dtype=torch.float64)
        shifted = score_fn(torch.cat([prefix, c], dim=1))[:, :, t:, t:]
        out[t] = float((shifted - base).abs().max() / base.abs().mean())
    return out


def _original(low_rank):
    torch.manual_seed(0)
    return BilinearHeadRoPE(INPUT_DIM, HEAD_DIM, SUB_HEADS, use_low_rank=low_rank).double().eval()


def _commuting():
    torch.manual_seed(0)
    head = CommutingBilinearHeadRoPE(INPUT_DIM, HEAD_DIM, SUB_HEADS).double().eval()
    with torch.no_grad():       # A khac xa I de phep thu co nghia
        head.phi.uniform_(-3.0, 3.0)
        head.log_rho.uniform_(-1.0, 1.0)
    return head


@torch.no_grad()
def test_original_low_rank_is_not_shift_invariant():
    err = shift_error(lambda x: original_scores(_original(True), x))
    assert min(err.values()) > 0.1, err        # sai lech cung co diem trung binh, khong phai sai so lam tron


@torch.no_grad()
def test_original_full_rank_is_not_shift_invariant():
    err = shift_error(lambda x: original_scores(_original(False), x))
    assert min(err.values()) > 0.1, err


@torch.no_grad()
def test_original_with_identity_A_is_shift_invariant():
    """Doi chung: dat A = I thi BilinearHeadRoPE tro lai RoPE chuan -> bat bien (cong thuc 26)."""
    head = _original(False)
    head.A.copy_(torch.eye(head.sub_head_dim, dtype=torch.float64).expand_as(head.A))
    err = shift_error(lambda x: original_scores(head, x))
    assert max(err.values()) < 1e-4, err      # bang cos/sin cua RoPE luu o float32


@torch.no_grad()
def test_commuting_is_shift_invariant():
    head = _commuting()
    err = shift_error(head.scores)
    assert max(err.values()) < 1e-4, err      # bang cos/sin cua RoPE luu o float32


@torch.no_grad()
def test_commuting_A_breaks_symmetry_of_tied_QK():
    """Q = K: voi A = I thi s_ij (khoang cach +d) = s_ji (khoang cach -d) sau khi doi dau vi tri -
    A co goc phi != 0 lam diem phu thuoc HUONG noi dung, tuc bilinear co tac dung that."""
    head = _commuting()
    x = torch.randn(1, N_CONTENT, INPUT_DIM, dtype=torch.float64, generator=torch.Generator().manual_seed(1))
    with_A = head.scores(x)
    head.phi.zero_()
    head.log_rho.zero_()
    without_A = head.scores(x)
    assert float((with_A - without_A).abs().max() / without_A.abs().mean()) > 0.1


if __name__ == '__main__':
    with torch.no_grad():
        rows = [
            ('Model 2: RoPE roi A = U V^T (hang thap)', shift_error(lambda x: original_scores(_original(True), x))),
            ('Model 2: RoPE roi A day du', shift_error(lambda x: original_scores(_original(False), x))),
            ('Lop sua: Q = K, A khoi 2x2 giao hoan', shift_error(_commuting().scores)),
        ]
    print("Sai lech tuong doi lon nhat cua diem attention khi doan token bi day lui t vi tri")
    print("(0 = chi phu thuoc vi tri tuong doi; ~1 = sai lech co bang chinh diem so)\n")
    print(f"{'':42s}" + ''.join(f"{'t = ' + str(t):>12s}" for t in SHIFTS))
    for name, err in rows:
        print(f"{name:42s}" + ''.join(f"{err[t]:12.2e}" for t in SHIFTS))
    tests = [v for k, v in sorted(globals().items()) if k.startswith('test_')]
    for t in tests:
        t()
    print(f"\n{len(tests)} phep thu deu dat.")

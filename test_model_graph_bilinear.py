#!/usr/bin/env python3
"""
test_model_graph_bilinear.py - unit tests for model_graph_bilinear / slice_graph_v9 / model_fixes_v9 / harness D268 flags.
CPU only, no data.  Run:  python -I test_model_graph_bilinear.py   (or pytest)
"""
import math
import os
import sys
import types

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import numpy as np
import torch

from model_graph_bilinear import (EDGE_KINDS, N_REL_BITS, FeatureSpec, DEFAULT_FEATURE_SPEC, GraphBiasedBilinearHead,
                                  GraphBilinearVulnModel, line_relation_matrix, token_relations)
from slice_graph_v9 import (parse_slice_graph, punct_line_split, control_depth, graph_features, build_item,
                            collate_graph)
import model_fixes_v9 as MF

D_IN, HD, SH = 32, 16, 2
BIT = {k: (1 + 2 * i, 2 + 2 * i) for i, k in enumerate(EDGE_KINDS)}       # (forward bit, reverse bit)


def head(**kw):
    torch.manual_seed(0)
    h = GraphBiasedBilinearHead(D_IN, HD, SH, dropout=0.0, max_seq_len=256, **kw).double().eval()
    with torch.no_grad():                                   # non-zero biases / phases so every term is exercised
        if h.use_graph:
            h.rel_bias.normal_(0, 1)
        if h.use_dir:
            h.dir_bias.normal_(0, 1)
        if h.use_dist:
            h.dist_bias.normal_(0, 1)
        h.phi.uniform_(-1, 1)
    return h


def rel_for(line_ids, n_lines, edges):
    R = torch.from_numpy(line_relation_matrix(n_lines, edges)).unsqueeze(0)
    return token_relations(torch.as_tensor(line_ids).view(1, -1), R)


def cfg(**kw):
    c = types.SimpleNamespace(vocab_size=64, embedding_dim=48, num_bilinear_heads=3, num_attn_sub_heads=2, num_layers=2,
                              max_length=64, dropout=0.0, fft_gate_init_bias=-2.0, rope_base=10000.0, rope_scaling=None,
                              special_tokens={'<pad>': 0}, aux_projection_dim=8, num_classes=10, num_aux_features=13,
                              anchor_token_id=29, end_token_id=30, selected_aux_names=[f'a{i}' for i in range(13)])
    gm, af = MF.v9_two_tier_maps()
    c.m2_two_tier_groups, c.m2_group_map, c.m2_aux_to_fine = len(MF.GROUPS_V9), gm, af
    for k, v in kw.items():
        setattr(c, k, v)
    return c


# ---------------------------------------------------------------------------------------------------------------- head
def test_shapes_and_masking():
    h = head(use_dist=True)
    x = torch.randn(2, 10, D_IN, dtype=torch.double)
    km = torch.ones(2, 10, dtype=torch.bool)
    km[1, 6:] = False
    li = torch.tensor([[1, 1, 2, 2, 3, 3, 4, 4, 0, 0], [1, 1, 2, 2, 3, 3, 0, 0, 0, 0]])
    R = torch.from_numpy(np.stack([line_relation_matrix(4, [(1, 2, 'data'), (2, 4, 'control')])] * 2))
    out, attn = h(x, km, token_relations(li, R))
    assert out.shape == (2, 10, HD) and attn.shape == (2, SH, 10, 10)
    assert torch.all(attn[1, :, :, 6:] == 0), 'padded keys must get zero attention'
    assert torch.allclose(attn.sum(-1), torch.ones_like(attn.sum(-1)))
    # appending padding must not change the real tokens (head level; FFT is N-dependent, see test_full_model_padding)
    x2 = torch.cat([x[1:, :6], torch.randn(1, 5, D_IN, dtype=torch.double)], 1)
    km2 = torch.tensor([[True] * 6 + [False] * 5])
    li2 = torch.cat([li[1:, :6], torch.zeros(1, 5, dtype=torch.long)], 1)
    o2, _ = h(x2, km2, token_relations(li2, R[1:]))
    o1, _ = h(x[1:, :6], km[1:, :6], token_relations(li[1:, :6], R[1:]))
    assert torch.allclose(o2[:, :6], o1, atol=1e-10)


def test_shift_invariance_with_graph_dir_dist():
    h = head(use_dist=True)
    g = torch.Generator().manual_seed(1)
    c = torch.randn(1, 12, D_IN, generator=g, dtype=torch.double)
    li = torch.tensor([1, 1, 1, 2, 2, 3, 3, 3, 4, 4, 5, 5])
    edges = [(1, 3, 'data'), (2, 5, 'control'), (3, 4, 'cfg'), (5, 1, 'call')]
    base = h.scores(c, rel_for(li, 5, edges))
    for t in (1, 7, 60):
        pre = torch.randn(1, t, D_IN, generator=g, dtype=torch.double)
        li_s = torch.cat([torch.zeros(t, dtype=torch.long), li])                 # prefix tokens: no line, no relation
        s = h.scores(torch.cat([pre, c], 1), rel_for(li_s, 5, edges))[:, :, t:, t:]
        err = float((s - base).abs().max() / base.abs().mean())
        assert err < 1e-9, (t, err)


def test_original_m2_head_is_not_shift_invariant():
    """Control: the same probe detects the M2 RoPE-before-bilinear flaw (so the test above is not vacuous)."""
    from test_rope_shift_invariance import shift_error, original_scores, _original
    assert max(shift_error(lambda x: original_scores(_original(True), x)).values()) > 1e-3


def test_directionality_edge_reversal():
    h = head(use_dir=False)                         # isolate the graph term
    x = torch.randn(1, 4, D_IN, dtype=torch.double)
    li = torch.tensor([1, 1, 2, 2])
    s_fwd = h.scores(x, rel_for(li, 2, [(1, 2, 'data')]))
    s_rev = h.scores(x, rel_for(li, 2, [(2, 1, 'data')]))
    assert (s_fwd[0, :, 0, 2] - s_rev[0, :, 0, 2]).abs().min() > 1e-6, 'reversing the edge must change s_ij'
    # with phi = 0 the content part is symmetric -> s_ij - s_ji is exactly b[fwd] - b[rev]
    with torch.no_grad():
        h.phi.zero_()
    s = h.scores(x, rel_for(li, 2, [(1, 2, 'data')]))
    f, r = BIT['data']
    assert torch.allclose(s[0, :, 0, 2] - s[0, :, 2, 0], h.rel_bias[f] - h.rel_bias[r], atol=1e-10)


def test_directionality_statement_swap():
    """Two statements A -> B (data edge). Swapping their order in the token sequence must change the A-B score."""
    h = head()
    g = torch.Generator().manual_seed(3)
    A, B = torch.randn(1, 3, D_IN, generator=g, dtype=torch.double), torch.randn(1, 3, D_IN, generator=g, dtype=torch.double)
    e = [(1, 2, 'data')]                                     # local line 1 = A, 2 = B, in both orders
    s_ab = h.scores(torch.cat([A, B], 1), rel_for(torch.tensor([1, 1, 1, 2, 2, 2]), 2, e))
    s_ba = h.scores(torch.cat([B, A], 1), rel_for(torch.tensor([2, 2, 2, 1, 1, 1]), 2, e))
    # score of A's first token (query) on B's first token (key) in both layouts
    d = (s_ab[0, :, 0, 3] - s_ba[0, :, 3, 0]).abs().min()
    assert d > 1e-6, float(d)
    # and with dir bias only (graph off, content symmetric) the swap still flips the sign term
    h2 = head(use_graph=False)
    with torch.no_grad():
        h2.phi.zero_()
    s_ab = h2.scores(torch.cat([A, B], 1))
    # tied Q=K, phi=0: content(A0->B0) == content(B0->A0), so the asymmetry is exactly the direction bias
    assert torch.allclose(s_ab[0, :, 0, 3] - s_ab[0, :, 3, 0], h2.dir_bias[:, 2] - h2.dir_bias[:, 0], atol=1e-10)


def test_multi_relation_is_sum():
    h = head(use_dir=False)
    x = torch.randn(1, 2, D_IN, dtype=torch.double)
    li = torch.tensor([1, 2])
    s0 = h.scores(x, rel_for(li, 2, []))
    s1 = h.scores(x, rel_for(li, 2, [(1, 2, 'data')]))
    s2 = h.scores(x, rel_for(li, 2, [(1, 2, 'control')]))
    s12 = h.scores(x, rel_for(li, 2, [(1, 2, 'data'), (1, 2, 'control')]))
    assert torch.allclose(s12 - s0, (s1 - s0) + (s2 - s0), atol=1e-10)
    assert torch.allclose((s12 - s0)[0, :, 0, 1], h.rel_bias[BIT['data'][0]] + h.rel_bias[BIT['control'][0]], atol=1e-10)


def test_self_mask_prevents_collapse():
    torch.manual_seed(0)
    h = GraphBiasedBilinearHead(D_IN, HD, SH, dropout=0.0, self_mode='mask').eval()
    hn = GraphBiasedBilinearHead(D_IN, HD, SH, dropout=0.0, self_mode='none').eval()
    hn.load_state_dict(h.state_dict())
    with torch.no_grad():
        for m in (h, hn):
            m.q_proj.weight.mul_(6)
    x = torch.nn.functional.layer_norm(torch.randn(1, 64, D_IN), (D_IN,))
    km = torch.ones(1, 64, dtype=torch.bool)
    diag = lambda a: float(a.diagonal(dim1=-2, dim2=-1).mean())
    assert diag(hn(x, km)[1]) > 0.5, 'control: tied Q=K without mask collapses onto self'
    assert diag(h(x, km)[1]) < 1e-3
    o, a = h(torch.randn(1, 1, D_IN), torch.ones(1, 1, dtype=torch.bool))  # single token: still defined
    assert torch.isfinite(o).all() and float(a.sum()) == SH      # one per sub-head


def test_gradcheck_head():
    torch.manual_seed(0)
    h = GraphBiasedBilinearHead(6, 4, 2, dropout=0.0, use_dist=True, self_mode='bias').double()
    x = torch.randn(1, 5, 6, dtype=torch.double, requires_grad=True)
    rel = rel_for(torch.tensor([1, 1, 2, 3, 3]), 3, [(1, 2, 'data'), (3, 2, 'call')])
    km = torch.ones(1, 5, dtype=torch.bool)
    assert torch.autograd.gradcheck(lambda z: h(z, km, rel)[0], (x,), eps=1e-6, atol=1e-5)
    h(x, km, rel)[0].sum().backward()
    for n in ('rel_bias', 'dir_bias', 'dist_bias', 'self_bias', 'phi', 'log_rho'):
        g = getattr(h, n).grad
        assert g is not None and torch.isfinite(g).all(), n
    used = {0, BIT['data'][0], BIT['data'][1], BIT['call'][0], BIT['call'][1]}
    assert all(h.rel_bias.grad[b].abs().sum() > 0 for b in used)
    assert all(h.rel_bias.grad[b].abs().sum() == 0 for b in set(range(N_REL_BITS)) - used)


# --------------------------------------------------------------------------------------------------------- full model
def _batch(c, n=3, N=20):
    torch.manual_seed(1)
    seq = torch.randint(5, c.vocab_size, (n, N))
    seq[:, 3], seq[:, 6] = 29, 30
    seq[1, 14:] = 0
    aux = torch.zeros(n, 13)
    aux[0, 1] = aux[1, 0] = aux[2, 8] = 1                           # IntegerUO / FunctionEntry / Reentrancy
    li = torch.clamp(torch.arange(N) // 3 + 1, max=6).repeat(n, 1) * (seq != 0)
    R = torch.from_numpy(np.stack([line_relation_matrix(6, [(1, 2, 'data'), (2, 5, 'control'), (4, 6, 'call')])] * n))
    return seq, aux, li, R


def test_full_model_two_tier_and_features():
    spec = FeatureSpec(**DEFAULT_FEATURE_SPEC)
    c = cfg(gb_feature_cards=spec.cardinalities())
    m = GraphBilinearVulnModel(c).eval()
    seq, aux, li, R = _batch(c)
    feats = torch.from_numpy(spec.encode([{'ast_mode': 'full_ast', 'n_data_edges': 3}] * 3))
    out = m(seq, aux, li, R, feats)
    f, g = m.two_tier_out
    assert out.shape == (3, 1) and f.shape == (3, 10) and g.shape == (3, 5)
    assert torch.allclose(out[0, 0], f[0, 0]) and torch.allclose(out[1, 0], f[1].max())       # own / any
    assert torch.allclose(out[2, 0], f[2, MF.CL10.index('Reentrancy')])
    out.sum().backward()
    assert m.features.col.grad is not None and m.layers[0].heads[0].rel_bias.grad.abs().sum() > 0
    for bad in (dict(counts=['sequence_length']), dict(categorical={'anchor_type': ['Reentrancy']}),
                dict(categorical={'slice_method': ['pdg', 'window']})):
        try:
            FeatureSpec(**bad)
            raise AssertionError(f'banned feature accepted: {bad}')
        except ValueError:
            pass
    assert 'anchor_type' not in spec.names and 'slice_method' not in spec.names


def test_full_model_padding_and_fft_caveat():
    """Without FFT, a padded batch gives the same logits as the row alone. With FFT the M2 SpectralFFTFusion is
    N-dependent (MODEL_ALGO A3/A4, pre-existing) -> only checked to stay finite; batch by length bucket in training."""
    for fft in (False, True):
        c = cfg(gb_use_fft=fft)
        m = GraphBilinearVulnModel(c).eval()
        seq, aux, li, R = _batch(c)
        full = m(seq, aux, li, R)
        alone = m(seq[1:2, :14], aux[1:2], li[1:2, :14], R[1:2])
        assert torch.isfinite(full).all()
        if not fft:
            assert torch.allclose(full[1], alone[0], atol=1e-5), (full[1], alone[0])


def test_marker_pool():
    m = GraphBilinearVulnModel(cfg(gb_pool='marker')).eval()
    seq = torch.tensor([[5, 6, 29, 7, 8, 30, 9, 10]])
    mk = m.marker_mask(seq, seq != 0)
    assert mk.tolist() == [[False, False, True, True, True, True, False, False]]
    seq2 = torch.tensor([[5, 6, 7, 0]])
    assert m.marker_mask(seq2, seq2 != 0).tolist() == [[True, True, True, False]]


# ------------------------------------------------------------------------------------------------------- data / stub
def test_parser_and_items():
    rec = {'line_order': [10, 11, 13, 20], 'edges': [[10, 13, 'data'], [11, 20, 'control'], [13, 20, 'control'],
                                                     [10, 99, 'data'], [11, 13, 'weird']]}
    g = parse_slice_graph(rec)
    assert g.n_lines == 4 and not g.stub and g.dropped == 2
    assert g.edges == [(1, 3, 'data'), (2, 4, 'control'), (3, 4, 'control')]
    assert control_depth(4, g.edges) == 1 and control_depth(3, [(1, 2, "control"), (2, 3, "control")]) == 2
    st = parse_slice_graph(None, [5, 3, 4])
    assert st.stub and st.line_order == [3, 4, 5] and st.edges == [(1, 2, 'cfg'), (2, 3, 'cfg')]
    ids = np.array([2, 40, 41, 4531, 42, 4528, 43, 44, 4529, 3])
    assert punct_line_split(ids, 3).tolist() == [0, 1, 1, 1, 2, 2, 3, 3, 3, 0]
    assert punct_line_split(ids, 2).tolist() == [0, 1, 1, 1, 2, 2, 2, 2, 2, 0]
    R = line_relation_matrix(4, g.edges)
    f, r = BIT['data']
    assert R[1, 3] == (1 << f) and R[3, 1] == (1 << r) and R[2, 2] == 1 and R[0].sum() == 0
    it1 = build_item(ids, g, 8, 29)
    it2 = build_item(ids[:5], st, 8, 29)
    seq, li, rel = collate_graph([it1, it2], 8)
    assert seq.shape == (2, 8) and li.shape == (2, 8) and rel.shape == (2, 5, 5)
    T = token_relations(li, rel)
    for b in range(2):
        for i in range(8):
            for j in range(8):
                assert T[b, i, j] == rel[b, li[b, i], li[b, j]]
    ft = graph_features(g, 1)
    assert ft['n_control_edges'] == 2 and ft['ast_mode'] == 'full_ast'
    assert not {'sequence_length', 'anchor_type', 'slice_method'} & set(ft)


def test_token_lines_field():
    from slice_graph_v9 import token_line_ids
    g = parse_slice_graph({'line_order': [7, 9], 'edges': []})
    assert token_line_ids(np.arange(4), g, [7, 7, 9, 1]).tolist() == [1, 1, 2, 0]


# ------------------------------------------------------------------------------------------------------------ fixes
def test_lstm_adapter():
    c = cfg()
    m = MF.LSTMAdapterV9(c).eval()
    seq, aux, _, _ = _batch(c)
    out = m(seq, aux)
    assert out.shape == (3, 1) and m.two_tier_out[0].shape == (3, 10) and m.two_tier_out[1].shape == (3, 5)
    assert float(m.m.embedding.token_embedding.weight[0].abs().sum()) == 0
    H = m.m.lstm.bias_ih_l0.shape[0] // 4
    assert torch.all(m.m.lstm.bias_ih_l0[H:2 * H] == 1)
    assert not m.m.mc.use_aux, 'D278: M1 default has no aux input'
    for names in (['anchor_onehot'], ['sliced_code_length'], ['anchor:Reentrancy']):
        try:
            MF.LSTMAdapterV9(c, aux_names=names, aux_mode='struct')
            raise AssertionError(f'banned aux accepted: {names}')
        except ValueError:
            pass
    ms = MF.LSTMAdapterV9(c, aux_mode='struct').eval()
    st = torch.from_numpy(MF.struct_vector([{'n_data_edges': 3, 'ast_mode': 'full_ast'}] * 3))
    assert ms(seq, aux, st).shape == (3, 1)


def _routing_only(m, seq, aux, **kw):
    """Fine/group logits must not depend on the anchor one-hot; only the returned scalar is routed by it."""
    perm = aux[torch.tensor([2, 0, 1])]
    with torch.no_grad():
        m(seq, aux, **kw)
        f1, g1 = [t.clone() for t in m.two_tier_out]
        m(seq, perm, **kw)
        f2, g2 = m.two_tier_out
    return torch.allclose(f1, f2, atol=1e-6) and torch.allclose(g1, g2, atol=1e-6)


def test_d278_anchor_type_is_not_an_input():
    c = cfg()
    seq, aux, li, R = _batch(c)
    torch.manual_seed(0)
    assert _routing_only(GraphBilinearVulnModel(c).eval(), seq, aux, line_ids=li, line_rel=R)
    assert _routing_only(MF.LSTMAdapterV9(c).eval(), seq, aux)
    assert _routing_only(MF.agba_fixed(c).eval(), seq, aux)
    assert _routing_only(MF.build_m2_commuting(c).eval(), seq, aux)
    # the pre-registered '+anchor_type' ablation arm does use it
    assert not _routing_only(GraphBilinearVulnModel(cfg(gb_anchor_input=True)).eval(), seq, aux, line_ids=li, line_rel=R)
    assert not _routing_only(MF.agba_fixed(c, anchor_input=True).eval(), seq, aux)
    # routing: analyzer rows score their own class, FunctionEntry rows the max
    m = GraphBilinearVulnModel(c).eval()
    out = m(seq, aux, li, R)
    f = m.two_tier_out[0]
    assert torch.allclose(out[1, 0], f[1].max()) and torch.allclose(out[0, 0], f[0, MF.CL10.index('IntegerOU')])


def test_mask_token_ids():
    seq, aux, li, R = _batch(cfg())
    seq[:, 8] = 7
    m = GraphBilinearVulnModel(cfg(gb_mask_token_ids=[7])).eval()
    seq_u = seq.clone()
    seq_u[:, 8] = 1                                       # <unk>
    with torch.no_grad():
        assert torch.allclose(m(seq, aux, li, R), m(seq_u, aux, li, R), atol=1e-6)


def test_agba_fixed_scale():
    c = cfg(num_classes=10)
    m = MF.agba_fixed(c).eval()
    rms_tok = m.token_embedding.weight[1:].pow(2).mean().sqrt()
    rms_dst = m.anchor_dist_embedding.weight.pow(2).mean().sqrt()
    assert 0.5 < float(rms_tok / rms_dst) < 2.0
    seq, aux, _, _ = _batch(c)
    assert m(seq, aux).shape == (3, 1) and m.two_tier_out[1].shape == (3, 5)


def test_m2_commuting_shift_invariant_and_masked():
    import test_rope_shift_invariance as T
    c = cfg(num_classes=1, m2_two_tier_groups=0)
    m = MF.build_m2_commuting(c).double().eval()
    h = m.inner.layers[0].heads[0]
    assert isinstance(h, MF.SelfMaskedCommutingHead)
    g = torch.Generator().manual_seed(0)
    x = torch.randn(1, 10, c.embedding_dim, generator=g, dtype=torch.double)
    base = h.scores(x)
    s = h.scores(torch.cat([torch.randn(1, 5, c.embedding_dim, generator=g, dtype=torch.double), x], 1))[:, :, 5:, 5:]
    assert float((s - base).abs().max() / base.abs().mean()) < 1e-6     # RoPE cache is built in fp32
    _, a = h(x, torch.ones(1, 1, 1, 10))
    assert float(a.diagonal(dim1=-2, dim2=-1).max()) < 1e-3
    seq, aux, _, _ = _batch(c)
    assert m.float()(seq, aux).shape == (3, 1)


# ---------------------------------------------------------------------------------------------------------- harness
def test_harness_flags():
    import train_model2_v6 as H
    c = cfg(num_classes=10)
    m = MF.agba_fixed(c)
    ps = H.head_params(m, ('aux_processor', 'gate', 'classifier', 'group_head'))
    assert m.group_head.weight.requires_grad and any(p is m.group_head.weight for p in ps)
    H.head_params(m)
    assert not m.group_head.weight.requires_grad, 'default must stay the original behaviour'
    # masked per-column AP: perfect column + unknown column ignored
    class Fake(torch.nn.Module):
        def forward(self, s, a):
            self.two_tier_out = (s[:, :2].float(), s[:, 2:].float())
            return s[:, :1].float()
    X = np.array([[5, -5, 0], [-5, 5, 0], [5, 0, 0], [-5, 0, 0]], np.int64)
    T = np.array([[1, 0, 0], [0, 1, 0], [1, 0, 0], [0, 0, 0]], np.float32)
    M = np.array([[1, 1, 0], [1, 1, 0], [1, 0, 0], [1, 0, 0]], np.float32)
    ap = H.two_tier_val_ap(Fake(), X, np.zeros((4, 1), np.float32), np.arange(4), (T, M, None), torch.device('cpu'), 2)
    assert abs(ap - 1.0) < 1e-9, ap


if __name__ == '__main__':
    fails = 0
    for name, fn in sorted((k, v) for k, v in globals().items() if k.startswith('test_') and callable(v)):
        try:
            fn()
            print(f'[OK ] {name}')
        except Exception as e:                      # noqa: BLE001
            fails += 1
            print(f'[FAIL] {name}: {type(e).__name__}: {e}')
    print(f'== {fails} failed')
    sys.exit(1 if fails else 0)

"""score_ext_cview.py - C-view arm on the external manifest (PREREG_P1_EXT.md Addendum 3). Builds the contract view of every manifest contract
with build_cview.view() from the external slices already produced by the training pipeline (u1/ext_eval_p1/slices.jsonl.gz: compile-fix replay,
analyzer v9 flags + FN_ENTRY + decl windows, FIX_V3=1 FIX_V4=1), truncates with the trainer's rule, scores with a C-view checkpoint.
The manifest already excludes GATE98 t2 (sealed DHL-2025).
Per contract: set, id, path, n_tokens, truncated, score (raw logits per head), score_dedup (view rebuilt without units whose function is in the
dedup list), fail flags. No-AST contracts are kept (score None)."""
import os, sys, json, gzip, hashlib, argparse, collections, types, numpy as np
D = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset'; os.chdir(D); sys.path.insert(0, D); sys.path.insert(0, D + '/u1/cview_v1')
import v11_repro as V, torch, torch.nn as nn
from build_cview_v2 import work as build_view   # v2: structure-preserving .sol view, solc-checked, no inline markers
from model_graph_bilinear import GraphBilinearVulnModel
EV = '/home/deployer/paper_backups/submit_paper2/evidence/p1_ext_eval_2026-12-07'
ap = argparse.ArgumentParser(); ap.add_argument('--ckpt', required=True); ap.add_argument('--subset', choices=['indep72', 'rest', 'all'], default='indep72')
ap.add_argument('--dedup', default='dedup_vs_train.tsv'); ap.add_argument('--dedup-pass', action='store_true'); ap.add_argument('--out', required=True); a = ap.parse_args()
ck = torch.load(a.ckpt, map_location='cpu', weights_only=False); HEADS = ck['heads']; ML = ck['args']['maxlen']
M = json.load(open(EV + '/manifest.json')); I72 = lambda m: m['set'] == 'INDEP86' and '/indep72_2026-12-05/contracts/' in m['path']
if a.subset == 'indep72': M = [m for m in M if I72(m)]
elif a.subset == 'rest': M = [m for m in M if not I72(m)]
def truncate(ids, atok=None):
    """keep everything if it fits; else keep the tokens nearest to the anchor positions (atok = token index of each anchor line start in ids;
    v1 data: marker id 29), in original order; no anchors -> head."""
    if len(ids) <= ML: return ids
    body = ids[1:-1]; B = ML - 2
    anc = [p - 1 for p in (atok or []) if 1 <= p <= len(body)] or [i for i, t in enumerate(body) if t == 29]
    if not anc: return [ids[0]] + body[:B] + [ids[-1]]
    d = np.full(len(body), 10 ** 9)
    for p in anc: d = np.minimum(d, np.abs(np.arange(len(body)) - p))
    keep = sorted(np.argsort(d, kind='stable')[:B]); return [ids[0]] + [body[i] for i in keep] + [ids[-1]]
cfg = types.SimpleNamespace(vocab_size=4566, embedding_dim=256, num_bilinear_heads=3, num_attn_sub_heads=2, num_layers=4, max_length=ML,
    dropout=0.2, fft_gate_init_bias=-2.0, rope_base=10000.0, rope_scaling=None, special_tokens={'<pad>': 0, '<unk>': 1, '<sos>': 2, '<eos>': 3, '<mask>': 4},
    aux_projection_dim=0, num_classes=10, num_aux_features=2, anchor_token_id=29, end_token_id=30, selected_aux_names=['a0', 'a1'], gb_anchor_input=False,
    m2_two_tier_groups=0, gb_use_fft=False, gb_sdpa=True, gb_mask_token_ids=[4547, 4548, 4549, 4550, 4551, 4552, 4553], gb_pool='mean+marker')
class Mo(nn.Module):
    def __init__(s): super().__init__(); s.base = GraphBilinearVulnModel(cfg); s.head = nn.Linear(256, len(HEADS))
m = Mo(); print(m.load_state_dict(ck['state_dict'], strict=True)); m.eval(); dev = 'cuda' if torch.cuda.is_available() else 'cpu'; m.to(dev)
@torch.no_grad()
def score(text, atok=None):
    ids = V.encode(text); x = torch.tensor([truncate(ids, atok)], device=dev); h, km = m.base.encode(x)
    return len(ids), len(ids) > ML, dict(zip(HEADS, [float(v) for v in m.head(m.base.readout(h, x, km))[0].cpu()]))
R = collections.defaultdict(dict)
for l in gzip.open('u1/ext_eval_p1/slices.jsonl.gz', 'rt'): r = json.loads(l); R[r['sha']][r['mode']] = r['res']
DED = collections.defaultdict(set)
for l in list(open(EV + '/' + a.dedup))[1:]:
    s, i, fn = l.rstrip('\n').split('\t')[:3]; DED[(s, i)].add(fn)
def blank_functions(text, names):
    """dedup variant (PREREG_P1_EXT, 2026-12-08): blank (spaces, newlines kept) the whole definition of every function named in `names`."""
    out, n = list(text), 0
    for nm in names:
        for m in __import__('re').finditer(r'\bfunction\s+' + __import__('re').escape(nm) + r'\s*\(', text):
            j = text.find('{', m.end()); k = text.find(';', m.end())
            if j < 0 or (0 <= k < j):
                continue
            depth, e = 1, j + 1
            while e < len(text) and depth:
                depth += {'{': 1, '}': -1}.get(text[e], 0); e += 1
            for q in range(m.start(), e):
                if out[q] != '\n': out[q] = ' '
            n += 1
    return ''.join(out), n


def units(res):
    an, fe = res.get('analyzer') or {}, res.get('fn_entry') or {}; U = []
    for x in an.get('slices') or []: U.append(dict(anchor_mode='analyzer', fn=x['fn'], slice_text=x['text'], slice_lines=x['lines'], anchor_line=x['line']))
    for x in fe.get('slices') or []: U.append(dict(anchor_mode='fn_entry', fn=x['fn'], slice_text=x['text'], slice_lines=x['lines'], anchor_line=x['line']))
    for x in fe.get('decl') or []: U.append(dict(anchor_mode='decl', fn=None, slice_text=x['text'], slice_lines=x['lines'], anchor_line=x['line']))
    return U
with open(EV + '/' + a.out, 'w') as fo:
    for mm in M:
        h = hashlib.sha1(mm['path'].encode()).hexdigest(); res = R.get(h, {}); U = units(res)
        row = dict(set=mm['set'], id=mm['id'], path=mm['path'], n_units=len(U), fail_analyzer=(res.get('analyzer') or {}).get('fail'),
                   fail_fn_entry=(res.get('fn_entry') or {}).get('fail'), missing=len(res) < 2)
        if U:
            txt = open(mm['path'], encoding='utf-8', errors='surrogateescape').read()
            if a.dedup_pass:
                dn = DED[(mm['set'], mm['id'])]
                txt, nb = blank_functions(txt, dn); U = [u for u in U if u['fn'] is None or u['fn'] not in dn]
                row['dedup_functions_blanked'] = nb
            _, t, st, av, _n, _at = build_view((mm['id'], txt, U)); row['n_tokens'], row['truncated'], row['score'] = score(t, _at); row['view_stats'] = st; row['anchor_lines'] = av
            Ud = [u for u in U if u['fn'] is None or u['fn'] not in DED[(mm['set'], mm['id'])]]
            row['n_units_dedup'] = len(Ud); _bd = build_view((mm['id'], txt, Ud)) if Ud else None; row['score_dedup'] = score(_bd[1], _bd[5])[2] if Ud else None
        else: row.update(n_tokens=0, truncated=False, score=None, score_dedup=None)
        fo.write(json.dumps(row) + '\n')
print('done', len(M), 'ckpt', a.ckpt, hashlib.sha256(open(a.ckpt, 'rb').read()).hexdigest()[:16])

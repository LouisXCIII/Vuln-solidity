"""build_cview_v2.py - contract view v2 (2026-12-07, user: "nó mất cấu trúc của sol rồi, cặp <VULN_START> <VULN_END> có cần thiết không").
Output per contract = a Solidity file: comments removed, blank lines removed, whole AST nodes removed by solc src span (unused view/pure/constant
functions without an analyzer anchor; unused libraries/interfaces), everything else verbatim (pragma, imports, indentation). The sliced file is
checked with solc (build_cview.view_checked: full -> functions only -> nothing removed). No inline markers: analyzer anchor lines are stored
separately (anchor_lines = 1-based lines of the sliced file). Files without any AST are kept as the cleaned file (view_mode 'no_ast').
Labels as in build_cview.py v1. Outputs u1/cview_v1/{trainset,u1}_cview_v2.jsonl.gz + STATS_v2.json."""
import os, sys, json, gzip, collections, multiprocessing as mp
D = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset'; os.chdir(D); sys.path.insert(0, D); sys.path.insert(0, D + '/u1/cview_v1')
os.environ.setdefault('SOLC_BIN_DIR', '/home/deployer/Desktop/projectAI/tools/solc_env/solc_bin')
import v11_repro as V
from build_cview import view_checked, CL
OUT = 'u1/cview_v1'
def cleaned(text, units):
    code = V.blank_comments_keep_bytes(text); L = code.split('\n')
    anc = {int(u['anchor_line']) for u in units if u['anchor_mode'] == 'analyzer' and u.get('anchor_line')}; out, av = [], []
    for i, x in enumerate(L, 1):
        if not x.strip(): continue
        out.append(x.rstrip())
        if i in anc: av.append(len(out))
    return '\n'.join(out) + '\n', dict(view_mode='no_ast', n_lines_file=len(L), n_lines_view=len(out), n_anchor_lines=len(av)), av
def work(item):
    key, text, units = item
    try:
        r = view_checked(text, units)
        if r is None: t, st, av = cleaned(text, units)
        else: t, st, av = r[0], r[1], r[2]
    except Exception as e:
        t, st, av = cleaned(text, units); st['view_mode'] = 'error'; st['err'] = repr(e)[:100]
    Ls = t.split('\n'); atok = [len(V.encode('\n'.join(Ls[:a_ - 1]))) - 1 for a_ in av]   # token index where each anchor line starts (<sos> = 0)
    return key, t, st, av, len(V.encode(t)), atok
def slim(us): return [dict(anchor_mode=u['anchor_mode'], anchor_line=u.get('anchor_line'), slice_text=u['slice_text'], slice_lines=u['slice_lines']) for u in us]
if __name__ == '__main__':
    X = set()
    for p in ('pick_by_class/formal_check_v1/trainset_MUST_EXCLUDE_v1.tsv', 'pick_by_class/exclusions_v1_1.tsv',
              'pick_by_class/expand_v1/exclusions_evalfamily_v1.tsv', 'pick_by_class/expand_v1/exclusions_tokid_v1.tsv'):
        X |= {l.split('\t')[0] for l in open(p) if l.strip()}
    T = {}
    for l in gzip.open('pick_by_class/slices_v1/_work/files.jsonl.gz', 'rt'): r = json.loads(l); T[r['sha']] = r['text']
    F = collections.defaultdict(list)
    for l in gzip.open('pick_by_class/expand_v1/slices/units.jsonl.gz', 'rt'): u = json.loads(l); F[u['file_sha']].append(u)
    META, items = {}, []
    for f, us in F.items():
        if f not in T: continue
        pos, neg, hard = set(), set(), False
        for u in us:
            for lb in u.get('labels') or []:
                if lb['row_id'] in X: continue
                c = 'UnusedReturn' if lb.get('cls') == 'UncheckedCall' else lb.get('cls')
                if lb.get('label') == 'POS': pos.add(c)
                elif c == 'OtherLogic' or lb.get('role') == 'hardneg_otherlogic': hard = True
                else: neg.add(c)
        if not pos and not neg and not hard: continue
        y = {c: 1 if c in pos else (0 if (c in neg or (hard and not pos)) else None) for c in CL}; y['ANY'] = 1 if pos else 0
        u0 = us[0]; META['ts:' + f] = dict(file_sha=f, group=u0.get('group'), family=u0.get('family'), source=u0.get('source'), ge08=u0.get('ge08'), y=y)
        items.append(('ts:' + f, T[f], slim(us)))
    PU = collections.defaultdict(list)
    for l in gzip.open('u1/slice_pairs_v2/slices.jsonl.gz', 'rt'): u = json.loads(l); PU[(u['pair_key'], u['side'])].append(u)
    for i, l in enumerate(gzip.open('u1/pairs_v3/pair_contract_v3.jsonl.gz', 'rt')):
        r = json.loads(l)
        if r['split'] not in ('train', 'val'): continue
        k = '%s#%d' % (r['file_pair_id'], i)
        for side, txt in (('before', r['before_file']), ('after', r['after_file'])):
            us = PU.get((k, side))
            if us: META['u1:%s|%s' % (k, side)] = dict(pair_key=k, side=side, split=r['split'], family=r['family'], y={'ANY': 1 if side == 'before' else 0}); items.append(('u1:%s|%s' % (k, side), txt, slim(us)))
    print('contracts', len(items), flush=True); S = collections.Counter(); n = 0
    with mp.Pool(6) as pool, gzip.open(OUT + '/trainset_cview_v2.jsonl.gz', 'wt') as ft, gzip.open(OUT + '/u1_cview_v2.jsonl.gz', 'wt') as fu:
        for key, t, st, av, ntok, atok in pool.imap_unordered(work, items, chunksize=4):
            rec = dict(META[key], n_tokens=ntok, anchor_lines=av, anchor_tok=atok, stats=st, text=t)
            (ft if key.startswith('ts:') else fu).write(json.dumps(rec) + '\n'); S[('ts' if key.startswith('ts:') else 'u1') + ':' + st.get('view_mode', '?')] += 1; n += 1
            if n % 500 == 0: print(n, dict(S), flush=True)
    json.dump(dict(S), open(OUT + '/STATS_v2.json', 'w'), indent=1); print('done', dict(S))

"""build_cview.py - contract view (C-view), the user's design: input = whole .sol, output = the same contract kept in original line order with
code unrelated to vulnerabilities removed, then tokenized as ONE sequence per contract.
Kept lines = union of the pipeline's own slices for that file (FIX_V3=1, FIX_V4=1 builds):
  analyzer-anchor PDG slices  +  declaration windows  +  FN_ENTRY PDG slices of every function that is not view/pure/constant,
  plus brace-only lines (structure). Comments blanked (line numbers kept). Each analyzer anchor line is wrapped <VULN_START> ... <VULN_END>.
Labels (contract level, partial): class c = 1 if the file has a POS row of c; 0 if it has a negative row of c or only hard negatives; else masked.
U1 pairs (pair_contract_v3, train/val only, primary file): ANY = 1 for before, 0 for after.
Outputs u1/cview_v1/{trainset,u1}_cview.jsonl.gz + STATS.json."""
import os, sys, re, json, gzip, collections
D = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset'; os.chdir(D); sys.path.insert(0, D)
import v11_repro as V
VP = re.compile(r'\b(view|pure|constant)\b'); BR = re.compile(r'^[\s\}\)\;]*\}[\s\}\)\;]*$')
OUT = 'u1/cview_v1'; CL = ['IntegerOU', 'Timestamp', 'TOD', 'UnusedReturn', 'DoS', 'AccessControl', 'Reentrancy', 'DoSGas', 'CallToUnknown']
def lines_of(u):
    sl = u['slice_lines']; return [int(x) for x in (sl if isinstance(sl, list) else json.loads(sl or '[]'))]
def view(text, units):
    code = V.blank_comments_keep_bytes(text); L = code.split('\n'); keep = set(); anc = set(); st = collections.Counter()
    for u in units:
        m = u['anchor_mode']
        if m == 'fn_entry' and VP.search(u['slice_text'].split('{')[0]): st['fn_view_dropped'] += 1; continue
        ls = lines_of(u); keep.update(ls); st[m] += 1
        if m == 'analyzer' and u.get('anchor_line'): anc.add(int(u['anchor_line']))
    if keep: keep |= {i for i in range(min(keep), max(keep) + 1) if BR.match(L[i - 1] if i <= len(L) else '')}
    out = []
    for i in sorted(j for j in keep if 1 <= j <= len(L)):
        s = L[i - 1].strip()
        if not s: continue
        out.append('<VULN_START> %s <VULN_END>' % s if i in anc else s)
    t = '\n'.join(out); return t, dict(st, n_lines_file=len(L), n_lines_view=len(out), n_anchor_lines=len(anc & keep))
if __name__ == '__main__':
    X = set()
    for p in ('pick_by_class/formal_check_v1/trainset_MUST_EXCLUDE_v1.tsv', 'pick_by_class/exclusions_v1_1.tsv',
              'pick_by_class/expand_v1/exclusions_evalfamily_v1.tsv', 'pick_by_class/expand_v1/exclusions_tokid_v1.tsv'):
        X |= {l.split('\t')[0] for l in open(p) if l.strip()}
    T = {}
    for l in gzip.open('pick_by_class/slices_v1/_work/files.jsonl.gz', 'rt'): r = json.loads(l); T[r['sha']] = r['text']
    F = collections.defaultdict(list)
    for l in gzip.open('pick_by_class/expand_v1/slices/units.jsonl.gz', 'rt'): u = json.loads(l); F[u['file_sha']].append(u)
    S = collections.Counter(); n_tok = []
    with gzip.open(OUT + '/trainset_cview.jsonl.gz', 'wt') as fo:
        for f, us in F.items():
            if f not in T: S['no_text'] += 1; continue
            pos, neg, hard = set(), set(), False
            for u in us:
                for lb in u.get('labels') or []:
                    if lb['row_id'] in X: continue
                    c = 'UnusedReturn' if lb.get('cls') == 'UncheckedCall' else lb.get('cls')
                    if lb.get('label') == 'POS': pos.add(c)
                    elif c == 'OtherLogic' or lb.get('role') == 'hardneg_otherlogic': hard = True
                    else: neg.add(c)
            if not pos and not neg and not hard: S['no_label'] += 1; continue
            y = {c: 1 if c in pos else (0 if (c in neg or (hard and not pos)) else None) for c in CL}
            y['ANY'] = 1 if pos else (0 if hard or neg else None)
            if hard and pos: S['file_pos_and_hardneg'] += 1
            t, st = view(T[f], us); ids = V.encode(t); n_tok.append(len(ids)); S['files'] += 1
            u0 = us[0]
            fo.write(json.dumps(dict(file_sha=f, group=u0.get('group'), family=u0.get('family'), source=u0.get('source'), ge08=u0.get('ge08'),
                                     y=y, n_tokens=len(ids), stats=st, text=t)) + '\n')
    # U1 pairs: primary file, train/val only (pair_key = file_pair_id#global row index, as in slice_pairs_v2)
    PU = collections.defaultdict(list)
    for l in gzip.open('u1/slice_pairs_v2/slices.jsonl.gz', 'rt'): u = json.loads(l); PU[(u['pair_key'], u['side'])].append(u)
    seen = collections.Counter(); n_u1 = 0
    with gzip.open(OUT + '/u1_cview.jsonl.gz', 'wt') as fo:
        for i, l in enumerate(gzip.open('u1/pairs_v3/pair_contract_v3.jsonl.gz', 'rt')):   # pair_key = file_pair_id#<global row index>
            r = json.loads(l)
            if r['split'] not in ('train', 'val'): continue
            k = '%s#%d' % (r['file_pair_id'], i)
            for side, txt in (('before', r['before_file']), ('after', r['after_file'])):
                us = PU.get((k, side))
                if not us: S['u1_no_units'] += 1; continue
                t, st = view(txt, us); ids = V.encode(t); n_u1 += 1
                fo.write(json.dumps(dict(pair_key=k, side=side, split=r['split'], family=r['family'], y={'ANY': 1 if side == 'before' else 0},
                                         n_tokens=len(ids), stats=st, text=t)) + '\n')
    import numpy as np
    a = np.array(n_tok); S.update({'u1_contracts': n_u1})
    S = dict(S, tok_p50=int(np.median(a)), tok_p90=int(np.percentile(a, 90)), le1024=float(np.mean(a <= 1024)), le2048=float(np.mean(a <= 2048)), le4096=float(np.mean(a <= 4096)))
    json.dump(S, open(OUT + '/STATS.json', 'w'), indent=1); print(S)

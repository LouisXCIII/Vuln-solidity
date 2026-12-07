"""Independent check 2 (fresh code, fresh tokenisation, no cache): how many TRAIN pairs become indistinguishable
(before == after) under v9 ids (A), v10 ids+role+nameclass (D) and raw tokens (RAW), with two region definitions
different from the study's: (1) whole file, (2) changed hunk lines only (no function expansion)."""
import sys, os, gzip, json, difflib
from multiprocessing import Pool
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

def streams(enc, text_lines, lo, hi):
    if hi < lo: return dict(A=[], D=[], RAW=[])
    ids, roles, names, _ = enc.encode_text_span(lo, hi)
    text = '\n'.join(text_lines[lo - 1:hi])
    v9 = enc._canon.encode_tokens(list(enc._canon.tokenize(text)), add_special_tokens=False)
    raw = list(enc._raw.tokenize(text))
    return dict(A=v9, D=list(zip(ids, roles, names)), RAW=raw)

def work(line):
    import tokenizer_v10_1 as V
    r = json.loads(line)
    if r.get('split') != 'train': return None
    LB, LA = r['before_file'].split('\n'), r['after_file'].split('\n')
    eb, ea = V.V10Encoder(r['before_file']), V.V10Encoder(r['after_file'])
    fb, fa = streams(eb, LB, 1, len(LB)), streams(ea, LA, 1, len(LA))
    whole = {k: fb[k] == fa[k] for k in fb}
    hunk = dict(A=True, D=True, RAW=True); nh = 0
    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(a=LB, b=LA, autojunk=False).get_opcodes():
        if tag == 'equal': continue
        nh += 1; hb, ha = streams(eb, LB, i1 + 1, i2), streams(ea, LA, j1 + 1, j2)
        for k in hunk: hunk[k] = hunk[k] and hb[k] == ha[k]
    return r['file_pair_id'], whole, hunk, nh

if __name__ == '__main__':
    seen, lines = set(), []
    for l in gzip.open(sys.argv[1], 'rt'):
        if '"split": "train"' not in l: continue
        fid = json.loads(l)['file_pair_id']
        if fid in seen: continue
        seen.add(fid); lines.append(l)
    with Pool(2) as p: res = [x for x in p.imap(work, lines, chunksize=4) if x]
    out = dict(pairs=len(res))
    for k in ('A', 'D', 'RAW'):
        out['whole_file_identical_' + k] = sum(w[k] for _, w, _, _ in res)
        out['all_hunks_identical_' + k] = sum(h[k] for _, _, h, nh in res if nh)
    out['A_erased_but_D_not_hunk'] = sum(1 for _, _, h, nh in res if nh and h['A'] and not h['D'])
    out['D_erased_but_A_not_hunk'] = sum(1 for _, _, h, nh in res if nh and h['D'] and not h['A'])
    print(json.dumps(out, indent=1)); json.dump(out, open('verify_erasure.json', 'w'), indent=1)

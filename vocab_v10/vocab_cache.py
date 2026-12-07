"""Cache per-token streams for the vocab study (TRAIN rows of pair_contract_v3 only; other splits skipped from the raw line).
Each token = (v9_id, v10_id, role, nameclass, raw) where raw is the token with identifier canonicalisation OFF.
Per train pair we store:
  regions : list of (before_tokens, after_tokens) for each changed region (enclosing function, else hunk lines)
  fns     : list of (name, is_changed, tokens) for every function/modifier/constructor of the BEFORE file (<= 80 per file)
  head    : tokens of the first 400 lines of the BEFORE file (family-leak probe)
Usage: python3 -I vocab_cache.py PAIR_CONTRACT_V3.jsonl.gz OUT.pkl [workers]"""
import sys, os, gzip, json, re, difflib, pickle
from multiprocessing import Pool
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

FN_NAME = re.compile(r'^\s*(?:function\s+([A-Za-z_$][\w$]*)|(constructor)|(receive)|(fallback)|modifier\s+([A-Za-z_$][\w$]*))')

def toks(enc, lo, hi, lines):
    ids, roles, names, t10 = enc.encode_text_span(lo, hi)
    text = '\n'.join(lines[lo - 1:hi])
    v9 = enc._canon.encode_tokens(list(enc._canon.tokenize(text)), add_special_tokens=False)
    raw = list(enc._raw.tokenize(text))
    assert len(v9) == len(ids) == len(raw)
    return list(zip(v9, ids, roles, names, raw))

def region_span(fn_spans, lo, hi):
    for s, e in fn_spans:
        if s <= lo and hi <= e: return s, e
    return lo, hi

def work(line):
    import tokenizer_v10_1 as V
    from windows_copy import functions
    r = json.loads(line)
    if r.get('split') != 'train' or not r.get('usable', True): return None
    LB, LA = r['before_file'].split('\n'), r['after_file'].split('\n')
    try:
        eb, ea = V.V10Encoder(r['before_file']), V.V10Encoder(r['after_file'])
    except Exception:
        return None
    fB, fA = functions(r['before_file']), functions(r['after_file'])
    regions, seen = [], set()
    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(a=LB, b=LA, autojunk=False).get_opcodes():
        if tag == 'equal': continue
        sb = region_span(fB, i1 + 1, max(i2, i1 + 1)); sa = region_span(fA, j1 + 1, max(j2, j1 + 1))
        sb = (sb[0], min(sb[1], len(LB))); sa = (sa[0], min(sa[1], len(LA)))
        if (sb, sa) in seen: continue
        seen.add((sb, sa))
        try:
            regions.append((toks(eb, sb[0], sb[1], LB), toks(ea, sa[0], sa[1], LA)))
        except (ValueError, AssertionError):
            continue
    changed = set(r.get('changed_fns') or [])
    fns = []
    for s, e in fB[:80]:
        m = FN_NAME.match(LB[s - 1])
        name = next((g for g in (m.groups() if m else ()) if g), None)
        if name is None: continue
        try:
            fns.append((name, name in changed, toks(eb, s, e, LB)[:1500]))
        except (ValueError, AssertionError):
            continue
    try:
        head = toks(eb, 1, min(400, len(LB)), LB)
    except (ValueError, AssertionError):
        head = []
    return dict(fid=r['file_pair_id'], family=r['family'], contest=r['contest'],
                primary=bool(r['fix_complete_in_file'] and not r['trivial_change']), le10=r['dlen_stratum'] == 'le10',
                changed_fns=sorted(changed), regions=regions, fns=fns, head=head)

def main(src, dst, workers):
    lines = [l for l in gzip.open(src, 'rt') if '"split": "train"' in l]
    with Pool(workers) as p:
        out = [x for x in p.imap(work, lines, chunksize=8) if x]
    pickle.dump(out, open(dst, 'wb'))
    print('cached', len(out), 'train pairs |', sum(len(x['regions']) for x in out), 'regions |', sum(len(x['fns']) for x in out),
          'functions |', sum(f[1] for x in out for f in x['fns']), 'changed functions')

if __name__ == '__main__':
    main(sys.argv[1], sys.argv[2], int(sys.argv[3]) if len(sys.argv) > 3 else 2)

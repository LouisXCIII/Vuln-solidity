"""Classify the anchor line of every CallToUnknown-labelled row in release_weak_v1 whose source is a u9 corpus file
(sources streamed from external_benchmarks/unified_corpus_v9/shards_d264/*.tar.xz). Kinds, checked in this order on the anchor line,
falling back to the whole function when the anchor line holds no call:
  library_helper  the enclosing function is an OpenZeppelin-style Address / SafeERC20 helper (functionCall*, sendValue, _callOptionalReturn,
                  verifyCallResult, functionDelegateCall, functionStaticCall) or sits inside a `library`
  delegatecall    .delegatecall(
  plain_value     .call{value: x}("") / .call.value(x)("") / new bytes(0) / .send( / .transfer(  with empty calldata
  calldata_call   .call( / .call{...}( with non-empty calldata
  other           none of the above
Output TSV: row_id, split, file_name, fn, anchor_line, kind, pattern_id, line_text (trimmed). Usage (from dataset/): python3 ... OUT_TSV   |   python3 ... --tsv ROWS_TSV OUT_TSV (rows with explicit source paths)"""
import gzip, json, re, sys, os, tarfile, glob, ast, collections
D = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset'
HELP = re.compile(r'^(functionCall|functionCallWithValue|functionDelegateCall|functionStaticCall|sendValue|_callOptionalReturn|verifyCallResult|_revert|safeTransfer|safeTransferFrom|safeApprove|safeTransferETH|_functionCallWithValue)$')
PLAIN = re.compile(r'\.call\s*\{[^}]*value[^}]*\}\s*\(\s*(""|\'\'|new\s+bytes\s*\(\s*0\s*\))\s*\)|\.call\.value\s*\([^)]*\)\s*\(\s*(""|\'\'|)\s*\)|\.send\s*\(|\.transfer\s*\(')
DELEG = re.compile(r'\.delegatecall\s*[({]')
CALL = re.compile(r'\.call\s*(\{[^}]*\})?\s*(\.value\s*\([^)]*\))?\s*\(')
def kind_of(text):
    if DELEG.search(text): return 'delegatecall'
    if PLAIN.search(text): return 'plain_value'
    if CALL.search(text): return 'calldata_call'
    return None
def classify(L, name, ls, le, line):
    """L = source lines; name/ls/le = enclosing function (ls/le 1-based, may be None); line = anchor line. -> (kind, anchor text)"""
    ls = ls or line or 1; le = le or line or ls
    body = '\n'.join(L[ls - 1:le]); txt = L[line - 1].strip() if line and 0 < line <= len(L) else ''
    lib = re.findall(r'\b(library|contract|interface|abstract\s+contract)\s+\w+', '\n'.join(L[:ls]))
    if HELP.match(name or '') or (lib and lib[-1] == 'library'): return 'library_helper', txt
    return kind_of(txt) or kind_of(body) or 'other', txt


def from_tsv(inp, outp):
    """Mode 2: rows listed in a TSV (row_id, split, src_kind, source_path, fn, ls, le, anchor_line), sources read from disk."""
    import csv
    cnt = collections.Counter()
    with open(outp, 'w') as o:
        o.write('row_id\tsplit\tsrc_kind\tsource_path\tfn\tanchor_line\tkind\tline_text\n')
        for r in csv.DictReader(open(inp), delimiter='\t'):
            p = os.path.join(D, r['source_path'])
            if not os.path.exists(p): k, txt = 'source_missing', ''
            else:
                L = open(p, encoding='utf-8', errors='surrogateescape').read().split('\n')
                k, txt = classify(L, r['fn'], int(r['ls']) if r['ls'] else None, int(r['le']) if r['le'] else None, int(r['anchor_line']) if r['anchor_line'] else None)
            cnt[(r['src_kind'], k)] += 1
            o.write('\t'.join([r['row_id'], r['split'], r['src_kind'], r['source_path'], r['fn'], r['anchor_line'], k, txt[:160].replace('\t', ' ')]) + '\n')
    for x in sorted(cnt): print(x, cnt[x])


if len(sys.argv) > 2 and sys.argv[1] == '--tsv':
    from_tsv(sys.argv[2], sys.argv[3]); sys.exit(0)
rows = []
for sp in ('train', 'val', 'test'):
    for l in gzip.open(D + '/pick_by_class/release_weak_v1/%s.jsonl.gz' % sp, 'rt'):
        r = json.loads(l); y, yw = r.get('y') or [], r.get('y_weak') or []
        if not ((len(y) > 3 and y[3] == 1) or (len(yw) > 3 and yw[3] == 1)): continue
        if not r['file_name'].startswith('u9_'): continue
        a = r.get('anchor'); a = a if isinstance(a, dict) else (ast.literal_eval(a) if a and a != 'None' else {})
        fn = r['fn'] if isinstance(r['fn'], list) else (ast.literal_eval(r['fn']) if isinstance(r['fn'], str) and r['fn'] not in ('', 'None') else None)
        rows.append((r['row_id'], sp, r['file_name'], fn, a.get('line'), a.get('pattern_id')))
need = {x[2] for x in rows}; src = {}
for sh in sorted(glob.glob(D + '/external_benchmarks/unified_corpus_v9/shards_d264/*.tar.xz')):
    with tarfile.open(sh, 'r:xz') as t:
        for m in t:
            b = m.name.rsplit('/', 1)[-1]
            if b in need and b not in src: src[b] = t.extractfile(m).read().decode('utf-8', 'surrogateescape').split('\n')
    if len(src) == len(need): break
print('rows', len(rows), 'files needed', len(need), 'found', len(src), flush=True)
cnt = collections.Counter()
with open(sys.argv[1], 'w') as o:
    o.write('row_id\tsplit\tfile_name\tfn\tanchor_line\tkind\tpattern_id\tline_text\n')
    for rid, sp, fname, fn, line, pid in rows:
        L = src.get(fname)
        if L is None: k, txt = 'source_missing', ''
        else:
            if fn: name, ls, le = fn[0], int(fn[1]), int(fn[2])
            else: name, ls, le = '', (line or 1), (line or 1)
            body = '\n'.join(L[ls - 1:le]); txt = L[line - 1].strip() if line and 0 < line <= len(L) else ''
            head = '\n'.join(L[:ls]); lib = re.findall(r'\b(library|contract|interface|abstract\s+contract)\s+\w+', head)
            if HELP.match(name or '') or (lib and lib[-1] == 'library'): k = 'library_helper'
            else: k = kind_of(txt) or kind_of(body) or 'other'
        cnt[k] += 1
        o.write('%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' % (rid, sp, fname, fn[0] if fn else '', line, k, pid, txt[:160].replace('\t', ' ')))
print(dict(cnt))

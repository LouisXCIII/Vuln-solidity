"""Regression + invariants for tokenizer_v10 (TRAIN files only).
1. vocab: ids 0..4565 identical to vocab_v9; new ids contiguous from 4566; no duplicate ids.
2. with V10_LITERALS=0 the ids are byte-identical to the v11 recipe (v9) on real train files.
3. channels have the same length as ids; role/name ids inside their ranges.
4. encode(): same ids; keep-name channel only on VAR_n/FUNC_n slots, all 0 when V10_KEEPNAMES is off."""
import os, sys, gzip, json, subprocess
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
SRC = sys.argv[1]
if os.environ.get('V10_LITERALS') != '0':
    # re-exec once with literals off for test 2
    r = subprocess.run([sys.executable, '-I', __file__, SRC], env=dict(os.environ, V10_LITERALS='0'), capture_output=True, text=True)
    print(r.stdout.strip()); assert r.returncode == 0, r.stderr[-2000:]
import importlib
V = importlib.import_module(os.environ.get('TOK_MODULE', 'tokenizer_v10'))   # tokenizer_v10 (pinned) or tokenizer_v10_1
v9 = V.V9['TOKEN']
assert all(V.TOKEN10[t] == i for t, i in v9.items()), 'v9 id changed'
new = sorted(i for t, i in V.TOKEN10.items() if t not in v9)
assert new == list(range(4566, 4566 + len(new))), 'new ids not contiguous'
assert len(set(V.TOKEN10.values())) == len(V.TOKEN10), 'duplicate ids'
n = 0
for line in gzip.open(SRC, 'rt'):
    if '"split": "train"' not in line: continue
    r = json.loads(line)
    if r.get('split') != 'train': continue
    e = V.V10Encoder(r['before_file']); L = r['before_file'].split('\n'); hi = min(len(L), 300)
    ids, roles, names, toks = e.encode_text_span(1, hi)
    base = e._canon.encode_tokens(list(e._canon.tokenize('\n'.join(L[:hi]))), add_special_tokens=False)
    assert len(ids) == len(roles) == len(names) == len(base)
    assert all(0 <= x < len(V.ROLES) for x in roles) and all(0 <= x < len(V.NAMECLASSES) for x in names)
    if hasattr(e, 'encode'):                                         # tokenizer_v10_1 only: 4-channel API
        d = e.encode(range(1, hi + 1))
        assert d['ids'] == ids and len(d['keep']) == len(ids) and all(0 <= k <= len(V.KEEPNAMES) for k in d['keep'])
        assert all(k == 0 or V.CANON_SLOT.match(c) for c, k in zip(d['toks'], d['keep'])), 'keep id outside a canonical slot'
        if not V.FLAGS['V10_KEEPNAMES']: assert not any(d['keep']), 'keep channel must be 0 when V10_KEEPNAMES is off'
    if os.environ.get('V10_LITERALS') == '0': assert ids == base, 'ids differ from v9 with literals off'
    else: assert all(a == b or b in (15, 16, 17) for a, b in zip(ids, base)), 'only <NUM>/<ADDR>/<HEX> positions may change'
    n += 1
    if n >= 120: break
print(V.__name__, 'OK (literals %s): vocab invariants, %d train files, channel lengths, id changes only at literal positions'
      % ('off' if os.environ.get('V10_LITERALS') == '0' else 'on', n))

#!/usr/bin/env python3
"""
build_sealed_test.py
================================================================================
(2026-11-12) Xay bo TEST NIEM PHONG sealed_test_v1 (DAppSCAN + AccessControl ASE'25)
va bo TRAIN tong hop huanggai_train_v1 (HuangGai manualCheckDataset).

Nguyen tac:
  * Chi DOC du lieu trong external_benchmarks/{dappscan,accesscontrol_ase25,huanggai}/repo,
    KHONG chay bat ky ma nao trong do, khong sua gi trong */repo.
  * Nhan chi duoc doi sang dinh dang may. Script KHONG chay analyzer / mo hinh tren bo test,
    KHONG tinh do chinh xac nao.
  * Ket qua tat dinh (deterministic): danh sach file sap xep, hash tat dinh (crc32 / blake2b),
    khong ghi thoi gian chay vao output (EVAL_LOG.md chi tao khi chua ton tai).

Cac buoc:
  1. DAppSCAN: SWCsource/*.json -> 1 dong / finding (file, contract, function, line range, SWC).
     Anh xa SWC -> 12 lop BCCC (bang SWC_MAP ben duoi, ghi ra swc_mapping.json).
     Ban sao sach o sealed_test_v1/src/: xoa comment marker '// SWC-...' (giu newline, nen so
     dong khong doi); kiem tra khong con chuoi 'SWC-'.
  2. ACV: datasets.xlsx -> 1 dong / ham (file, function, line neu co, source, year);
     copy source_code vao sealed_test_v1/src_acv/.
  3. Khu trung voi MOI nguon train: hash noi dung chuan hoa, MinHash Jaccard >= 0.7 cap
     contract, khoa than ham (cung bo tach token '+delims' cua function_keys.py; bo khoa
     xuat hien trong > 20 cum train = thu vien). File test trung -> overlap.json, bi loai.
  4. Am: ham khong co finding cua lop do trong cung file -> 'negative_unverified'.
  5. Niem phong: TEST_MANIFEST.json, SEAL.sha256, EVAL_LOG.md, sealed_hashes.txt.
     Phia train: loai role sealed + context; overlap chi tham khao (giu duoc neu file nam trong kho
     da quet luc build) - xem sealed_test_v1/README_TRAIN_SIDE.md.
  6. HuangGai -> huanggai_train_v1/labels.json (schema giong salzano2025/line_labels.json),
     src/ da xoa comment '//inject...'; source='synthetic_injected'; khu trung voi bo test.

CACH DUNG (chay bang python -I):
    /home/lvnhuong/anaconda3/bin/python -I build_sealed_test.py --workers 10
    # kiem tra tat dinh: chay lan 2 ra thu muc khac roi so md5
    ... build_sealed_test.py --sealed-out /tmp/x/sealed --hg-out /tmp/x/hg
================================================================================
"""
import argparse
import bisect
import collections
import datetime
import hashlib
import json
import os
import re
import sys
import zlib
from multiprocessing import Pool

import numpy as np

HERE = os.path.dirname(os.path.abspath(__file__))
EB = os.path.join(HERE, 'external_benchmarks')
DAPP_ROOT = os.path.join(EB, 'dappscan', 'repo')
DAPP_SRC = os.path.join(DAPP_ROOT, 'DAppSCAN-source')
ACV_ROOT = os.path.join(EB, 'accesscontrol_ase25', 'repo', 'datasets')
HG_ROOT = os.path.join(EB, 'huanggai', 'repo', 'manualCheckDataset')
VOCAB = os.path.join(EB, 'handlabel_slices_v2', 'vocab_run.json')

# Nguon TRAIN de khu trung (thu muc goc, quet de quy moi *.sol)
# Thu muc goc KHONG ton tai -> loi cung (khong bo qua im lang).
MEDIA = '/media/lvnhuong/Data/projectThs/Dataset'
TRAIN_ROOTS = [
    os.path.join(HERE, 'SourceCodesCleaned1'),                      # BCCC goc
    EB,                                                             # moi bo trong external_benchmarks (tru bo test/nguon moi)
    os.path.join(HERE, 'test_sample_dataset'),
    MEDIA,   # TOAN BO: contracts (SmartBugs-wild), contractsClean*, data*, Dataset_1, 'Dataset_1 (2)', Datasets,
             # 'Datasets (2)', Ethereum_smart_contract_datast, Ethereum_smart_contract_datast2 (ESD2), ...
]
# HF parquet verified-smart-contract-code-comments: chi khop theo DIA CHI (khong co file .sol)
HF_PARQUET = os.path.join(MEDIA, 'verified-smart-contract-code-comments')
_ADDR_RE = re.compile(r'0x[0-9a-fA-F]{40}(?![0-9a-fA-F])')
# M8: finding SWC weak/unmapped -> ham do KHONG duoc lam am cho cac lop lien quan (danh dau ambiguous)
RELATED_SWC = {
    'SWC-100': ['WeakAccessMod'], 'SWC-112': ['CallToUnknown'], 'SWC-126': ['GasException', 'DenialOfService'],
    'SWC-118': ['WeakAccessMod'], 'SWC-124': ['WeakAccessMod', 'CallToUnknown'],
    'SWC-132': ['DenialOfService'], 'SWC-134': ['GasException', 'DenialOfService'],
    'SWC-105': ['WeakAccessMod'], 'SWC-106': ['WeakAccessMod'], 'SWC-115': ['WeakAccessMod'],
}
EXCLUDE_DIRS = {os.path.join(EB, d) for d in ('dappscan', 'accesscontrol_ase25', 'huanggai',
                                              'sealed_test_v1', 'huanggai_train_v1',
                                              'erebus', '_runs')}   # _runs: thu muc chay tam (thay doi lien tuc); erebus: vai tro chua quyet (2026-11-13), doi chieu rieng

# ----------------------------------------------------------------------------- lop / anh xa
BCCC12 = ['CallToUnknown', 'DenialOfService', 'ExternalBug', 'GasException', 'IntegerUO',
          'MishandledException', 'NonVulnerable', 'Reentrancy', 'Timestamp',
          'TransactionOrderDependence', 'UnusedReturn', 'WeakAccessMod']
EXTRA_CLASSES = ['BadRandomness']   # khong thuoc 12 lop BCCC, giu rieng

# strength: 'strong' = anh xa theo yeu cau; 'weak' = gan dung, bao cao rieng; None = khong anh xa
SWC_MAP = {
    'SWC-101': ('IntegerUO', ['IntegerUO'], 'strong'),
    'SWC-104': ('MishandledException', ['MishandledException', 'UnusedReturn'], 'strong'),
    'SWC-105': ('WeakAccessMod', ['WeakAccessMod'], 'strong'),
    'SWC-106': ('WeakAccessMod', ['WeakAccessMod'], 'strong'),
    'SWC-107': ('Reentrancy', ['Reentrancy'], 'strong'),
    'SWC-113': ('DenialOfService', ['DenialOfService'], 'strong'),
    'SWC-114': ('TransactionOrderDependence', ['TransactionOrderDependence'], 'strong'),
    'SWC-115': ('WeakAccessMod', ['WeakAccessMod'], 'strong'),
    'SWC-116': ('Timestamp', ['Timestamp'], 'strong'),
    'SWC-120': ('BadRandomness', ['BadRandomness'], 'strong'),
    'SWC-128': ('DenialOfService', ['DenialOfService', 'GasException'], 'strong'),
    # gan dung - KHONG tinh vao so duong chinh
    'SWC-100': ('WeakAccessMod', ['WeakAccessMod'], 'weak'),        # default visibility (code cu)
    'SWC-112': ('CallToUnknown', ['CallToUnknown'], 'weak'),        # delegatecall toi callee khong tin cay
    'SWC-126': ('GasException', ['GasException'], 'weak'),         # insufficient gas griefing
}

HG_MAP = {
    'DosByComplexFallback': ('DenialOfService', ['DenialOfService', 'GasException']),
    'integerOverflow': ('IntegerUO', ['IntegerUO']),
    'reentrancy': ('Reentrancy', ['Reentrancy']),
    'suicideContract': ('WeakAccessMod', ['WeakAccessMod']),
    'transactionOrderDependancy': ('TransactionOrderDependence', ['TransactionOrderDependence']),
    'txOriginForAuthentication': ('WeakAccessMod', ['WeakAccessMod']),
    'unhandledException': ('MishandledException', ['MishandledException', 'UnusedReturn']),
    # contractAffectedByMiners: tach theo dong (xem hg_miners_class)
}

MINHASH_PERM, MINHASH_BANDS = 128, 32
ROWS = MINHASH_PERM // MINHASH_BANDS
SHINGLE_K = 5
MIN_SHINGLES = 50          # contract nho hon -> chi so bang hash chuan hoa
JACCARD_T = 0.7
FKEY_MIN_TOKENS = 20       # ham ngan hon -> khong dung lam khoa (getter tam thuong)
LIB_CLUSTERS = 20          # khoa xuat hien trong > 20 cum train -> coi la thu vien, bo qua
M31 = (1 << 31) - 1
_rs = np.random.RandomState(20261112)
PERM_A = _rs.randint(1, M31, size=MINHASH_PERM).astype(np.int64)
PERM_B = _rs.randint(0, M31, size=MINHASH_PERM).astype(np.int64)
SH_P = np.array([1000003, 1000033, 1000037, 1000039, 1000081], dtype=np.uint64)

# ----------------------------------------------------------------------------- lexer / cau truc
_COMMENT_RE = re.compile(r'//[^\n]*|/\*.*?\*/', re.S)
_MASK_RE = re.compile(r'//[^\n]*|/\*.*?\*/|"(?:[^"\\\n]|\\.)*"|\'(?:[^\'\\\n]|\\.)*\'', re.S)
# giong eval_token_v2_tfidf._LEX_RE (function_keys.py dung che do '+delims')
_LEX_RE = re.compile(
    r'(?P<str>"(?:[^"\\\n]|\\.)*"|\'(?:[^\'\\\n]|\\.)*\')'
    r'|(?P<addr>0x[0-9a-fA-F]{40}\b)'
    r'|(?P<hex>0x[0-9a-fA-F]+)'
    r'|(?P<num>\d[\d_]*(?:\.\d+)?(?:[eE]\d+)?)'
    r'|(?P<word>[A-Za-z_$][\w$]*)'
    r'|(?P<op>>>>=|>>=|<<=|\*\*|\+\+|--|\+=|-=|\*=|/=|%=|\|=|&=|\^=|==|!=|<=|>=|&&|\|\||<<|>>|=>|->|[-+*/%=<>!&|^~?:\[\](){}.;,])')
_CONTRACT_RE = re.compile(r'\b(contract|library|interface)\s+([A-Za-z_$][\w$]*)')
_FUNC_RE = re.compile(r'\bfunction\b\s*([A-Za-z_$][\w$]*)?\s*\(|\b(constructor)\s*\(|\bmodifier\s+([A-Za-z_$][\w$]*)'
                      r'|\b(fallback)\s*\(|\b(receive)\s*\(')

_KEEP = None


def keep_words():
    global _KEEP
    if _KEEP is None:
        with open(VOCAB, encoding='utf-8') as f:
            v = json.load(f)
        _KEEP = {t for t in v.get('TOKEN', v) if re.fullmatch(r'[A-Za-z_$][\w$]*', t)
                 and not re.fullmatch(r'(?:VAR|FUNC)_\d+', t)}
    return _KEEP


def read_text(path):
    with open(path, 'rb') as f:
        return f.read().decode('utf-8', 'surrogateescape')


def blank(m):
    return re.sub(r'[^\n]', ' ', m.group())


def mask_all(text):
    """Thay comment va chuoi bang khoang trang (giu do dai, giu newline) -> dung de tim cau truc."""
    def rep(m):
        s = m.group()
        if s[0] in '"\'':
            return s[0] + ' ' * (len(s) - 2) + s[-1]
        return re.sub(r'[^\n]', ' ', s)
    return _MASK_RE.sub(rep, text)


def strip_comments(text):
    """Bo comment nhung KHONG an nham '//' trong chuoi."""
    def rep(m):
        s = m.group()
        return s if s[0] in '"\'' else re.sub(r'[^\n]', ' ', s)
    return _MASK_RE.sub(rep, text)


def norm_hash(text):
    """Hash noi dung chuan hoa: bo comment, gop moi khoang trang."""
    t = re.sub(r'\s+', '', strip_comments(text))
    return hashlib.sha1(t.encode('utf-8', 'surrogateescape')).hexdigest()


def _match_brace(masked, i):
    depth = 0
    n = len(masked)
    while i < n:
        c = masked[i]
        if c == '{':
            depth += 1
        elif c == '}':
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return n - 1


def parse_structure(text):
    """-> (contracts, functions). Offsets theo text goc; dong tinh tu 1."""
    masked = mask_all(text)
    nl = [i for i, c in enumerate(masked) if c == '\n']

    def line_of(off):
        return bisect.bisect_left(nl, off) + 1

    contracts = []
    pos = 0
    while True:
        m = _CONTRACT_RE.search(masked, pos)
        if not m:
            break
        j = m.end()
        while j < len(masked) and masked[j] not in '{;':
            j += 1
        if j >= len(masked) or masked[j] == ';':
            pos = m.end()
            continue
        end = _match_brace(masked, j)
        contracts.append({'kind': m.group(1), 'name': m.group(2), 'start': m.start(), 'end': end,
                          'start_line': line_of(m.start()), 'end_line': line_of(end)})
        pos = end + 1
    functions = []
    pos = 0
    while True:
        m = _FUNC_RE.search(masked, pos)
        if not m:
            break
        if m.group(2) or m.group(4) or m.group(5):
            name = m.group(2) or m.group(4) or m.group(5)
        elif m.group(3):
            name = m.group(3)
        else:
            name = m.group(1) or '<fallback>'
        kind = 'modifier' if m.group(3) else 'function'
        # tim '{' hoac ';' o muc ngoac tron 0 sau phan tham so
        j = m.end() if m.group(3) else m.end() - 1
        depth = 0
        while j < len(masked):
            c = masked[j]
            if c == '(':
                depth += 1
            elif c == ')':
                depth -= 1
            elif depth <= 0 and c in '{;':
                break
            elif depth <= 0 and c == '}':
                break
            j += 1
        if j >= len(masked) or masked[j] != '{':
            pos = max(j, m.end())
            continue
        end = _match_brace(masked, j)
        functions.append({'name': name, 'kind': kind, 'start': m.start(), 'end': end,
                          'start_line': line_of(m.start()), 'end_line': line_of(end)})
        pos = end + 1
    for f in functions:
        f['contract'] = None
        for c in contracts:
            if c['start'] <= f['start'] <= c['end']:
                f['contract'] = c['name']
                break
    return contracts, functions


def fkey_tokens(code, keep):
    names, out = {}, []
    counts = {'FUNC': 0, 'VAR': 0}
    for m in _LEX_RE.finditer(code):
        kind, text = m.lastgroup, m.group()
        if kind == 'str':
            out.append('<STR>')
        elif kind == 'addr':
            out.append('<ADDR>')
        elif kind == 'hex':
            out.append('<HEX>')
        elif kind == 'num':
            out.append('<NUM>')
        elif kind == 'word':
            if text in keep:
                out.append(text)
            else:
                is_call = code[m.end():m.end() + 8].lstrip().startswith('(')
                key = ('FUNC' if is_call else 'VAR', text)
                if key not in names:
                    counts[key[0]] += 1
                    names[key] = f"{key[0]}_{counts[key[0]]}"
                out.append(names[key])
        else:
            out.append(text)
    return out


def function_key(nocomment_text, f, keep):
    toks = fkey_tokens(nocomment_text[f['start']:f['end'] + 1], keep)
    if len(toks) < FKEY_MIN_TOKENS:
        return None
    return hashlib.sha1(' '.join(toks).encode('utf-8', 'surrogateescape')).hexdigest()[:20]


_TOKID = {}


def contract_shingles(nocomment_text, c):
    ids = []
    for m in _LEX_RE.finditer(nocomment_text, c['start'], c['end'] + 1):
        k = m.lastgroup
        t = '<S>' if k == 'str' else '<N>' if k == 'num' else '<H>' if k in ('hex', 'addr') else m.group()
        v = _TOKID.get(t)
        if v is None:
            v = zlib.crc32(t.encode('utf-8', 'surrogateescape')) + 1
            _TOKID[t] = v
        ids.append(v)
    if len(ids) < SHINGLE_K:
        return np.zeros(0, dtype=np.uint64)
    a = np.array(ids, dtype=np.uint64)
    n = len(a) - SHINGLE_K + 1
    h = np.zeros(n, dtype=np.uint64)
    for j in range(SHINGLE_K):
        h = h * np.uint64(1099511628211) + a[j:j + n] * SH_P[j]
    return np.unique(h)


def minhash(sh):
    x = (sh % np.uint64(M31)).astype(np.int64)
    best = np.full(MINHASH_PERM, M31, dtype=np.int64)
    for s in range(0, len(x), 4096):
        blk = x[s:s + 4096]
        v = (blk[:, None] * PERM_A[None, :] + PERM_B[None, :]) % M31
        best = np.minimum(best, v.min(axis=0))
    return best


def band_keys(sig):
    return [(b, sig[b * ROWS:(b + 1) * ROWS].tobytes()) for b in range(MINHASH_BANDS)]


def jaccard(a, b):
    inter = np.intersect1d(a, b, assume_unique=True).size
    return inter / float(a.size + b.size - inter) if (a.size + b.size) else 0.0


def analyse_text(text, keep):
    """Phan tich 1 file -> norm hash, contracts (+shingles), functions (+khoa)."""
    nc = strip_comments(text)
    contracts, functions = parse_structure(text)
    for c in contracts:
        c['shingles'] = contract_shingles(nc, c)
        c['norm'] = hashlib.sha1(re.sub(r'\s+', '', nc[c['start']:c['end'] + 1]).encode('utf-8', 'surrogateescape')).hexdigest()
    for f in functions:
        f['key'] = function_key(nc, f, keep)
    return norm_hash(text), contracts, functions


# ----------------------------------------------------------------------------- worker quet train
_W = {}


def _winit(index):
    _W.update(index)
    _W['keep'] = keep_words()


def scan_train_file(path):
    try:
        text = read_text(path)
    except OSError as e:
        return path, None, [], [], str(e)
    if len(text) > 8_000_000:
        text = text[:8_000_000]
    try:
        nh, contracts, functions = analyse_text(text, _W['keep'])
    except RecursionError:
        return path, None, [], [], 'recursion'
    mh = []
    bands, tsh = _W['bands'], _W['test_shingles']
    for c in contracts:
        sh = c['shingles']
        if sh.size < MIN_SHINGLES:
            if c['norm'] in _W['test_cnorm']:
                for tid in _W['test_cnorm'][c['norm']]:
                    mh.append((tid, 1.0))
            continue
        sig = minhash(sh)
        cands = set()
        for bk in band_keys(sig):
            cands.update(bands.get(bk, ()))
        for tid in sorted(cands):
            j = jaccard(sh, tsh[tid])
            if j >= JACCARD_T:
                mh.append((tid, round(j, 4)))
    fk = sorted({f['key'] for f in functions if f['key'] and f['key'] in _W['test_keys']})
    return path, nh, sorted(set(mh)), fk, None


def list_train_files():
    out, per_root = [], {}
    for root in TRAIN_ROOTS:
        if not os.path.isdir(root):
            sys.exit(f'LOI: thu muc train khong ton tai: {root}')
        n0 = len(out)
        for dp, dn, fn in os.walk(root):
            if any(dp == ex or dp.startswith(ex + os.sep) for ex in EXCLUDE_DIRS):
                dn[:] = []
                continue
            dn[:] = sorted(d for d in dn if d != '__MACOSX')
            for n in sorted(fn):
                if n.lower().endswith('.sol') and not n.startswith('._'):
                    out.append(os.path.join(dp, n))
        per_root[root] = len(out) - n0
        if per_root[root] == 0:
            sys.exit(f'LOI: thu muc train khong co file .sol: {root}')
    return sorted(set(out)), per_root


def md5_file(path):
    try:
        with open(path, 'rb') as f:
            b = f.read()
    except OSError:
        return path, None, -1
    return path, hashlib.md5(b).hexdigest(), len(b)


def load_hf_addresses(fallback):
    """Dia chi trong HF parquet. Uu tien doc parquet (pyarrow); neu pyarrow hong -> file dia chi da tinh san."""
    try:
        import glob
        import pyarrow.parquet as pq
        addrs = set()
        for f in sorted(glob.glob(os.path.join(HF_PARQUET, '*', '*.parquet'))):
            t = pq.read_table(f, columns=['contract_address'])
            addrs.update(str(x).lower() for x in t.column('contract_address').to_pylist() if x)
        return addrs, 'parquet'
    except Exception as e:  # noqa: BLE001
        if not fallback or not os.path.exists(fallback):
            sys.exit(f'LOI: khong doc duoc HF parquet ({e}) va khong co --hf-addrs')
        with open(fallback, encoding='utf-8') as f:
            addrs = {l.strip().lower() for l in f if l.strip()}
        return addrs, f'precomputed:{os.path.basename(fallback)} sha256={sha256_file(fallback)} (pyarrow loi: {type(e).__name__})'


def train_source_name(path):
    if path.startswith(EB + os.sep):
        return 'external_benchmarks/' + path[len(EB) + 1:].split(os.sep)[0]
    if path.startswith(HERE + os.sep):
        return path[len(HERE) + 1:].split(os.sep)[0]
    if path.startswith(MEDIA + os.sep):
        return 'Dataset/' + path[len(MEDIA) + 1:].split(os.sep)[0]
    return 'other'


# ----------------------------------------------------------------------------- DAppSCAN
_MARKER_RE = re.compile(r'[ \t]*//\s*SWC-.*$', re.I)
_LTOKEN_RE = re.compile(r'^[Ll]?(\d+)(?:-[Ll]?(\d+))?$')


def clean_dappscan(text):
    """Xoa comment '// SWC-...' (va khoang trang cuoi dong do), giu nguyen so dong va '\\r'."""
    out, n = [], 0
    for line in text.split('\n'):
        cr = line.endswith('\r')
        body = line[:-1] if cr else line
        new = _MARKER_RE.sub('', body)
        if new != body:
            n += 1
            new = new.rstrip()
        out.append(new + ('\r' if cr else ''))
    return '\n'.join(out), n


def parse_line_spec(spec):
    """'L242-258', 'L1, L5-9', 'L1、2', 'all contract' -> (ranges, all_contract, ok)."""
    s = str(spec).strip()
    s = s.replace('，', ',').replace('、', ',').replace('–', '-')
    s = re.sub(r'\s*-\s*', '-', s)
    allc = bool(re.search(r'\ball\b', s, re.I))
    s = re.sub(r'all\s*contract|\bAll\b', '', s, flags=re.I)
    ranges, ok = [], True
    for tok in [t for t in re.split(r'[,\s]+', s) if t]:
        m = _LTOKEN_RE.match(tok)
        if not m:
            ok = False
            continue
        a = int(m.group(1))
        b = int(m.group(2)) if m.group(2) else a
        if b < a:
            a, b = b, a
        ranges.append([a, b])
    return ranges, allc, ok and (ranges or allc)


def build_dappscan(sealed_out):
    rows, cleaned = [], {}
    stats = collections.Counter()
    jsons = []
    for dp, dn, fn in os.walk(os.path.join(DAPP_SRC, 'SWCsource')):
        dn.sort()
        for n in sorted(fn):
            if n.endswith('.json'):
                jsons.append(os.path.join(dp, n))
    jsons.sort()
    for jp in jsons:
        with open(jp, encoding='utf-8') as f:
            d = json.load(f)
        fp = d['filePath']
        rel = fp[len('DAppSCAN-source/contracts/'):] if fp.startswith('DAppSCAN-source/contracts/') else fp
        orig = read_text(os.path.join(DAPP_ROOT, fp))
        olines = orig.split('\n')
        markers = [i + 1 for i, l in enumerate(olines) if re.search(r'//\s*SWC-\d+', l, re.I)]
        used = set()
        for k, s in enumerate(d.get('SWCs', [])):
            cat = s.get('category', '')
            m = re.match(r'(SWC-\d+)', cat)
            swc = m.group(1) if m else cat
            spec = str(s.get('lineNumber', ''))
            # marker tuong ung finding nay
            cand = [ln for ln in markers if ln not in used and swc in olines[ln - 1]]
            best = [ln for ln in cand if spec.strip() and spec.strip() in olines[ln - 1]]
            mk = (best or cand or [None])[0]
            if mk:
                used.add(mk)
            ranges, allc, ok = parse_line_spec(spec)
            how = 'line_spec'
            if not ok:
                if mk is not None:
                    inline = bool(olines[mk - 1].split('//')[0].strip())
                    ranges, allc = [[mk, mk]] if inline else [[mk + 1, mk + 1]], False
                    how = 'marker_inline' if inline else 'marker_next_line'
                else:
                    how = 'unparsed'
            stats['finding'] += 1
            stats['how:' + how] += 1
            if mk is None:
                stats['marker_missing'] += 1
            elif ranges and how == 'line_spec':
                stats['marker_offset:' + ('+1' if ranges[0][0] - mk == 1 else '0' if ranges[0][0] == mk
                                          else 'other')] += 1
            mp = SWC_MAP.get(swc)
            rows.append({'file': rel, 'finding_idx': k, 'swc': swc, 'category': cat,
                         'function_label': s.get('function'), 'line_spec': spec,
                         'line_ranges': ranges, 'all_contract': allc, 'locate': how,
                         'marker_line': mk,
                         'bccc': mp[0] if mp else None, 'bccc_accept': mp[1] if mp else [],
                         'mapping': mp[2] if mp else 'unmapped'})
        cleaned[rel] = True
    # ban sao sach cua MOI file .sol trong contracts/
    src_out = os.path.join(sealed_out, 'src')
    n_marker_lines = 0
    allsol = []
    for dp, dn, fn in os.walk(os.path.join(DAPP_SRC, 'contracts')):
        dn.sort()
        for n in sorted(fn):
            if n.lower().endswith('.sol'):
                allsol.append(os.path.join(dp, n))
    allsol.sort()
    for p in allsol:
        rel = os.path.relpath(p, os.path.join(DAPP_SRC, 'contracts'))
        txt, nm = clean_dappscan(read_text(p))
        n_marker_lines += nm
        dst = os.path.join(src_out, rel)
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        with open(dst, 'wb') as f:
            f.write(txt.encode('utf-8', 'surrogateescape'))
    stats['marker_lines_blanked'] = n_marker_lines
    stats['src_files'] = len(allsol)
    stats['labelled_files'] = len(cleaned)
    return rows, sorted(cleaned), stats


# ----------------------------------------------------------------------------- ACV
def build_acv(sealed_out):
    import openpyxl
    wb = openpyxl.load_workbook(os.path.join(ACV_ROOT, 'datasets.xlsx'), read_only=True, data_only=True)
    out_root = os.path.join(sealed_out, 'src_acv')
    # copy source_code (.sol + config.json)
    copied = []
    for sub in ('DeFiHackLabsCVEs', 'Code4rena'):
        base = os.path.join(ACV_ROOT, sub)
        for dp, dn, fn in os.walk(base):
            dn.sort()
            if os.sep + 'source_code' not in dp + os.sep:
                continue
            for n in sorted(fn):
                if n.lower().endswith('.sol') or n == 'config.json':
                    p = os.path.join(dp, n)
                    rel = os.path.join(sub, os.path.relpath(p, base))
                    dst = os.path.join(out_root, rel)
                    os.makedirs(os.path.dirname(dst), exist_ok=True)
                    with open(p, 'rb') as fi, open(dst, 'wb') as fo:
                        fo.write(fi.read())
                    copied.append(rel)
    copied.sort()
    sol_by_dir = collections.defaultdict(list)
    for rel in copied:
        if rel.lower().endswith('.sol'):
            parts = rel.split(os.sep)
            dk = parts[1].lower().split('@')[-1] if parts[0] == 'DeFiHackLabsCVEs' else parts[1].lower()
            sol_by_dir[(parts[0], dk)].append(rel)
    struct_cache = {}

    def funcs_of(rel):
        if rel not in struct_cache:
            struct_cache[rel] = parse_structure(read_text(os.path.join(out_root, rel)))[1]
        return struct_cache[rel]

    rows, stats = [], collections.Counter()
    sheets = {ws.title: ws for ws in wb.worksheets}
    for title, ws in sorted(sheets.items()):
        allrows = [r for r in ws.iter_rows(values_only=True) if r and any(v is not None for v in r)]
        hdr = [str(h).strip() if h is not None else '' for h in allrows[0]]
        for r in allrows[1:]:
            rec = dict(zip(hdr, r))
            if title.startswith('DeFiHack'):
                sub = 'DeFiHackLabsCVEs'
                chain, addr = str(r[1]).strip(), str(r[2]).strip()
                dkey = addr.lower()
                src = str(r[5]).strip()
                date = r[7]
                year = int(str(date)[:4]) if date else None
                fn_raw = str(r[10]).strip() if r[10] is not None else ''
                no = r[0]
                line = None
                vtype, root = r[3], r[4]
                hint_file = None
            else:
                sub = 'Code4rena'
                repo = str(r[1]).strip().rstrip('/')
                m = re.search(r'github\.com/[^/]+/([^/]+)', repo)
                dkey = (m.group(1) if m else repo).lower()
                src = 'Code4rena'
                year = r[3].year if isinstance(r[3], datetime.datetime) else None
                fn_raw = str(r[6]).strip() if r[6] is not None else ''
                no = r[0]
                fileurl = str(r[7] or '')
                lm = re.search(r'#L(\d+)(?:-L?(\d+))?', fileurl)
                line = [int(lm.group(1)), int(lm.group(2) or lm.group(1))] if lm else None
                hint_file = os.path.basename(fileurl.split('#')[0]) if fileurl else None
                vtype, root = r[5], None
            fname = re.sub(r'\(.*$', '', fn_raw).strip()
            if re.fullmatch(r'0x[0-9a-fA-F]+', fname) or not fname:
                fname = None
            files = sol_by_dir.get((sub, dkey), [])
            status, matches = None, []
            if not files:
                status = 'no_source'
            elif fname is None:
                status = 'function_unknown'
            else:
                cands = files
                if hint_file:
                    hf = [x for x in files if os.path.basename(x) == hint_file]
                    cands = hf or files
                for rel in cands:
                    for f in funcs_of(rel):
                        if f['name'] == fname:
                            matches.append((rel, f))
                if len(matches) > 1:
                    # uu tien contract chinh (config.json ContractName) cua thu muc
                    names = set()
                    for rel in sorted({m_[0] for m_ in matches}):
                        cj = os.path.join(out_root, os.path.dirname(rel), 'config.json')
                        if os.path.exists(cj):
                            try:
                                cn = json.load(open(cj, encoding='utf-8', errors='replace')).get('ContractName', [])
                            except ValueError:
                                cn = []
                            names.update([cn] if isinstance(cn, str) else cn)
                    main_ = [mf for mf in matches if mf[1]['contract'] in names]
                    matches = main_ or matches
                if line and len(matches) > 1:
                    inl = [mf for mf in matches if mf[1]['start_line'] <= line[0] <= mf[1]['end_line']]
                    matches = inl or matches
                status = 'matched' if len(matches) == 1 else 'matched_multi' if matches else 'function_not_found'
            stats['row'] += 1
            stats['status:' + status] += 1
            rows.append({'sheet': title, 'no': no, 'source': src, 'year': year, 'type': vtype,
                         'root_cause': root, 'function_label': fn_raw, 'line_hint': line, 'status': status,
                         'dir_files': sorted(files),
                         'bccc': 'WeakAccessMod', 'bccc_accept': ['WeakAccessMod'], 'mapping': 'strong',
                         'functions': [{'file': rel, 'contract': f['contract'], 'name': f['name'],
                                        'start_line': f['start_line'], 'end_line': f['end_line']}
                                       for rel, f in matches]})
    stats['src_files_copied'] = len(copied)
    return rows, stats


# ----------------------------------------------------------------------------- union-find
class UF:
    def __init__(self):
        self.p = {}

    def find(self, x):
        self.p.setdefault(x, x)
        while self.p[x] != x:
            self.p[x] = self.p[self.p[x]]
            x = self.p[x]
        return x

    def union(self, a, b):
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            if ra > rb:
                ra, rb = rb, ra
            self.p[rb] = ra


def sha256_file(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''):
            h.update(b)
    return h.hexdigest()


def dump(path, obj):
    with open(path, 'w', encoding='utf-8') as f:
        json.dump(obj, f, ensure_ascii=False, indent=1, sort_keys=True)
        f.write('\n')


# ----------------------------------------------------------------------------- HuangGai
_HG_INJ_RE = re.compile(r'[ \t]*//\s*inject(?:ed)?\s+[A-Z][A-Z ]+\s*$')


def hg_miners_class(code):
    if re.search(r'\bblockhash\b|block\.coinbase|block\.difficulty|block\.gaslimit|block\.prevrandao', code):
        return 'BadRandomness', ['BadRandomness']
    if re.search(r'block\.timestamp|\bnow\b|block\.number', code):
        return 'Timestamp', ['Timestamp']
    return None, []


def build_huanggai(hg_out):
    files, stats = [], collections.Counter()
    for cat in sorted(os.listdir(HG_ROOT)):
        d = os.path.join(HG_ROOT, cat)
        if not os.path.isdir(d):
            continue
        for n in sorted(os.listdir(d)):
            if not n.endswith('Info.txt'):
                continue
            sol = os.path.join(d, n[:-len('Info.txt')] + '.sol')
            if not os.path.exists(sol):
                stats['info_without_sol'] += 1
                continue
            text = read_text(sol)
            lines = text.split('\n')
            nums = sorted({int(x) for x in re.findall(r'line_number:\s*(\d+)', read_text(os.path.join(d, n)))})
            clean, n_inj = [], 0
            for l in lines:
                cr = l.endswith('\r')
                body = l[:-1] if cr else l
                new = _HG_INJ_RE.sub('', body)
                if new != body:
                    n_inj += 1
                    new = new.rstrip()
                clean.append(new + ('\r' if cr else ''))
            stats['inject_comments_removed'] += n_inj
            vl = []
            for k in nums:
                if not 1 <= k <= len(clean):
                    stats['line_out_of_range'] += 1
                    continue
                code = clean[k - 1].strip()
                if cat == 'contractAffectedByMiners':
                    prim, acc = hg_miners_class(code)
                else:
                    prim, acc = HG_MAP.get(cat, (None, []))
                stats[f'line:{cat}:{prim}'] += 1
                vl.append({'line': k, 'dasp': cat, 'bccc': prim, 'bccc_accept': acc, 'code': code})
            rel = os.path.join('src', cat, n[:-len('Info.txt')] + '.sol')
            dst = os.path.join(hg_out, rel)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            ctext = '\n'.join(clean)
            with open(dst, 'wb') as f:
                f.write(ctext.encode('utf-8', 'surrogateescape'))
            pm = re.search(r'pragma\s+solidity\s+([^;]+);', ctext)
            host = n.split('_')[0]
            files.append({'path': rel, 'name': os.path.basename(rel), 'folder': cat, 'groups': [cat],
                          'pragma': pm.group(1).strip() if pm else None, 'n_lines': len(clean),
                          'dasp': [cat], 'bccc': sorted({v['bccc'] for v in vl if v['bccc']}),
                          'vulnerable_lines': vl, 'source': 'synthetic_injected', 'host_address': host.lower(),
                          'split_group': 'hg_host:' + host.lower()})
    return files, stats


# ----------------------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--sealed-out', default=os.path.join(EB, 'sealed_test_v1'))
    ap.add_argument('--hg-out', default=os.path.join(EB, 'huanggai_train_v1'))
    ap.add_argument('--workers', type=int, default=10)
    ap.add_argument('--limit-train', type=int, default=0, help='chi de thu nhanh')
    ap.add_argument('--hash-cache', default=None, help='TSV (tag, path, size, md5, ...) de bo qua tinh md5; khong doi ket qua')
    ap.add_argument('--hf-addrs', default=None, help='file dia chi HF (dung khi pyarrow khong import duoc)')
    a = ap.parse_args()
    if os.environ.get('PYTHONHASHSEED') != '0':
        sys.exit('LOI: phai chay voi PYTHONHASHSEED=0 (D15/T204), vd: PYTHONHASHSEED=0 python -I build_sealed_test.py')
    so, ho = a.sealed_out, a.hg_out
    for d in (so, ho):
        if os.path.exists(os.path.join(d, 'SEAL.sha256')):
            sys.exit(f'{d} da niem phong (co SEAL.sha256) - khong ghi de. Xoa thu cong neu that su can xay lai.')
        os.makedirs(d, exist_ok=True)
    keep = keep_words()
    log = lambda m: print(m, flush=True)

    # ---- 1. DAppSCAN
    log('[1] DAppSCAN')
    d_rows, d_files, d_stats = build_dappscan(so)
    left = 0
    for dp, dn, fn in os.walk(os.path.join(so, 'src')):
        for n in fn:
            if 'swc-' in read_text(os.path.join(dp, n)).lower():
                left += 1
    d_stats['files_with_SWC_left_after_clean'] = left
    if left:
        sys.exit(f'LOI: con {left} file chua chuoi SWC- sau khi lam sach')
    # ---- 2. ACV
    log('[2] ACV')
    a_rows, a_stats = build_acv(so)

    # ---- phan tich file test
    test_files = [('dappscan', 'src/' + r) for r in d_files]
    acv_files = sorted({f['file'] for r in a_rows for f in r['functions']})
    test_files += [('acv', 'src_acv/' + r) for r in acv_files]
    T = {}
    for ds, rel in test_files:
        text = read_text(os.path.join(so, rel))
        nh, cs, fs = analyse_text(text, keep)
        T[rel] = {'ds': ds, 'norm': nh, 'contracts': cs, 'functions': fs, 'n_lines': text.count('\n') + 1}

    # gan finding DAppSCAN -> ham
    for r in d_rows:
        t = T['src/' + r['file']]
        fs, cs = t['functions'], t['contracts']
        lines = set()
        for a_, b_ in r['line_ranges']:
            lines.update(range(a_, min(b_, a_ + 5000) + 1))
        hit = [f for f in fs if any(f['start_line'] <= x <= f['end_line'] for x in lines)]
        lab = r['function_label']
        named = lab not in (None, '', 'N/A')
        scope, sel = None, []
        if r['all_contract'] and not lines:
            scope = 'contract'
        if named:
            nm = re.sub(r'\(.*$', '', str(lab)).strip().split('.')[-1]
            nh_ = [f for f in hit if f['name'] == nm]
            mk_ = r['marker_line']
            at_mk = [f for f in fs if f['name'] == nm and mk_ and
                     (f['start_line'] <= mk_ <= f['end_line'] or 1 <= f['start_line'] - mk_ <= 3)]
            if nh_:
                sel, how = nh_, 'named_in_range'
            elif at_mk:
                sel, how = at_mk, 'named_at_marker'
            elif hit:
                sel, how = hit, 'range_name_mismatch'
            else:
                byname = [f for f in fs if f['name'] == nm]
                if len(byname) == 1 and not lines:
                    sel, how = byname, 'name_only'
                else:
                    how = 'no_function'
        else:
            sel = hit
            how = 'single_overlap' if len(hit) == 1 else 'multi_overlap' if hit else 'no_function'
        if scope is None:
            scope = 'function' if sel else ('contract' if r['all_contract'] else 'line')
        # contract chua finding
        ctr = set(f['contract'] for f in sel if f['contract'])
        for c in cs:
            if any(c['start_line'] <= x <= c['end_line'] for x in lines):
                ctr.add(c['name'])
        if r['all_contract'] and not ctr and r['marker_line']:
            nxt = [c for c in cs if c['start_line'] >= r['marker_line']]
            if nxt:
                ctr.add(nxt[0]['name'])
        r['scope'] = scope
        r['match'] = how
        r['contracts'] = sorted(ctr)
        r['functions'] = [{'contract': f['contract'], 'name': f['name'], 'start_line': f['start_line'],
                           'end_line': f['end_line']} for f in sel]

    # ---- index test (contract)
    log('[3] index test contracts')
    tid_info, test_shingles, test_cnorm, bands = [], [], collections.defaultdict(list), collections.defaultdict(list)
    test_keys = set()
    for rel in sorted(T):
        t = T[rel]
        for ci, c in enumerate(t['contracts']):
            tid = len(tid_info)
            tid_info.append((rel, ci))
            c['tid'] = tid
            test_shingles.append(c['shingles'])
            if c['shingles'].size >= MIN_SHINGLES:
                c['sig'] = minhash(c['shingles'])
                for bk in band_keys(c['sig']):
                    bands[bk].append(tid)
            else:
                test_cnorm[c['norm']].append(tid)
        for f in t['functions']:
            if f['key']:
                test_keys.add(f['key'])
    index = {'bands': dict(bands), 'test_shingles': test_shingles, 'test_cnorm': dict(test_cnorm),
             'test_keys': test_keys}
    test_norms = collections.defaultdict(list)
    for rel in sorted(T):
        test_norms[T[rel]['norm']].append(rel)

    # ---- quet train
    tfiles_all, per_root = list_train_files()
    if a.limit_train:
        tfiles_all = tfiles_all[:a.limit_train]
    # buoc 3a: md5 noi dung goc -> chi phan tich 1 ban moi noi dung (cache md5 tuy chon, ket qua khong doi)
    cache = {}
    if a.hash_cache and os.path.exists(a.hash_cache):
        with open(a.hash_cache, encoding='utf-8', errors='replace') as f:
            for line in f:
                c_ = line.rstrip('\n').split('\t')
                if len(c_) > 3 and c_[2].isdigit():
                    cache[c_[1]] = (int(c_[2]), c_[3])
    todo, md5_of = [], {}
    for p in tfiles_all:
        hit_ = cache.get(p)
        if hit_:
            try:
                if os.path.getsize(p) == hit_[0]:
                    md5_of[p] = hit_[1]
                    continue
            except OSError:
                pass
        todo.append(p)
    log(f'[3] {len(tfiles_all)} file train; md5 tu cache {len(md5_of)}, tinh moi {len(todo)}')
    with Pool(a.workers) as pool:
        for p, h, _n in pool.imap(md5_file, todo, chunksize=64):
            if h:
                md5_of[p] = h
    srcs_of_md5 = collections.defaultdict(set)
    first_of_md5 = {}
    train_addrs = collections.defaultdict(set)
    for p in tfiles_all:
        h = md5_of.get(p)
        if not h:
            continue
        srcs_of_md5[h].add(train_source_name(p))
        if h not in first_of_md5:
            first_of_md5[h] = p
        for ad in _ADDR_RE.findall(os.path.basename(p)):
            train_addrs[ad.lower()].add(train_source_name(p))
    tfiles = sorted(first_of_md5.values())
    src_count = collections.Counter(train_source_name(p) for p in tfiles_all if p in md5_of)
    hf_addrs, hf_how = load_hf_addresses(a.hf_addrs)
    log(f'[3] quet {len(tfiles)} noi dung khac nhau voi {a.workers} worker; HF dia chi {len(hf_addrs)} ({hf_how[:40]})')
    norm_hits = collections.defaultdict(set)      # test rel -> train sources (hash)
    c_hits = collections.defaultdict(list)        # tid -> [(J, train path)]
    key_clusters = collections.defaultdict(set)   # key -> train norm hashes
    key_paths = collections.defaultdict(set)
    errors = len(tfiles_all) - len(md5_of)
    md5_by_path = {p: md5_of[p] for p in tfiles}
    _winit(index)   # fork: worker dung chung bo nho (copy-on-write)
    with Pool(a.workers) as pool:
        for i, (path, nh, mh, fk, err) in enumerate(pool.imap(scan_train_file, tfiles, chunksize=16)):
            if err:
                errors += 1
                continue
            srcs = srcs_of_md5[md5_by_path[path]]
            for trel in test_norms.get(nh, ()):
                norm_hits[trel].update(srcs)
            for tid, j in mh:
                for src in srcs:
                    c_hits[tid].append((j, src))
            for k in fk:
                if len(key_clusters[k]) <= LIB_CLUSTERS:
                    key_clusters[k].add(nh)
                key_paths[k].update(srcs)
            if (i + 1) % 20000 == 0:
                log(f'    {i + 1}/{len(tfiles)}')
    lib_keys = {k for k, v in key_clusters.items() if len(v) > LIB_CLUSTERS}
    train_keys = {k for k in key_clusters if k not in lib_keys}
    log(f'    xong; loi doc {errors}; khoa trung {len(key_clusters)} (thu vien {len(lib_keys)})')

    # ---- positives theo ham
    def fid(rel, f):
        return f"{rel}::{f['contract']}::{f['name']}@{f['start_line']}"

    pos = collections.defaultdict(lambda: collections.defaultdict(set))  # rel -> fid -> {classes(accept)}
    pos_primary = collections.defaultdict(lambda: collections.defaultdict(set))
    contract_scope = collections.defaultdict(lambda: collections.defaultdict(set))  # rel -> contract -> classes
    key_contracts = collections.defaultdict(set)  # rel -> contract names chua finding
    ambig = collections.defaultdict(lambda: collections.defaultdict(set))       # M8
    ambig_scope = collections.defaultdict(lambda: collections.defaultdict(set))
    for r in d_rows:
        rel = 'src/' + r['file']
        key_contracts[rel].update(r['contracts'])
        if r['mapping'] != 'strong':
            relc = set(RELATED_SWC.get(r['swc'], [])) | ({r['bccc']} if r['bccc'] else set())
            for f in r['functions']:
                ambig[rel][fid(rel, f)].update(relc)
            if r['scope'] in ('contract', 'line') and relc:
                for c in (r['contracts'] or ['*']):
                    ambig_scope[rel][c].update(relc)
            continue
        for f in r['functions']:
            k = fid(rel, f)
            pos[rel][k].update(r['bccc_accept'])
            pos_primary[rel][k].add(r['bccc'])
        if r['scope'] in ('contract', 'line'):
            for c in (r['contracts'] or ['*']):
                contract_scope[rel][c].update(r['bccc_accept'])
    for r in a_rows:
        if r['status'] in ('function_not_found', 'function_unknown'):
            # M8: khong biet ham nao -> moi file cua thu muc do khong co am WeakAccessMod
            for df in r['dir_files']:
                ambig_scope['src_acv/' + df]['*'].add('WeakAccessMod')
        for f in r['functions']:
            rel = 'src_acv/' + f['file']
            k = fid(rel, f)
            pos[rel][k].update(r['bccc_accept'])
            pos_primary[rel][k].add(r['bccc'])
            key_contracts[rel].add(f['contract'])

    # ---- overlap
    overlap = []
    sealed = set()
    for rel in sorted(T):
        t = T[rel]
        reasons = []
        if rel in norm_hits:
            reasons.append({'method': 'norm_hash', 'train_sources': sorted(norm_hits[rel])})
        addr_here = sorted({x.lower() for x in _ADDR_RE.findall(rel)})
        for ad in addr_here:
            if ad in train_addrs:
                reasons.append({'method': 'address', 'train_sources': sorted(train_addrs[ad])})
            if ad in hf_addrs:
                reasons.append({'method': 'address_hf_parquet', 'train_sources': ['Dataset/verified-smart-contract-code-comments']})
        for c in t['contracts']:
            if c['name'] in key_contracts[rel] and c['tid'] in c_hits:
                hs = c_hits[c['tid']]
                reasons.append({'method': 'minhash_contract', 'contract': c['name'],
                                'max_jaccard': max(j for j, _ in hs), 'train_sources': sorted({s for _, s in hs})})
        fmap = {fid(rel, f): f for f in t['functions']}
        for k in sorted(pos[rel]):
            f = fmap.get(k)
            if f and f['key'] in train_keys:
                reasons.append({'method': 'function_key', 'function': f['name'],
                                'train_sources': sorted(key_paths[f['key']])})
        if reasons:
            overlap.append({'dataset': t['ds'], 'file': rel, 'reasons': reasons})
        else:
            sealed.add(rel)

    # ---- cum (trong bo test): contract J>=0.7, cung norm contract, cung khoa ham duong
    uf = UF()
    by_norm = collections.defaultdict(list)
    tb = collections.defaultdict(list)
    for rel in sorted(T):
        for c in T[rel]['contracts']:
            uf.find(c['tid'])
            by_norm[c['norm']].append(c['tid'])
            if 'sig' in c:
                for bk in band_keys(c['sig']):
                    tb[bk].append(c['tid'])
    for v in by_norm.values():
        for x in v[1:]:
            uf.union(v[0], x)
    seen_pairs = set()
    for v in tb.values():
        for i in range(len(v)):
            for j in range(i + 1, len(v)):
                p = (v[i], v[j])
                if p in seen_pairs or uf.find(v[i]) == uf.find(v[j]):
                    continue
                seen_pairs.add(p)
                if jaccard(test_shingles[v[i]], test_shingles[v[j]]) >= JACCARD_T:
                    uf.union(v[i], v[j])
    key_first = {}
    for rel in sorted(T):
        fmap = {fid(rel, f): f for f in T[rel]['functions']}
        cmap = {c['name']: c['tid'] for c in T[rel]['contracts']}
        for k in sorted(pos[rel]):
            f = fmap.get(k)
            if f and f['key'] and f['contract'] in cmap:
                if f['key'] in key_first:
                    uf.union(key_first[f['key']], cmap[f['contract']])
                else:
                    key_first[f['key']] = cmap[f['contract']]

    def cluster_of(rel, contract):
        for c in T[rel]['contracts']:
            if c['name'] == contract:
                return 'C%06d' % uf.find(c['tid'])
        return 'F:' + T[rel]['norm'][:12]

    # ---- bang ham duong / am
    classes = BCCC12 + EXTRA_CLASSES
    positives, negatives = [], []
    counts = {'dappscan': collections.defaultdict(lambda: [0, set()]),
              'acv': collections.defaultdict(lambda: [0, set()])}
    neg_counts = {'dappscan': collections.Counter(), 'acv': collections.Counter()}
    amb_counts = {'dappscan': collections.Counter(), 'acv': collections.Counter()}
    for rel in sorted(sealed):
        t = T[rel]
        ds = t['ds']
        fmap = {fid(rel, f): f for f in t['functions']}
        for k in sorted(pos[rel]):
            f = fmap.get(k)
            if not f:
                continue
            cl = cluster_of(rel, f['contract'])
            positives.append({'dataset': ds, 'file': rel, 'contract': f['contract'], 'function': f['name'],
                              'start_line': f['start_line'], 'end_line': f['end_line'],
                              'classes_primary': sorted(pos_primary[rel][k]), 'classes_accept': sorted(pos[rel][k]),
                              'cluster': cl, 'label': 'positive',
                              'seen_library_key': bool(f['key'] and f['key'] in lib_keys)})
            for c in pos_primary[rel][k]:
                counts[ds][c][0] += 1
                counts[ds][c][1].add(cl)
        neg_classes = classes if ds == 'dappscan' else ['WeakAccessMod']
        neg_classes = [c for c in neg_classes if c not in ('NonVulnerable', 'ExternalBug')]
        for f in t['functions']:
            k = fid(rel, f)
            bad = set(pos[rel].get(k, set()))
            bad |= contract_scope[rel].get(f['contract'], set()) | contract_scope[rel].get('*', set())
            if f['key'] in train_keys or f['key'] in lib_keys:
                continue  # than ham co trong train -> khong dung lam am
            cl_tid = next((c['tid'] for c in T[rel]['contracts'] if c['name'] == f['contract']), None)
            if cl_tid is not None and cl_tid in c_hits:
                continue  # contract trung voi train
            amb = set(ambig[rel].get(k, set())) | ambig_scope[rel].get(f['contract'], set()) \
                | ambig_scope[rel].get('*', set())
            amb_c = sorted(c for c in neg_classes if c in amb and c not in bad)
            nc = [c for c in neg_classes if c not in bad and c not in amb]
            for c in amb_c:
                amb_counts[ds][c] += 1
            if not nc and not amb_c:
                continue
            negatives.append({'dataset': ds, 'file': rel, 'contract': f['contract'], 'function': f['name'],
                              'start_line': f['start_line'], 'end_line': f['end_line'],
                              'negative_unverified_for': nc, 'ambiguous_for': amb_c,
                              'cluster': cluster_of(rel, f['contract']),
                              'label': 'negative_unverified'})
            for c in nc:
                neg_counts[ds][c] += 1

    # ---- ghi nhan
    d_rows_out = []
    for r in d_rows:
        rr = dict(r)
        rr['file'] = 'src/' + r['file']
        rr['sealed'] = rr['file'] in sealed
        d_rows_out.append(rr)
    a_rows_out = []
    for r in a_rows:
        rr = dict(r)
        rr['functions'] = [dict(f, file='src_acv/' + f['file']) for f in r['functions']]
        rr['sealed'] = bool(rr['functions']) and all(f['file'] in sealed for f in rr['functions'])
        a_rows_out.append(rr)
    swc_table = {k: {'bccc_primary': v[0], 'accept': v[1], 'strength': v[2],
                     'in_bccc12': v[0] in BCCC12} for k, v in sorted(SWC_MAP.items())}
    seen_swc = sorted({r['swc'] for r in d_rows})
    swc_table_full = {'mapped': swc_table,
                      'unmapped_present': [s for s in seen_swc if s not in SWC_MAP],
                      'note': 'strength=weak khong tinh vao so duong chinh; BadRandomness khong thuoc 12 lop BCCC'}
    dump(os.path.join(so, 'swc_mapping.json'), swc_table_full)
    dump(os.path.join(so, 'labels_dappscan_findings.json'), d_rows_out)
    dump(os.path.join(so, 'labels_acv.json'), a_rows_out)
    dump(os.path.join(so, 'positives.json'), positives)
    dump(os.path.join(so, 'negatives_unverified.json'), negatives)
    dump(os.path.join(so, 'overlap.json'), overlap)

    # ---- sealed_hashes.txt (cho builder phia train loai tru)
    sh_lines = set()
    for rel in sorted(T):
        role = 'sealed' if rel in sealed else 'overlap'
        sh_lines.add(f'file_norm_sha1\t{T[rel]["norm"]}\t{role}')
        for ad in sorted({x.lower() for x in _ADDR_RE.findall(rel)}):
            sh_lines.add(f'address\t{ad}\t{role}')
        _nt = re.sub(r'\s+', '', strip_comments(read_text(os.path.join(so, rel))))
        sh_lines.add(f'file_norm_md5\t{hashlib.md5(_nt.encode("utf-8", "surrogateescape")).hexdigest()}\t{role}')
        for c in T[rel]['contracts']:
            if c['name'] in key_contracts[rel]:
                sh_lines.add(f'contract_norm_sha1\t{c["norm"]}\t{role}')
        for k in sorted(pos[rel]):
            f = {fid(rel, f): f for f in T[rel]['functions']}.get(k)
            if f and f['key'] and f['key'] not in lib_keys:
                sh_lines.add(f'function_key\t{f["key"]}\t{role}')
    for rel in sorted(sealed):
        sh_lines.add(f'file_sha256\t{sha256_file(os.path.join(so, rel))}\tsealed')
    # ban goc (co marker) cung phai bi loai khoi train
    for rel in sorted(sealed):
        if rel.startswith('src/'):
            sh_lines.add(f'file_sha256_original\t{sha256_file(os.path.join(DAPP_SRC, "contracts", rel[4:]))}\tsealed')
    for dp, dn, fn in os.walk(so):
        for n in fn:
            p = os.path.join(dp, n)
            rel = os.path.relpath(p, so)
            if (rel.startswith('src' + os.sep) or rel.startswith('src_acv' + os.sep)) and rel.lower().endswith('.sol') \
                    and rel not in T:
                sh_lines.add(f'context_file_norm_sha1\t{norm_hash(read_text(p))}\tcontext')
    with open(os.path.join(so, 'sealed_hashes.txt'), 'w', encoding='utf-8') as f:
        f.write('# kind\thash\trole  (norm = bo comment + bo moi khoang trang, sha1; function_key = '
                'sha1[:20] cua token +delims, xem build_sealed_test.py)\n')
        f.write('\n'.join(sorted(sh_lines)) + '\n')

    # ---- HuangGai
    log('[6] HuangGai')
    hg_files, hg_stats = build_huanggai(ho)
    pos_keys_sealed = set()
    for rel in sealed:
        fmap = {fid(rel, f): f for f in T[rel]['functions']}
        for k in pos[rel]:
            f = fmap.get(k)
            if f and f['key'] and f['key'] not in lib_keys:
                pos_keys_sealed.add(f['key'])
    sealed_key_tids = {c['tid'] for rel in sealed for c in T[rel]['contracts'] if c['name'] in key_contracts[rel]}
    sealed_norms = {T[rel]['norm'] for rel in sealed}
    _winit(index)
    hg_keep, hg_overlap = [], []
    for fe in hg_files:
        p = os.path.join(ho, fe['path'])
        _p, nh, mh, fk, err = scan_train_file(p)
        rs = []
        if nh in sealed_norms:
            rs.append('norm_hash')
        if any(tid in sealed_key_tids for tid, _ in mh):
            rs.append('minhash_contract')
        if set(fk) & pos_keys_sealed:
            rs.append('function_key')
        if rs:
            hg_overlap.append({'path': fe['path'], 'reasons': rs})
            os.remove(p)
        else:
            hg_keep.append(fe)
    hg_mapping = {k: {'primary': v[0], 'accept': v[1]} for k, v in sorted(HG_MAP.items())}
    hg_mapping['contractAffectedByMiners'] = {
        'primary': 'Timestamp | BadRandomness (theo dong)',
        'accept': ['Timestamp', 'BadRandomness'],
        'rule': 'blockhash/coinbase/difficulty/gaslimit/prevrandao -> BadRandomness; '
                'block.timestamp/now/block.number -> Timestamp'}
    dump(os.path.join(ho, 'labels.json'), {'mapping': hg_mapping, 'files': hg_keep,
                                           'source': 'synthetic_injected', 'overlap_removed': hg_overlap,
                                           'origin': 'HuangGai manualCheckDataset, xem ../huanggai/SOURCE.txt',
                                           'note': 'chi dung de TRAIN; comment //inject... da xoa (giu so dong); '
                                                   'chia theo split_group (dia chi host)'})
    hg_counts = collections.defaultdict(lambda: [0, set()])
    for fe in hg_keep:
        for v in fe['vulnerable_lines']:
            if v['bccc']:
                hg_counts[v['bccc']][0] += 1
                hg_counts[v['bccc']][1].add(fe['host_address'])

    # ---- manifest + seal
    def cnt(dd):
        return {c: {'positive_functions': dd[c][0], 'positive_clusters': len(dd[c][1])}
                for c in sorted(dd)}
    file_list = []
    for dp, dn, fn in os.walk(so):
        for n in fn:
            rel = os.path.relpath(os.path.join(dp, n), so)
            if rel.split(os.sep)[0] in ('src', 'src_acv'):
                file_list.append(rel)
    file_list.sort()
    files_meta = []
    for rel in file_list:
        role = 'sealed_item' if rel in sealed else 'overlap_excluded' if rel in T else 'context'
        files_meta.append({'path': rel, 'sha256': sha256_file(os.path.join(so, rel)), 'role': role})
    label_files = ['labels_dappscan_findings.json', 'labels_acv.json', 'positives.json',
                   'negatives_unverified.json', 'overlap.json', 'swc_mapping.json', 'sealed_hashes.txt']
    srcinfo = {}
    for nm in ('dappscan', 'accesscontrol_ase25', 'huanggai'):
        with open(os.path.join(EB, nm, 'SOURCE.txt'), encoding='utf-8') as f:
            srcinfo[nm] = f.read().strip().split('\n')
    manifest = {
        'name': 'sealed_test_v1',
        'built_by': 'build_sealed_test.py',
        'sources': srcinfo,
        'dedup': {'methods': ['norm_hash', f'minhash_contract J>={JACCARD_T} ({MINHASH_PERM} perm, '
                              f'{MINHASH_BANDS} band, {SHINGLE_K}-gram, >= {MIN_SHINGLES} shingle)',
                              f'function_key (+delims, >= {FKEY_MIN_TOKENS} token, bo khoa > {LIB_CLUSTERS} cum)'],
                  'train_files_listed': len(tfiles_all), 'train_unique_contents_scanned': len(tfiles),
                  'train_read_errors': errors,
                  'train_files_by_root': dict(sorted(per_root.items())),
                  'train_files_by_source': dict(sorted(src_count.items())),
                  'hf_parquet_addresses': len(hf_addrs), 'hf_parquet_read': hf_how,
                  'excluded': ['__MACOSX/', '._* (AppleDouble)'] + sorted(os.path.relpath(x, HERE) for x in EXCLUDE_DIRS),
                  'library_keys_ignored': len(lib_keys)},
        'counts': {
            'dappscan': cnt(counts['dappscan']), 'acv': cnt(counts['acv']),
            'negative_unverified_functions': {k: dict(sorted(v.items())) for k, v in neg_counts.items()},
            'ambiguous_functions_M8': {k: dict(sorted(v.items())) for k, v in amb_counts.items()},
            'test_files_total': {'dappscan': sum(1 for r in T if T[r]['ds'] == 'dappscan'),
                                 'acv': sum(1 for r in T if T[r]['ds'] == 'acv')},
            'test_files_sealed': {'dappscan': sum(1 for r in sealed if T[r]['ds'] == 'dappscan'),
                                  'acv': sum(1 for r in sealed if T[r]['ds'] == 'acv')},
            'overlap_files': {'dappscan': sum(1 for o in overlap if o['dataset'] == 'dappscan'),
                              'acv': sum(1 for o in overlap if o['dataset'] == 'acv')},
            'overlap_by_method': dict(sorted(collections.Counter(
                m for o in overlap for m in sorted({x['method'] for x in o['reasons']})).items())),
            'dappscan_findings': dict(sorted(d_stats.items())),
            'dappscan_findings_by_mapping': dict(sorted(collections.Counter(r['mapping'] for r in d_rows).items())),
            'dappscan_findings_by_swc': dict(sorted(collections.Counter(r['swc'] for r in d_rows).items())),
            'dappscan_scope': dict(sorted(collections.Counter(r['scope'] for r in d_rows if r['mapping'] == 'strong').items())),
            'dappscan_match': dict(sorted(collections.Counter(r['match'] for r in d_rows if r['mapping'] == 'strong').items())),
            'dappscan_weak_mapping_sealed_findings': dict(sorted(collections.Counter(
                r['swc'] for r in d_rows_out if r['mapping'] == 'weak' and r['sealed']).items())),
            'acv_rows': dict(sorted(a_stats.items())),
            'positives_seen_library_key': dict(sorted(collections.Counter(
                x['dataset'] for x in positives if x['seen_library_key']).items())),
            'acv_rows_by_source_sealed': dict(sorted(collections.Counter(
                r['source'] for r in a_rows_out if r['sealed']).items())),
        },
        'label_files': {n: sha256_file(os.path.join(so, n)) for n in label_files},
        'files': files_meta,
    }
    dump(os.path.join(so, 'TEST_MANIFEST.json'), manifest)
    hg_manifest = {'counts': {c: {'positive_lines': v[0], 'hosts': len(v[1])} for c, v in sorted(hg_counts.items())},
                   'files_kept': len(hg_keep), 'files_overlap_removed': len(hg_overlap),
                   'stats': dict(sorted(hg_stats.items())),
                   'labels_sha256': sha256_file(os.path.join(ho, 'labels.json'))}
    dump(os.path.join(ho, 'MANIFEST.json'), hg_manifest)

    seal = []
    for dp, dn, fn in os.walk(so):
        for n in fn:
            rel = os.path.relpath(os.path.join(dp, n), so)
            if rel in ('SEAL.sha256', 'EVAL_LOG.md'):
                continue
            seal.append(f'{sha256_file(os.path.join(so, rel))}  ./{rel}')
    seal.sort(key=lambda s: s.split('  ', 1)[1])
    with open(os.path.join(so, 'SEAL.sha256'), 'w', encoding='utf-8') as f:
        f.write('\n'.join(seal) + '\n')
    el = os.path.join(so, 'EVAL_LOG.md')
    if not os.path.exists(el):
        with open(el, 'w', encoding='utf-8') as f:
            f.write('# EVAL_LOG - sealed_test_v1\n\n'
                    'Moi lan MO bo test nay (doc nhan, chay analyzer/mo hinh, tinh metric) phai ghi 1 dong '
                    'TRUOC khi mo: ngay, nguoi, muc dich, commit model/analyzer, lenh. '
                    'Chi danh gia 1 lan cho moi moc phat hanh. Kiem tra niem phong: '
                    '`cd sealed_test_v1 && sha256sum -c --quiet SEAL.sha256`.\n\n'
                    '| ngay | nguoi | muc dich | commit | lenh | ghi chu |\n|---|---|---|---|---|---|\n'
                    f'| (xay dung) | build_sealed_test.py | tao bo test, khong tinh metric | '
                    f'{srcinfo["dappscan"][0]} / {srcinfo["accesscontrol_ase25"][0]} | build_sealed_test.py | '
                    'chi dem so luong |\n')
    log(json.dumps({k: manifest['counts'][k] for k in ('dappscan', 'acv', 'overlap_files', 'test_files_sealed')},
                   indent=1))
    log(json.dumps(hg_manifest['counts'], indent=1))


if __name__ == '__main__':
    main()

#!/usr/bin/env python3
"""
build_dataset_v6.py  (2026-11-12)
================================================================================
BUOC 2 cua external_benchmarks/fixv3_research/PLAN.md: nhan cap dong, khu trung, chia theo khoa ham.

  python3 build_dataset_v6.py --slices external_benchmarks/handlabel_slices_fixv3b \
                              --out external_benchmarks/dataset_v6 [--weak <bccc_slices.csv> [--weak-src DIR]]

Dau vao: thu muc slice cua build_handlabel_slice_testset.py (handlabel_slices.csv, files.json, vocab_run.json,
src/NonVulnerable/). Nhan tay lay tu external_benchmarks/{salzano2025,smartbugs-curated}/line_labels.json.

1. Nhan:  label=1  <=> gold_in_slice (dong vang cung lop nam trong slice_lines; Timestamp chap nhan +-1 dong).
          label=0, weight=1.0 : anchor trong contract Salzano "sach" (groups == ['(sach)'], khong co dong vang nao).
          label=0, weight=0.5 : anchor khac khong co dong vang cung lop trong ham.
          Ham co dong vang cung lop nhung dong do KHONG nam trong slice -> GIU, nhan 0, weight 0.5, gold_outside_slice=1
          (harness bao ca co va khong co cac dong nay; REVIEW_EVAL M2).
          Dong vang khong slice nao cung lop chua -> uncovered_gold.csv (tinh la bo sot khi cham).
          gold_lines.csv: MOI dong vang -> covered / covered_train_only / covered_by_label0_group / conflict / uncovered /
          duplicate_file / excluded_sealed / excluded_bad_file, kem row_id nhom va fold (REVIEW_EVAL B3).
          dedup_members.csv: thanh vien cua moi nhom dedup (file, anchor_line, slice_lines).
0. Loai moi file trung test niem phong (sealed_test_v1/sealed_hashes.txt: sha256, norm hash, contract norm, khoa ham)
   va indep_split_v1/LOCK.json (sha256). Thieu file -> dung, tru khi --no-sealed.
2. Khu trung: (a) file: md5 noi dung da bo moi khoang trang (uu tien ban SmartBugs, bo salzano__smartbugs_curated__);
          bo file co contract tiem (Inject/TokenCheck/EthKeeper/...) va file khong phai Solidity.
          (b) slice: khoa (anchor_vuln_type, sha1(token ids, bo <sos>/<eos>)); nhan = da so gold_in_slice;
          nhom co thieu so >= 1/3 -> conflict=1, bo khoi train va test (fold=-2). Cot dup_count.
3. Chia:  union-find tren file: ho clone MinHash (k=5, 64 perm, Jaccard that >= 0.7) + khoa than ham chung
          (function_keys / eval_token_v2_tfidf, bo VULN_START/END va loai) + khoa KHUON ham (moi ten -> ID; REVIEW_EVAL M1)
          + nhom slice trung.
          Khoa ham / khoa khuon xuat hien o > 20 cum clone = thu vien -> chi train (fold=-1), khong dung de noi nhom.
          StratifiedGroupKFold 5 fold, seed co dinh. Ghi split.json + leak_check.json.
4. --weak: slice BCCC nhan yeu (anchor_tier): A -> 1, N/Safe_* -> 0, B/C bo; chi train (fold=-1);
          bo moi dong/file trung voi GOLD (file hash, clone MinHash, khoa ham khong-thu-vien, chuoi token).
Dau ra: dataset_v6.csv, split.json, leak_check.json, uncovered_gold.csv, excluded_slices.csv, file_dedup.csv,
          MANIFEST.json (md5 dau vao/dau ra, git HEAD, so dem). Tat dinh: chay lai cho md5 giong het.
KHONG chay code contract, chi doc van ban.
================================================================================
"""
import argparse
import collections
import hashlib
import json
import os
import re
import subprocess
import sys

import numpy as np
import pandas as pd

SCRIPT_VERSION = '6.4.12'
REPO = os.environ.get('BUILD_V6_REPO') or os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, REPO)

BCCC_FILES_MAP = 'external_benchmarks/bccc_clean_v1/files_map_DO_NOT_USE_AS_LABEL.json'   # CHI dem chan doan (D63), khong bao gio la nhan
BENCH_DIR = {'salzano': 'external_benchmarks/salzano2025', 'smartbugs': 'external_benchmarks/smartbugs-curated'}
INJECTED_RE = re.compile(r'\b(?:contract|library|interface)\s+(Inject|TokenCheck|EthKeeper|IQNSecondPreICO|ethKeeperCheck|'
                         r'EthSendTest|ICOTransferTester|CheckFunds)\b')
SOL_DECL_RE = re.compile(r'\b(?:contract|library|interface)\s+[A-Za-z_$]')
# tu khoa phai giu nguyen trong khoa ham (PLAN 2.2.4)
REQUIRED_KEEP = ['msg', 'sender', 'tx', 'origin', 'block', 'timestamp', 'now', 'call', 'delegatecall', 'callcode', 'send',
                 'transfer', 'selfdestruct', 'suicide', 'require', 'assert', 'value', 'nonReentrant']
MODIFIER_RE = re.compile(r'\b(only[A-Z_]\w*|nonReentrant)\b')
TIMESTAMP_TOL = {'Timestamp': 1}
CONFLICT_MINORITY = 1 / 3
LIBRARY_CLUSTERS = 20
# khuon ham anchor o > 5 cum clone = khuon thu vien/template (ERC20 transfer/burn...). Chon tu do thanh phan thanh phan lien
# thong (RESEARCH_NOTE_v6.md muc 6): >20 -> nhom lon nhat 21.9%, >10 -> 20.4%, >5 -> 11.8% (402 dong chi-train, 53 duong)
LIBRARY_TEMPLATE_CLUSTERS = 5
MAX_GROUP_FRAC = 0.20
MAX_GROUP_FOLD_SHARE = 0.25   # C107: nhom > 25% co mau 1 fold trung binh -> nhom ap dao

# khoa KHUON ham (moi ten -> ID), giong checker doc lap cua REVIEW_EVAL M1
_T_STR = re.compile(r'"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'')
_T_TOK = re.compile(r'[A-Za-z_$][\w$]*|\d[\w.]*|==|!=|<=|>=|&&|\|\||\+\+|--|\+=|-=|\*=|/=|\*\*|<<|>>|=>|[^\s]')
_T_KW = set('''pragma solidity contract library interface function modifier constructor fallback receive event struct enum mapping
public private internal external view pure payable constant returns return if else for while do break continue throw emit new delete
memory storage calldata uint int uint8 uint256 int256 address bool string bytes bytes32 byte var msg sender value tx origin block timestamp
now number call delegatecall callcode send transfer selfdestruct suicide require assert revert this super is using true false
gas gasleft balance keccak256 sha3 sha256 ecrecover blockhash'''.split())


def template_key(code):
    t = ['ID' if (re.match(r'[A-Za-z_$]', x) and x not in _T_KW and x != 'STR') else ('NUM' if x[0].isdigit() else x)
         for x in _T_TOK.findall(_T_STR.sub('STR', code))]
    return sha1(' '.join(t))


# niem phong / LOCK
SEALED_HASHES = 'external_benchmarks/sealed_test_v1/sealed_hashes.txt'
LOCK_JSON = 'external_benchmarks/indep_split_v1/LOCK.json'
DEV_JSON = 'external_benchmarks/indep_split_v1/DEV.json'
FN_MIN_TOKENS = 20
PROBE_GOLD_SRC = 'external_benchmarks/handlabel_slices_fixv3b/src/NonVulnerable'   # probe L101 doc nguon gold o day (da khoa)
WEAK_JOIN_MIN = 0.95
# D111/M1: slice chi duoc chap nhan khi chay bang ma da kiem (tien to md5 cua CODE_MD5.txt cua lan chay)
PIPELINE_CODE_MD5_ALLOW = {'924c08a7': 'merged_v3', '94f50665': 'merged_v4'}
D108_DROP_COLS = ('original_code_length', 'sliced_code_length', 'struct_code_length')   # dem ca ky tu chu thich -> bo
C113_PID_WHITELIST = {'DOS_N1', 'DOS_N2', 'DOS_N4'}   # C113: am DoS/Gas duy nhat duoc vao v6 (can DOS_V2_EMIT_NEG=1, merged_v5)   # ke hoach muc 9: moi loai nhan yeu (ke ca Safe_*) phai noi duoc >= 95% vao slice, khong thi dung
# D10: weak_train_v1 (CEM) bi cam cho train (cong loi tat truot) -> chi dung kiem tra duong ong (--plumbing-check)
BANNED_WEAK_LABEL_MD5 = {'75b576a5d040242ff6b75934bd940748': 'weak_train_v1 (D10)'}     # ham ngan hon -> khong dung de noi nhom (getter tam thuong), giong build_sealed_test

# MinHash (nhu build_locked_split.py nhung hash on dinh, khong dung hash() cua Python)
SHINGLE_K, NUM_PERM, NUM_BANDS = 5, 64, 16
ROWS = NUM_PERM // NUM_BANDS
M31 = (1 << 31) - 1
JACCARD_T = 0.7
_COMMENT = re.compile(r'//[^\n]*|/\*.*?\*/', re.S)
_STRING = re.compile(r'"[^"\n]*"|\'[^\'\n]*\'')
_TOKEN = re.compile(r'[A-Za-z_]\w*|[^\s]')


# ----------------------------------------------------------------------------- tien ich
def md5_file(p):
    h = hashlib.md5()
    with open(p, 'rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''):
            h.update(b)
    return h.hexdigest()


def sha1(s):
    return hashlib.sha1(s.encode('utf-8')).hexdigest()


def lines_of(s):
    out = []
    for x in str(s).split(','):
        x = x.strip()
        if x and x != 'nan':
            try:
                out.append(int(float(x)))
            except ValueError:
                pass
    return out


def git_head():
    try:
        return subprocess.run(['git', '-c', 'safe.directory=*', '-C', REPO, 'rev-parse', 'HEAD'],
                              capture_output=True, text=True, check=True).stdout.strip()
    except Exception:
        return None


PROJECT_MODULES = ('function_keys', 'eval_token_v2_tfidf', 'train_gold_slices', 'build_sealed_test')


def module_provenance():
    """__file__ + md5 cua moi module du an da nap; dung neu module khong nam trong REPO (bay sys.path D2)."""
    out = {'build_dataset_v6': {'file': os.path.abspath(__file__), 'md5': md5_file(os.path.abspath(__file__))}}
    for m in PROJECT_MODULES:
        mod = sys.modules.get(m)
        if mod is None:
            continue
        f = os.path.abspath(mod.__file__)
        if os.path.dirname(f) != REPO:
            raise SystemExit(f'module {m} nap tu {f}, khong phai {REPO} (bay sys.path)')
        out[m] = {'file': f, 'md5': md5_file(f)}
    return out


def git_state(files):
    """HEAD + dirty flag cho tung file du an (so voi HEAD)."""
    st = {}
    for f in files:
        try:
            r = subprocess.run(['git', '-c', 'safe.directory=*', '-C', REPO, 'status', '--porcelain', '--', f],
                               capture_output=True, text=True, check=True).stdout.strip()
            st[os.path.relpath(f, REPO)] = r[:2].strip() or 'clean'
        except Exception:
            st[os.path.relpath(f, REPO)] = 'unknown'
    return st


class UF:
    def __init__(self, items):
        self.p = {x: x for x in items}

    def find(self, x):
        while self.p[x] != x:
            self.p[x] = self.p[self.p[x]]
            x = self.p[x]
        return x

    def union(self, a, b):
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            if rb < ra:
                ra, rb = rb, ra
            self.p[rb] = ra          # goc = ten nho nhat -> on dinh


# ----------------------------------------------------------------------------- MinHash
def _stable_h(s):
    return int.from_bytes(hashlib.blake2b(s.encode('utf-8'), digest_size=8).digest(), 'little') & M31


def shingle_set(code):
    toks = _TOKEN.findall(_STRING.sub('"', _COMMENT.sub(' ', code)))
    if len(toks) < SHINGLE_K:
        return {_stable_h(' '.join(toks))} if toks else set()
    return {_stable_h(' '.join(toks[i:i + SHINGLE_K])) for i in range(len(toks) - SHINGLE_K + 1)}


_RNG = np.random.RandomState(20261112)
_PA = _RNG.randint(1, M31, size=NUM_PERM).astype(np.int64)
_PB = _RNG.randint(0, M31, size=NUM_PERM).astype(np.int64)


def minhash(sh):
    if not sh:
        return np.full(NUM_PERM, M31, dtype=np.int64)
    arr = np.fromiter(sorted(sh), dtype=np.int64, count=len(sh))
    return ((_PA[None, :] * arr[:, None] + _PB[None, :]) % M31).min(axis=0)


def jaccard(a, b):
    if not a and not b:
        return 1.0
    return len(a & b) / len(a | b)


def band_keys(sig):
    return [(b, tuple(sig[b * ROWS:(b + 1) * ROWS].tolist())) for b in range(NUM_BANDS)]


def clone_pairs(names, sh, sig):
    """Cap file (a<b) co Jaccard that >= JACCARD_T trong so ung vien LSH."""
    buckets = collections.defaultdict(list)
    for n in names:
        for k in band_keys(sig[n]):
            buckets[k].append(n)
    seen, pairs = set(), []
    for k in sorted(buckets):
        m = buckets[k]
        if len(m) < 2:
            continue
        cand = [(m[i], m[j]) for i in range(len(m)) for j in range(i + 1, len(m))] if len(m) <= 200 else [(m[0], x) for x in m[1:]]
        for a, b in cand:
            a, b = min(a, b), max(a, b)
            if (a, b) in seen:
                continue
            seen.add((a, b))
            if jaccard(sh[a], sh[b]) >= JACCARD_T:
                pairs.append((a, b))
    return sorted(pairs)


# ----------------------------------------------------------------------------- khoa ham
def function_span(lines, anchor_line):
    """(start, end) 1-based cua ham chua anchor; giong het eval_token_v2_tfidf.function_source."""
    import eval_token_v2_tfidf as E
    a = min(max(anchor_line - 1, 0), len(lines) - 1)
    start = a
    while start > 0 and not E._FUNC_RE.search(lines[start]):
        start -= 1
    end = None
    if E._FUNC_RE.search(lines[start]):
        depth, seen = 0, False
        for i in range(start, len(lines)):
            depth += lines[i].count('{') - lines[i].count('}')
            seen = seen or '{' in lines[i]
            if (seen and depth <= 0) or (not seen and ';' in lines[i]):
                end = i
                break
    if end is None or end < a:
        start, end = max(a - 15, 0), min(a + 15, len(lines) - 1)
    return start + 1, end + 1


class KeyMaker:
    """khoa T6 (function_keys.slice_keys: than ham + VULN_START + loai) va khoa than ham (khong VULN, khong loai)."""

    def __init__(self, keep):
        import eval_token_v2_tfidf as E
        self.E, self.keep, self.cache = E, keep, {}

    def lines(self, path):
        if path not in self.cache:
            with open(path, encoding='utf-8', errors='replace') as f:
                self.cache[path] = self.E._COMMENT_RE.sub(lambda m: re.sub(r'[^\n]', ' ', m.group()), f.read()).split('\n')
        return self.cache[path]

    def keys(self, path, line, vtype):
        L = self.lines(path)
        src = self.E.function_source(L, line)
        t6 = ' '.join(self.E.tokenize(src, self.keep, '+delims')) + '||' + str(vtype)
        body = ' '.join(self.E.tokenize(src.replace(' VULN_START ', ' ').replace(' VULN_END ', ' '), self.keep, '+delims'))
        s, e = function_span(L, line)
        plain = src.replace(' VULN_START ', ' ').replace(' VULN_END ', ' ')
        return sha1(t6), sha1(body), template_key(plain), s, e


# ----------------------------------------------------------------------------- doc dau vao
def read_text(p):
    with open(p, encoding='utf-8', errors='replace') as f:
        return f.read()


def file_filter(names, src):
    """-> {name: (norm_hash, bad_reason or '')}"""
    out = {}
    for n in names:
        s = read_text(os.path.join(src, n))
        reason = ''
        if INJECTED_RE.search(s):
            reason = 'injected_contract_name'
        elif re.fullmatch(r'[\d\s.,;:xa-fA-F-]*', s) or not SOL_DECL_RE.search(_COMMENT.sub(' ', s)):
            reason = 'not_solidity_or_number_only'
        out[n] = (hashlib.md5(re.sub(r'\s+', '', s).encode('utf-8')).hexdigest(), reason)
    return out


def load_sealed(no_sealed, roles=None):
    """-> (dict loai -> set hash, mo ta). Dung neu thieu file, tru khi --no-sealed. roles: chi lay cac vai tro nay
    (None = moi vai tro). Vai tro 'overlap' = file test DA BI LOAI khoi bo niem phong vi trung kho train -> ban train
    giu lai khong gay ro ri vao bo niem phong."""
    H = collections.defaultdict(set)
    info = {}
    p = os.path.join(REPO, SEALED_HASHES)
    if os.path.exists(p):
        with open(p, encoding='utf-8') as f:
            for ln in f:
                if ln.startswith('#'):
                    continue
                parts = ln.rstrip('\n').split('\t')
                if roles is not None and (len(parts) < 3 or parts[2] not in roles):
                    continue
                if len(parts) >= 2 and parts[1]:
                    H[parts[0]].add(parts[1].lower() if parts[0] == 'address' else parts[1])
        info['sealed_hashes'] = {'path': SEALED_HASHES, 'md5': md5_file(p), 'roles_used': sorted(roles) if roles else 'all',
                                 'counts': {k: len(v) for k, v in sorted(H.items())}}
    elif no_sealed:
        info['sealed_hashes'] = 'MISSING (--no-sealed)'
    else:
        raise SystemExit(f'thieu {SEALED_HASHES}; them --no-sealed neu chu y bo qua')
    import build_sealed_test as BST
    for tag, rel in (('lock', LOCK_JSON), ('dev', DEV_JSON)):
        q = os.path.join(REPO, rel)
        if not os.path.exists(q):
            if no_sealed:
                info[f'indep_{tag}'] = 'MISSING (--no-sealed)'
                continue
            raise SystemExit(f'thieu {rel}; them --no-sealed neu chu y bo qua')
        L = json.load(open(q, encoding='utf-8'))
        n_norm = 0
        for f in L['files']:
            for k in ('sha256', 'orig_sha256'):
                if f.get(k):
                    H[f'indep_{tag}_sha256'].add(f[k])
            op = os.path.join(REPO, f.get('orig_path', ''))
            if f.get('orig_path') and os.path.isfile(op):   # chi BAM noi dung, khong doc nhan
                H[f'indep_{tag}_norm'].add(BST.norm_hash(BST.read_text(op)))
                n_norm += 1
        info[f'indep_{tag}'] = {'path': rel, 'md5': md5_file(q), 'n_files': len(L['files']), 'n_norm_hashed': n_norm}
    return H, info


SCAN_EXCLUDED_DIRS = ('_runs', 'erebus')


def scanned_at_seal(path):
    """Quy tac README_TRAIN_SIDE.md: giu file trung vai tro 'overlap' CHI KHI file nam duoi goc da quet luc niem phong
    (external_benchmarks, tru _runs/erebus) va ton tai TRUOC khi sealed_hashes.txt duoc ghi."""
    p = os.path.abspath(path)
    eb = os.path.join(REPO, 'external_benchmarks') + os.sep
    seal = os.path.join(REPO, SEALED_HASHES)
    if not p.startswith(eb) or not os.path.exists(seal) or not os.path.exists(p):
        return False
    if any(part in SCAN_EXCLUDED_DIRS for part in os.path.relpath(p, eb).split(os.sep)):
        return False
    return os.path.getmtime(p) < os.path.getmtime(seal)


def overlap_unscanned(names, src_of, H_all, already):
    """File trung hash vai tro bat ky (ke ca overlap) ma KHONG thuoc kho da quet -> phai loai."""
    hit = sealed_match([n for n in names if n not in already], None, H_all, src_of=src_of)
    return {n: 'overlap_unscanned:' + w for n, w in hit.items() if not scanned_at_seal(src_of(n))}


def sealed_match(names, src, H, src_of=None):
    """-> {name: ly do} cho file trung voi test niem phong / LOCK (sha256 tho, norm hash, contract norm, khoa ham)."""
    if not H:
        return {}
    import build_sealed_test as BST
    keep = BST.keep_words()
    out = {}
    addr_re = re.compile(r'0x[0-9a-fA-F]{40}')
    for n in names:
        p = src_of(n) if src_of else os.path.join(src, n)
        raw = hashlib.sha256(open(p, 'rb').read()).hexdigest()
        why = []
        if H.get('address') and any(x.lower() in H['address'] for x in addr_re.findall(n)):
            why.append('sealed_address')
        for tag in ('lock', 'dev'):
            if raw in H.get(f'indep_{tag}_sha256', ()):
                why.append(f'indep_{tag}_sha256')
        if raw in H.get('file_sha256', ()) or raw in H.get('file_sha256_original', ()):
            why.append('sealed_file_sha256')
        if any(k in H for k in ('file_norm_sha1', 'file_norm_md5', 'contract_norm_sha1', 'function_key', 'context_file_norm_sha1',
                            'indep_lock_norm', 'indep_dev_norm')):
            txt = BST.read_text(p)
            nh, cs, fs = BST.analyse_text(txt, keep)
            if H.get('file_norm_md5'):
                nm = hashlib.md5(re.sub(r'\s+', '', BST.strip_comments(txt)).encode('utf-8', 'surrogateescape')).hexdigest()
                if nm in H['file_norm_md5']:
                    why.append('sealed_file_norm_md5')
            if nh in H.get('file_norm_sha1', ()):
                why.append('sealed_file_norm')
            if nh in H.get('context_file_norm_sha1', ()):
                why.append('sealed_context_file_norm')
            for tag in ('lock', 'dev'):
                if nh in H.get(f'indep_{tag}_norm', ()):
                    why.append(f'indep_{tag}_norm')
            if any(c['norm'] in H.get('contract_norm_sha1', ()) for c in cs):
                why.append('sealed_contract_norm')
            if any(f['key'] and f['key'] in H.get('function_key', ()) for f in fs):
                why.append('sealed_function_key')
        if why:
            out[n] = '|'.join(why)
    return out


def file_functions(path):
    """D110: moi ham >= FN_MIN_TOKENS token -> (dong dau, dong cuoi, khoa exact (bo khoang trang), khoa khuon)."""
    import bisect
    import build_sealed_test as BST
    text = BST.read_text(path)
    nc = BST.strip_comments(text)
    _, fns = BST.parse_structure(text)
    starts = [0] + [i + 1 for i, ch in enumerate(nc) if ch == '\n']
    out = []
    for f in fns:
        code = nc[f['start']:f['end'] + 1]
        if len(_T_TOK.findall(code)) >= FN_MIN_TOKENS:
            out.append((bisect.bisect_right(starts, f['start']), bisect.bisect_right(starts, f['end']),
                        sha1(re.sub(r'\s+', '', code)), template_key(code)))
    return out


def anchor_fn_keys(path, line, cache):
    """(exact, khuon) cua ham ngan nhat chua dong anchor, hoac (None, None)."""
    if path not in cache:
        cache[path] = file_functions(path)
    best = None
    for s_, e_, ex, tm in cache[path]:
        if s_ <= line <= e_ and (best is None or e_ - s_ < best[1] - best[0]):
            best = (s_, e_, ex, tm)
    return (best[2], best[3]) if best else (None, None)


def file_function_templates(names, src):
    """-> {file: set(khoa khuon cua MOI ham >= FN_MIN_TOKENS token)} (parse_structure cua build_sealed_test)."""
    import build_sealed_test as BST
    out = {}
    for n in names:
        text = BST.read_text(os.path.join(src, n))
        nc = BST.strip_comments(text)
        _, fns = BST.parse_structure(text)
        ks = set()
        for f in fns:
            code = nc[f['start']:f['end'] + 1]
            if len(_T_TOK.findall(code)) >= FN_MIN_TOKENS:
                ks.add(template_key(code))
        out[n] = ks
    return out


def pipeline_tag(slice_dir, code_md5_file=None):
    """D111/M1: tim tag ma pipeline cua mot thu muc slice. Nguon: --pipeline-code-md5 FILE (md5 cua file CODE_MD5) hoac dong
    'CODE_MD5 OK (xxxxxxxx)' trong meta.txt / run.log canh thu muc slice hoac trong <dir>_meta/run.log."""
    if code_md5_file:
        return md5_file(code_md5_file)[:8], f'--pipeline-code-md5 {os.path.relpath(os.path.abspath(code_md5_file), REPO)}'
    d = os.path.abspath(slice_dir)
    cands = [os.path.join(d, 'meta.txt'), os.path.join(d, 'run.log'), d.rstrip(os.sep) + '_meta/run.log',
             os.path.join(os.path.dirname(d), 'meta.txt'), os.path.join(os.path.dirname(d), 'run.log'),
             os.path.dirname(d).rstrip(os.sep) + '_meta/run.log']
    for c in cands:
        if os.path.isfile(c):
            m = re.search(r'CODE_MD5 OK \(([0-9a-f]{8})\)', open(c, encoding='utf-8', errors='replace').read())
            if m:
                return m.group(1), os.path.relpath(c, REPO)
    return None, 'not found'


def file_no_ast(rows, compile_json=None):
    """D63: tap file KHONG co AST day du (khong co AST, hoac bi cat window vi bien dich hong). Nguon theo thu tu uu tien:
    cot ast_ok/compile_ok trong slice -> --compile-status json (file -> bool) -> proxy: file khong co slice 'pdg' nao.
    Parse-only: TAT. -> (set file khong AST, ten nguon)"""
    files = sorted(set(rows['file_name']))
    for col in ('ast_ok', 'compile_ok'):
        if col in rows.columns and rows[col].notna().any():
            v = pd.to_numeric(rows[col], errors='coerce')
            mn = v.groupby(rows['file_name']).min()          # NaN bi bo qua; file chi co NaN -> NaN (khong danh dau)
            unknown = sorted(f for f in files if pd.isna(mn.get(f, np.nan)))
            return {f for f in files if mn.get(f, 1) == 0}, f'column {col} (files with no value: {len(unknown)})'
    if compile_json:
        cs = json.load(open(compile_json, encoding='utf-8'))
        miss = [f for f in files if f not in cs]
        if miss:
            raise SystemExit(f'--compile-status thieu {len(miss)} file (vd {miss[:3]})')
        return {f for f in files if not cs[f]}, f'compile-status json {os.path.basename(compile_json)} md5 {md5_file(compile_json)}'
    if 'slice_method' in rows.columns and rows['slice_method'].notna().any():
        has_pdg = rows.groupby('file_name')['slice_method'].agg(lambda x: bool((x.astype(str) == 'pdg').any()))
        return {f for f in files if not has_pdg.get(f, False)}, 'proxy: file has no pdg slice'
    raise SystemExit('--exclude-no-ast: khong co ast_ok/compile_ok, --compile-status hay slice_method de xac dinh file khong AST')


_SPAN_PUN = {'<BLOCK>', '<PUNC>', '<PAREN>', '{', '}', '(', ')', ';', ',', '.'}


def blockspan_counts(df, vocab_path):
    """D67 (logic cua review_pipeline/tools/blockspan.py): phan loai doan VULN_START..VULN_END cua moi anchor slice."""
    tok = {v: k for k, v in json.load(open(vocab_path, encoding='utf-8'))['TOKEN'].items()}
    cnt, ex = collections.Counter(), []
    for f, al, t, ind in zip(df['file_name'], df['anchor_line'], df['anchor_vuln_type'], df['indices']):
        sq = [tok.get(int(x), '?') for x in str(ind).split(',') if x.strip().lstrip('-').isdigit()]
        if 'VULN_START' not in sq or 'VULN_END' not in sq:
            kind = 'no_marker'
        else:
            sp = sq[sq.index('VULN_START') + 1:sq.index('VULN_END')]
            kind = 'empty' if not sp else 'block_only' if sp == ['<BLOCK>'] else 'punct_only' if all(x in _SPAN_PUN for x in sp) else 'ok'
        cnt[kind] += 1
        if kind in ('empty', 'block_only', 'punct_only') and len(ex) < 10:
            ex.append(f'{f}:{al}:{t}:{kind}')
    bad = cnt['empty'] + cnt['block_only'] + cnt['punct_only']
    return {'slices': int(len(df)), 'counts': dict(sorted(cnt.items())), 'bad_span': int(bad), 'examples': ex}


def blockspan_kinds(df, vocab_path):
    """D117: loai doan VULN cho TUNG dong (cung logic blockspan_counts): ok / empty / block_only / punct_only / no_marker."""
    tok = {v: k for k, v in json.load(open(vocab_path, encoding='utf-8'))['TOKEN'].items()}
    out = []
    for ind in df['indices']:
        sq = [tok.get(int(x), '?') for x in str(ind).split(',') if x.strip().lstrip('-').isdigit()]
        if 'VULN_START' not in sq or 'VULN_END' not in sq:
            out.append('no_marker')
            continue
        sp = sq[sq.index('VULN_START') + 1:sq.index('VULN_END')]
        out.append('empty' if not sp else 'block_only' if sp == ['<BLOCK>'] else 'punct_only' if all(x in _SPAN_PUN for x in sp) else 'ok')
    return out


def shortcut_probe(df, label_col, group_col, fold_col=None, n_boot=1000, seed=0):
    """D63: hoi quy logistic CHI tren [is_window, compile_ok] -> nhan; AUC OOF + KTC 95% bootstrap theo cum."""
    from sklearn.linear_model import LogisticRegression
    from sklearn.metrics import roc_auc_score
    from sklearn.model_selection import GroupKFold
    d = df.reset_index(drop=True)
    y = d[label_col].astype(int).values
    if len(set(y)) < 2:
        return {'n': int(len(d)), 'auc': None, 'note': 'single class'}
    X = d[['is_window', 'compile_ok']].astype(float).values
    if len(np.unique(X, axis=0)) < 2:
        # dac trung hang so tren ca quan the: khong co thong tin -> AUC = 0.5 theo dinh nghia. (Neu de mo hinh chi-chan-tren
        # theo tung fold, ty le duong khac nhau giua cac fold tao AUC gia != 0.5.)
        return {'n': int(len(d)), 'pos_rate': round(float(y.mean()), 4), 'window_rate': round(float(X[:, 0].mean()), 4),
                'compile_ok_rate': round(float(X[:, 1].mean()), 4), 'auc': 0.5, 'ci95': [0.5, 0.5], 'n_boot_valid': 0,
                'ci_contains_0.5': True, 'note': 'features constant over the population: no information'}
    oof = np.full(len(d), np.nan)
    if fold_col is not None:
        splits = [(np.where(d[fold_col] != k)[0], np.where(d[fold_col] == k)[0]) for k in sorted(d[fold_col].unique())]
    else:
        splits = list(GroupKFold(n_splits=5).split(X, y, d[group_col].values))
    for tr, te in splits:
        if len(set(y[tr])) < 2 or len(np.unique(X[tr], axis=0)) < 2:
            oof[te] = float(y.mean())   # mot hang so CHUNG cho moi fold suy bien (tranh AUC gia do ty le duong tung fold)
        else:
            m = LogisticRegression(solver='lbfgs').fit(X[tr], y[tr])
            oof[te] = m.predict_proba(X[te])[:, 1]
    auc = float(roc_auc_score(y, oof))
    g = d[group_col].astype(str).values
    ug = np.array(sorted(set(g)))
    idx = {k: np.where(g == k)[0] for k in ug}
    rng = np.random.RandomState(seed)
    bs = []
    for _ in range(n_boot):
        sel = np.concatenate([idx[k] for k in rng.choice(ug, size=len(ug), replace=True)])
        if len(set(y[sel])) == 2:
            bs.append(roc_auc_score(y[sel], oof[sel]))
    lo, hi = (float(np.percentile(bs, 2.5)), float(np.percentile(bs, 97.5))) if bs else (None, None)
    return {'n': int(len(d)), 'pos_rate': round(float(y.mean()), 4), 'window_rate': round(float(X[:, 0].mean()), 4),
            'compile_ok_rate': round(float(X[:, 1].mean()), 4), 'auc': round(auc, 4),
            'ci95': [round(lo, 4), round(hi, 4)] if lo is not None else None, 'n_boot_valid': len(bs),
            'ci_contains_0.5': bool(lo is not None and lo <= 0.5 <= hi)}


def seq_hash(ind, drop):
    ids = [x.strip() for x in str(ind).split(',') if x.strip() and x.strip() not in drop]
    return sha1(','.join(ids)), len(ids)


def special_ids(vocab_path):
    T = json.load(open(vocab_path, encoding='utf-8'))['TOKEN']
    return {str(T[k]) for k in ('<sos>', '<eos>') if k in T}


def corpus_modifiers(names, src):
    found = set()
    for n in names:
        found |= set(MODIFIER_RE.findall(read_text(os.path.join(src, n))))
    return found


# ----------------------------------------------------------------------------- dedup slice
def dedup_slices(rows, source, weight_agg='max', conflict_min=None):
    """rows: DataFrame da co label, weight, cac khoa. -> (DataFrame 1 dong/nhom, map (loai, seq) -> row_id)."""
    rows = rows.sort_values(['file_name', 'anchor_line', 'anchor_vuln_type', '_ord'], kind='mergesort')
    reps = []
    for key, g in rows.groupby(['anchor_vuln_type', 'seq_sha1'], sort=True):
        n = len(g)
        n1 = int(g['label'].sum())
        maj = 1 if n1 * 2 >= n else 0
        minority = min(n1, n - n1) / n
        pick = g[g['label'] == maj]
        r = pick.iloc[0].copy()
        r['dup_count'] = n
        r['dup_pos'] = n1
        r['dup_files'] = int(g['file_name'].nunique())
        thr = CONFLICT_MINORITY if conflict_min is None else conflict_min
        r['conflict'] = int(minority >= thr - 1e-12 and minority > 0)
        r['label'] = maj
        r['weight'] = float(pick['weight'].sum() if weight_agg == 'sum' else pick['weight'].max())
        r['_member_files'] = tuple(sorted(set(g['file_name'])))
        r['_member_body'] = tuple(sorted(set(g['body_key'])))
        r['_member_t6'] = tuple(sorted(set(g['t6_key'])))
        r['gold_outside_slice'] = int(maj == 0 and bool(pick['gold_outside_slice'].astype(int).any()))
        if r['gold_outside_slice'] and weight_agg == 'max':
            r['weight'] = min(r['weight'], 0.5)      # khong bao gio la "am chac chan" (REVIEW_EVAL 6 M2)
        r['source'] = source
        r['row_id'] = sha1(f"{source}|{r['file_name']}|{r['anchor_line']}|{r['anchor_vuln_type']}|{r['seq_sha1']}")[:16]
        reps.append(r)
    out = pd.DataFrame(reps).reset_index(drop=True)
    return out, {(t, q): rid for t, q, rid in zip(out['anchor_vuln_type'], out['seq_sha1'], out['row_id'])}


# ----------------------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--slices', required=True)
    ap.add_argument('--csv', default='handlabel_slices.csv')
    ap.add_argument('--out', required=True)
    ap.add_argument('--weak', default=None, help='CSV slice BCCC co cot anchor_tier (nhan yeu, chi train)')
    ap.add_argument('--weak-src', default=None, help='mac dinh: <thu muc cha cua --weak>/src/NonVulnerable '
                                                     'hoac <thu muc --weak>/src/NonVulnerable')
    ap.add_argument('--weak-weight', type=float, default=0.5, help='chi dung khi KHONG co cot weight')
    ap.add_argument('--weak-labels', default=None, help='weak_labels_v1/weak_train_v1.csv: nhan + trong so CEM, join vao --weak')
    ap.add_argument('--weak-weight-scale', type=float, default=1.0, help='nhan (khong ghi de) cot weight cua nhan yeu')
    ap.add_argument('--weak-source', default='bccc_weak')
    ap.add_argument('--folds', type=int, default=5)
    ap.add_argument('--seed', type=int, default=42)
    ap.add_argument('--dominant-groups', choices=['train_only', 'flag'], default='train_only',
                    help='nhom > 25%% fold trung binh: chi train (mac dinh) hoac giu trong CV va chi gan co dominant_group')
    ap.add_argument('--overwrite', action='store_true', help='cho phep ghi vao thu muc khong rong (mac dinh: tu choi)')
    ap.add_argument('--dev-slices', action='store_true',
                    help='D67: cho phep slice KHONG phai merged_v3 de thu (cong block-span chi ghi, khong dung); khong doi dau ra')
    ap.add_argument('--pipeline-code-md5', default=None,
                    help='D111: file CODE_MD5.txt cua lan chay slice GOLD (khi thu muc slice khong co meta/run.log)')
    ap.add_argument('--weak-pipeline-code-md5', default=None, help='nhu tren cho slice nhan yeu')
    ap.add_argument('--dapt-export', default=None,
                    help='D110: thu muc .sol (vd BCCC src) -> dapt_corpus.csv: danh sach file da khu trung voi vang danh gia')
    ap.add_argument('--exclude-no-ast', action='store_true',
                    help='D63: bo khoi phia TRAIN moi file khong co AST day du (gold: train_excluded_no_ast=1, van cham o fold; weak: bo)')
    ap.add_argument('--compile-status', default=None, help='json file -> bool (bien dich day du) cho GOLD, khi slice khong co cot ast_ok')
    ap.add_argument('--weak-compile-status', default=None, help='json file -> bool cho nhan yeu (BCCC)')
    ap.add_argument('--sealed-roles', default='sealed,context',
                    help="vai tro trong sealed_hashes.txt dung de loai ('all' = ca overlap). Mac dinh sealed,context")
    ap.add_argument('--weak-dedup-weight', choices=['sum', 'max'], default='max',
                    help='trong so nhom slice trung cua nhan yeu: max = giu trong so tang (v2, mac dinh); sum = cong (CEM v1)')
    ap.add_argument('--plumbing-check', action='store_true',
                    help='ban dung chi de kiem duong ong (vd voi nhan yeu bi cam) -> MANIFEST/DATASHEET ghi KHONG DUNG DE TRAIN')
    ap.add_argument('--no-sealed', action='store_true', help='cho phep chay khi chua co sealed_hashes.txt / LOCK.json')
    a = ap.parse_args()
    # D15: tat dinh tuyet doi (thu tu set/dict cua str phu thuoc PYTHONHASHSEED)
    # va LUON chay co lap (-I, D2): khong nap module tu cwd
    if os.environ.get('PYTHONHASHSEED') != '0' or not sys.flags.isolated:
        argv = list(getattr(sys, 'orig_argv', [])) or [sys.executable] + sys.argv
        argv[0] = sys.executable
        if not sys.flags.isolated:
            argv.insert(1, '-I')
        os.execve(sys.executable, argv, dict(os.environ, PYTHONHASHSEED='0'))
    S = a.slices
    # D67: khong bao gio dung slice v5 (pipeline lech toa do) hay ban dung v5sealed; ban chinh thuc chi tu merged_v3
    for pth in (a.slices, a.weak):
        if pth and any(x in os.path.abspath(pth) for x in ('handlabel_slices_v5', 'v5sealed', 'v5dry')):
            raise SystemExit(f'D67: dau vao v5 bi cam ({pth})')
    pipe = {}
    for role, pth, cm in (('gold', a.slices, a.pipeline_code_md5), ('weak', a.weak, a.weak_pipeline_code_md5)):
        if not pth:
            continue
        tag, where = pipeline_tag(pth if role == 'gold' else os.path.dirname(os.path.abspath(pth)), cm)
        pipe[role] = {'tag': tag, 'source': where, 'allowed': PIPELINE_CODE_MD5_ALLOW.get(tag)}
        if tag not in PIPELINE_CODE_MD5_ALLOW and not a.dev_slices:
            raise SystemExit(f'D111/M1: slice {role} ({pth}) khong co tag ma pipeline duoc phep (tag={tag}, {where}); '
                             f'cho phep: {PIPELINE_CODE_MD5_ALLOW}. --dev-slices chi de thu (cong van bat)')
    # D50: erebus bi loai khoi dataset v6
    for pth in (a.slices, a.weak, a.weak_src, a.weak_labels):
        if pth and 'erebus' in os.path.abspath(pth).lower().split(os.sep):
            raise SystemExit(f'D50: erebus khong duoc dung trong dataset v6 ({pth})')
    OUT = a.out
    # PLAN 1.1 / CRITIQUE 6.10: luon ghi vao thu muc MOI, khong ghi de ban dung cu
    if os.path.isdir(OUT) and os.listdir(OUT) and not a.overwrite:
        raise SystemExit(f'{OUT} da ton tai va khong rong: dung thu muc moi external_benchmarks/dataset_v6_builds/'
                         f'{SCRIPT_VERSION}_<YYYYMMDD_HHMM>/ (hoac --overwrite neu that su muon)')
    os.makedirs(OUT, exist_ok=True)
    SRC = os.path.join(S, 'src', 'NonVulnerable')
    in_csv = os.path.join(S, a.csv)
    vocab = os.path.join(S, 'vocab_run.json')
    log = lambda *x: print('[v6]', *x, flush=True)

    df = pd.read_csv(in_csv, low_memory=False)
    df['_ord'] = np.arange(len(df))
    idx = json.load(open(os.path.join(S, 'files.json'), encoding='utf-8'))
    LL = {b: json.load(open(os.path.join(REPO, d, 'line_labels.json'), encoding='utf-8'))['files'] for b, d in BENCH_DIR.items()}
    drop_ids = special_ids(vocab)
    C = collections.OrderedDict()
    C['pipeline_code_md5'] = pipe   # so dem cho MANIFEST

    # ---- gold lines theo file
    gold = {}
    clean = {}
    n_gold_noaccept = 0
    for n in sorted(idx):
        info = idx[n]
        rec = LL[info['bench']][info['i']]
        gl = []
        for l in rec['vulnerable_lines']:
            if not l.get('bccc_accept'):
                n_gold_noaccept += 1
                continue
            gl.append((int(l['line']), tuple(l['bccc_accept']), l.get('dasp', ''), l.get('code', '')))
        gold[n] = gl
        clean[n] = info['bench'] == 'salzano' and rec.get('groups') == ['(sach)'] and not rec['vulnerable_lines']
    C['gold_lines_without_bccc_class'] = n_gold_noaccept

    # ---- cong toa do: nguon gold da stage phai GIONG TUNG BYTE ban goc dataset_clean va ban probe da khoa (fixv3b)
    nd_orig, nd_probe, nmiss_probe = [], [], 0
    for n in sorted(idx):
        mine = open(os.path.join(SRC, n), 'rb').read()
        o = os.path.join(REPO, BENCH_DIR[idx[n]['bench']], 'dataset_clean', idx[n]['rel'])
        if not os.path.exists(o) or open(o, 'rb').read() != mine:
            nd_orig.append(n)
        q = os.path.join(REPO, PROBE_GOLD_SRC, n)
        if not os.path.exists(q):
            nmiss_probe += 1
        elif open(q, 'rb').read() != mine:
            nd_probe.append(n)
    C['gold_src_vs_original'] = {'files': len(idx), 'differ': len(nd_orig), 'examples': nd_orig[:5]}
    C['gold_src_vs_probe_fixv3b'] = {'files': len(idx), 'differ': len(nd_probe), 'missing_in_probe': nmiss_probe,
                                     'examples': nd_probe[:5]}
    if (nd_orig or nd_probe) and not a.plumbing_check:
        raise SystemExit(f'nguon gold khac ban goc ({len(nd_orig)}) hoac ban probe fixv3b ({len(nd_probe)}): anchor_line/dong vang '
                         'co the khac he toa do -> bao Phan bien Nhan / Van phong Kiem dinh')

    # ---- loai file trung test niem phong / LOCK
    roles = None if a.sealed_roles == 'all' else set(a.sealed_roles.split(','))
    SH, sealed_info = load_sealed(a.no_sealed, roles)
    C['sealed_inputs'] = sealed_info
    sealed_hit = sealed_match(sorted(idx), SRC, SH)
    if roles is not None and sealed_info.get('sealed_hashes') and isinstance(sealed_info['sealed_hashes'], dict):
        # minh bach: bao nhieu file GOLD trung vai tro KHONG dung (vd overlap) nhung duoc giu
        SH_all, _ = load_sealed(a.no_sealed, None)

        def gold_orig(n):
            # ban goc cua file da stage (phai giong het tung byte), de kiem 'da quet luc niem phong'
            info = idx[n]
            o = os.path.join(REPO, BENCH_DIR[info['bench']], 'dataset_clean', info['rel'])
            if os.path.exists(o) and open(o, 'rb').read() == open(os.path.join(SRC, n), 'rb').read():
                return o
            return os.path.join(SRC, n)
        unsc = overlap_unscanned(sorted(idx), gold_orig, SH_all, sealed_hit)
        sealed_hit.update(unsc)
        C['files_excluded_overlap_unscanned'] = len(unsc)
        strict_extra = set(sealed_match(sorted(idx), SRC, SH_all)) - set(sealed_hit)
        C['files_matching_unused_roles_kept'] = len(strict_extra)
        # D50: do nhay che do chat (--sealed-roles all)
        C['strict_mode_sensitivity'] = {'extra_files_removed': len(strict_extra),
                                        'extra_gold_lines_removed': int(sum(len(gold[n]) for n in strict_extra)),
                                        'per_bench': dict(sorted(collections.Counter(idx[n]['bench'] for n in strict_extra).items()))}
    C['files_excluded_sealed_or_lock'] = len(sealed_hit)
    C['files_excluded_sealed_reasons'] = dict(sorted(collections.Counter(sealed_hit.values()).items()))
    log(f"file trung sealed/LOCK: {len(sealed_hit)}")

    # ---- khu trung cap file
    ff = file_filter(sorted(idx), SRC)
    for n, why in sealed_hit.items():
        ff[n] = (ff[n][0], 'sealed:' + why)
    bad = {n: r for n, (h, r) in ff.items() if r}
    by_hash = collections.defaultdict(list)
    for n, (h, r) in ff.items():
        if not r:
            by_hash[h].append(n)
    pref = lambda n: (0 if idx[n]['bench'] == 'smartbugs' else 1, 1 if n.startswith('salzano__smartbugs_curated__') else 0, n)
    kept, fdedup = [], []
    for h in sorted(by_hash):
        m = sorted(by_hash[h], key=pref)
        kept.append(m[0])
        fdedup += [{'file_name': x, 'kept_as': m[0], 'norm_md5': h, 'reason': 'duplicate_content'} for x in m[1:]]
    fdedup += [{'file_name': n, 'kept_as': '', 'norm_md5': ff[n][0], 'reason': r} for n, r in sorted(bad.items())]
    kept = sorted(kept)
    keptset = set(kept)
    C['files_input'] = len(idx)
    C['files_bad'] = dict(collections.Counter(bad.values()))
    C['files_duplicate_removed'] = sum(1 for x in fdedup if x['reason'] == 'duplicate_content')
    C['files_kept'] = len(kept)
    C['files_clean_salzano_kept'] = int(sum(clean[n] for n in kept))
    log(f"file: {len(idx)} -> {len(kept)} (trung {C['files_duplicate_removed']}, hong {len(bad)})")

    # ---- keep words cho khoa ham
    from function_keys import keep_words
    keep = set(keep_words())
    missing_keep = sorted(w for w in REQUIRED_KEEP if w not in keep)
    mods = corpus_modifiers(kept, SRC)
    keep |= set(REQUIRED_KEEP) | mods
    km = KeyMaker(keep)

    # ---- dong anchor
    an_all = df[df['tokenization_source'] == 'anchor_slice'].copy()
    C['rows_input'] = int(len(df))
    C['rows_non_anchor_dropped'] = int(len(df) - len(an_all))
    C['anchor_rows_before_dedup_per_class'] = an_all['anchor_vuln_type'].value_counts().sort_index().to_dict()
    an = an_all[an_all['file_name'].isin(keptset)].copy()
    an['anchor_line'] = an['anchor_line'].fillna(0).astype(int)
    has_gis = 'gold_in_slice' in an.columns and an['gold_in_slice'].notna().any()

    gis, infn, t6, body, tm, fs, fe, sq, sqlen = [], [], [], [], [], [], [], [], []
    for r in an.itertuples(index=False):
        L = set(lines_of(r.slice_lines))
        t = r.anchor_vuln_type
        k6, kb, kt, s, e = km.keys(os.path.join(SRC, r.file_name), int(r.anchor_line), t)
        tm.append(kt)
        tol = TIMESTAMP_TOL.get(t, 0)
        g_t = [gl for gl in gold.get(r.file_name, []) if t in gl[1]]
        gis.append(int(any(any((gl[0] + d) in L for d in range(-tol, tol + 1)) for gl in g_t)))
        infn.append(int(any(s <= gl[0] <= e for gl in g_t)))
        t6.append(k6); body.append(kb); fs.append(s); fe.append(e)
        h, ln = seq_hash(r.indices, drop_ids)
        sq.append(h); sqlen.append(ln)
    an['gold_in_slice_v6'] = gis
    an['gold_in_function'] = infn
    an['t6_key'] = t6
    an['body_key'] = body
    an['tmpl_key'] = tm
    an['fn_start'] = fs
    an['fn_end'] = fe
    an['seq_sha1'] = sq
    an['seq_len'] = sqlen
    # nhan LUON tinh lai theo dinh nghia v6 (Timestamp +-1); cot dau vao chi de doi chieu (C103)
    C['gold_in_slice_source'] = 'recomputed v6 (timestamp_tolerance applied)'
    if has_gis:
        given = an['gold_in_slice'].fillna(0).astype(int)
        C['gold_in_slice_input_vs_recomputed_mismatch'] = int((given != an['gold_in_slice_v6']).sum())
        C['gold_in_slice_input_vs_recomputed_mismatch_per_class'] = an.loc[given != an['gold_in_slice_v6'], 'anchor_vuln_type'] \
            .value_counts().sort_index().to_dict()
    an['_gis'] = an['gold_in_slice_v6']
    an['clean_file'] = an['file_name'].map(clean).astype(int)
    # D67: cong cung - so anchor slice co doan VULN_START..VULN_END rong / chi <BLOCK> / chi dau cau phai = 0
    bsp = blockspan_counts(an, vocab)
    # D111: --dev-slices KHONG BAO GIO tat cong; chi che do --plumbing-check (khong dung de train) moi chi ghi so dem
    C['blockspan_gate'] = dict(bsp, gate_pass=bsp['bad_span'] == 0, enforced=not a.plumbing_check)
    if bsp['bad_span'] and not a.plumbing_check:
        raise SystemExit(f"D67: {bsp['bad_span']} anchor slice co doan VULN rong/chi BLOCK/chi dau cau (vd {bsp['examples'][:3]})")

    # nhan + trong so
    # M2: anchor trong ham co dong vang nhung dong vang ngoai slice -> GIU, nhan 0, co gold_outside_slice=1
    lab, w, notion, gos = [], [], [], []
    for g_, f_, c_ in zip(an['_gis'], an['gold_in_function'], an['clean_file']):
        if g_:
            lab.append(1); w.append(1.0); notion.append('gold_line_in_slice'); gos.append(0)
        elif f_:
            lab.append(0); w.append(0.5); notion.append('gold_in_function_not_in_slice'); gos.append(1)
        elif c_:
            lab.append(0); w.append(1.0); notion.append('clean_contract_negative'); gos.append(0)
        else:
            lab.append(0); w.append(0.5); notion.append('no_gold_in_function'); gos.append(0)
    if 'label' in an.columns:
        an['label_orig'] = an['label']
    an['label'] = lab
    an['weight'] = w
    an['label_notion'] = notion
    an['gold_outside_slice'] = gos
    an['source'] = 'gold_handlabel'
    C['anchor_rows_after_file_dedup_per_class'] = an['anchor_vuln_type'].value_counts().sort_index().to_dict()
    C['positives_after_file_dedup_per_class'] = an.groupby('anchor_vuln_type')['label'].sum().astype(int).sort_index().to_dict()

    # ---- dong vang khong slice nao chua
    by_file = collections.defaultdict(list)
    for r in an.itertuples(index=False):
        by_file[r.file_name].append((r.anchor_vuln_type, set(lines_of(r.slice_lines)), r.anchor_line, r.seq_sha1))
    unc, gold_tot = [], collections.Counter()
    for n in kept:
        for line, acc, dasp, code in gold[n]:
            gold_tot[acc[0]] += 1
            sl = [x for x in by_file.get(n, []) if x[0] in acc]
            cov = any(any((line + d) in x[1] for d in range(-TIMESTAMP_TOL.get(x[0], 0), TIMESTAMP_TOL.get(x[0], 0) + 1)) for x in sl)
            if not cov:
                near = any(abs(x[2] - line) <= 1 for x in sl)
                unc.append({'file_name': n, 'bench': idx[n]['bench'], 'line': line, 'class': acc[0], 'accept': '|'.join(acc),
                            'dasp': dasp, 'code': str(code).strip(),
                            'reason': 'no_slice_of_class_in_file' if not sl else
                                      ('anchor_within_1_line_but_line_not_in_slice' if near else 'slices_of_class_miss_line')})
    unc_df = pd.DataFrame(unc, columns=['file_name', 'bench', 'line', 'class', 'accept', 'dasp', 'code', 'reason'])
    C['gold_lines_per_class'] = dict(sorted(gold_tot.items()))
    C['uncovered_gold_per_class'] = unc_df['class'].value_counts().sort_index().to_dict()
    C['uncovered_gold_total'] = int(len(unc_df))
    C['uncovered_gold_reason'] = unc_df['reason'].value_counts().sort_index().to_dict()

    # ---- dedup slice (giu ca dong gold_outside_slice)
    C['gold_outside_slice_rows_per_class'] = an[an.gold_outside_slice == 1]['anchor_vuln_type'].value_counts().sort_index().to_dict()
    D, gmap = dedup_slices(an, 'gold_handlabel')
    an['group_row_id'] = [gmap[(t, q)] for t, q in zip(an['anchor_vuln_type'], an['seq_sha1'])]
    C['slices_after_dedup_per_class'] = D['anchor_vuln_type'].value_counts().sort_index().to_dict()
    C['conflict_groups_per_class'] = D[D.conflict == 1]['anchor_vuln_type'].value_counts().sort_index().to_dict()
    C['conflict_groups_total'] = int(D.conflict.sum())
    C['conflict_slices_total'] = int(D.loc[D.conflict == 1, 'dup_count'].sum())
    C['dup_groups_with_count_gt1'] = int((D.dup_count > 1).sum())
    ok = D[D.conflict == 0]
    C['slices_after_dedup_nonconflict_per_class'] = ok['anchor_vuln_type'].value_counts().sort_index().to_dict()
    C['positives_after_dedup_nonconflict_per_class'] = ok.groupby('anchor_vuln_type')['label'].sum().astype(int).sort_index().to_dict()
    C['negatives_w1_after_dedup_nonconflict'] = int(((ok.label == 0) & (ok.weight == 1.0)).sum())
    C['negatives_w05_after_dedup_nonconflict'] = int(((ok.label == 0) & (ok.weight == 0.5)).sum())
    C['gold_outside_slice_groups_nonconflict_per_class'] = ok[ok.gold_outside_slice == 1]['anchor_vuln_type'].value_counts().sort_index().to_dict()
    C['gold_outside_slice_member_rows'] = int(an.gold_outside_slice.sum())
    C['gold_outside_slice_groups'] = int(D.gold_outside_slice.sum())
    log(f"slice: {len(an)} -> {len(D)} nhom ({C['conflict_groups_total']} conflict)")

    # ---- MinHash ho clone (chi GOLD)
    sh = {n: shingle_set(read_text(os.path.join(SRC, n))) for n in kept}
    sig = {n: minhash(sh[n]) for n in kept}
    pairs = clone_pairs(kept, sh, sig)
    ufc = UF(kept)
    for x, y in pairs:
        ufc.union(x, y)
    clone_cluster = {n: ufc.find(n) for n in kept}
    C['clone_pairs_ge_0.7'] = len(pairs)
    C['clone_clusters'] = len(set(clone_cluster.values()))

    # thu vien: khoa than ham o > LIBRARY_CLUSTERS cum clone
    key_clusters = collections.defaultdict(set)
    for f_, b_ in zip(an['file_name'], an['body_key']):
        key_clusters[b_].add(clone_cluster[f_])
    library = {k for k, v in key_clusters.items() if len(v) > LIBRARY_CLUSTERS}
    tmpl_clusters = collections.defaultdict(set)
    for f_, t_ in zip(an['file_name'], an['tmpl_key']):
        tmpl_clusters[t_].add(clone_cluster[f_])
    library_tmpl = {k for k, v in tmpl_clusters.items() if len(v) > LIBRARY_TEMPLATE_CLUSTERS}
    C['library_function_keys'] = len(library)
    C['library_template_keys'] = len(library_tmpl)
    # thu vien theo khoa cua CHINH dong dai dien (khoa dung trong leak check)
    D['is_library'] = [int(b in library or t in library_tmpl) for b, t in zip(D['body_key'], D['tmpl_key'])]

    # ---- union-find nhom chia
    uf = UF(kept)
    for x, y in pairs:
        uf.union(x, y)
    body_files = collections.defaultdict(set)
    for f_, b_ in zip(an['file_name'], an['body_key']):
        if b_ not in library:
            body_files[b_].add(f_)
    for b_ in sorted(body_files):
        fl = sorted(body_files[b_])
        for x in fl[1:]:
            uf.union(fl[0], x)
    # M1: khoa khuon (moi ten -> ID), tru khuon thu vien
    tmpl_files = collections.defaultdict(set)
    for f_, t_ in zip(an['file_name'], an['tmpl_key']):
        if t_ not in library_tmpl:
            tmpl_files[t_].add(f_)
    for t_ in sorted(tmpl_files):
        fl = sorted(tmpl_files[t_])
        for x in fl[1:]:
            uf.union(fl[0], x)
    # khuon cua MOI ham trong file (khong chi ham co anchor): slice lien thu tuc chua ca ham duoc goi
    ftm = file_function_templates(kept, SRC)
    fn_clusters = collections.defaultdict(set)
    for n in kept:
        for t_ in ftm[n]:
            fn_clusters[t_].add(clone_cluster[n])
    library_fn = {k for k, v in fn_clusters.items() if len(v) > LIBRARY_CLUSTERS}
    C['library_all_function_templates'] = len(library_fn)
    # KHONG noi nhom theo khuon cua moi ham: bao dong lien thong (transitive closure) tao thanh phan 71% (6.2 dryrun).
    # Thay vao do: co seen_fn_template cho dong test (kieu Allamanis 2019: loai ban gan-trung khoi tang test).
    for lib_, con_, mf in zip(D['is_library'], D['conflict'], D['_member_files']):
        if not lib_ and not con_:
            for x in mf[1:]:
                uf.union(mf[0], x)
    D['group_id'] = D['file_name'].map(lambda n: uf.find(n))

    D['split_role'] = np.where(D.conflict == 1, 'excluded_conflict', np.where(D.is_library == 1, 'train_only_library', 'cv'))
    # C107: nhom ap dao (khong the dat vao fold nao ma khong ap dao fold do, va tach ra thi ro ri lai)
    dom = set()
    while True:
        cvm = (D.split_role == 'cv') & ~D.group_id.isin(dom)
        sz = D[cvm].groupby('group_id').size()
        cap = MAX_GROUP_FOLD_SHARE * cvm.sum() / a.folds
        new = set(sz[sz > cap].index) - dom
        if not new:
            break
        dom |= new
    D['dominant_group'] = D.group_id.isin(dom).astype(int)
    C['dominant_groups'] = {g_: {'rows': int((D.group_id == g_).sum()), 'pos': int(D.loc[D.group_id == g_, 'label'].sum()),
                                 'pos_per_class': D[(D.group_id == g_) & (D.label == 1)]['anchor_vuln_type'].value_counts().sort_index().to_dict()}
                            for g_ in sorted(dom)}
    C['dominant_groups_mode'] = a.dominant_groups
    if a.dominant_groups == 'train_only':
        D.loc[(D.split_role == 'cv') & (D.dominant_group == 1), 'split_role'] = 'train_only_dominant_group'
    cv = D[D.split_role == 'cv']
    gsize = cv.groupby('group_id').size().sort_values(ascending=False)
    C['split_groups'] = int(len(gsize))
    C['largest_group_rows'] = int(gsize.iloc[0]) if len(gsize) else 0
    C['largest_group_frac'] = round(float(gsize.iloc[0] / len(cv)), 4) if len(gsize) else 0.0
    C['largest_group_id'] = str(gsize.index[0]) if len(gsize) else ''
    C['gate_largest_group_le_20pct'] = bool(C['largest_group_frac'] <= MAX_GROUP_FRAC)

    from sklearn.model_selection import StratifiedGroupKFold
    D['fold'] = -2
    D.loc[D.split_role.isin(['train_only_library', 'train_only_dominant_group']), 'fold'] = -1
    cvi = D.index[D.split_role == 'cv']
    y = (D.loc[cvi, 'anchor_vuln_type'].astype(str) + ':' + D.loc[cvi, 'label'].astype(str)).values
    import warnings
    with warnings.catch_warnings():
        warnings.simplefilter('ignore')
        sgk = StratifiedGroupKFold(n_splits=a.folds, shuffle=True, random_state=a.seed)
        for k, (_, te) in enumerate(sgk.split(np.zeros(len(cvi)), y, D.loc[cvi, 'group_id'].values)):
            D.loc[cvi[te], 'fold'] = k

    # largest_group: nhom CV lon nhat con lai (sau khi tach nhom ap dao) -> harness bao co/khong co nhom nay (C107)
    cvsz = D[D.fold >= 0].groupby('group_id').size().sort_values(ascending=False, kind='mergesort')
    lg = cvsz.index[0] if len(cvsz) else None
    D['largest_group'] = ((D.group_id == lg) & (D.fold >= 0)).astype(int) if lg is not None else 0
    C['largest_cv_group'] = {'group_id': lg, 'rows': int(cvsz.iloc[0]) if len(cvsz) else 0,
                             'pos_per_class': D[(D.largest_group == 1) & (D.label == 1)]['anchor_vuln_type']
                             .value_counts().sort_index().to_dict()}
    # D33: chi dem dong THAT SU bi rut khoi CV (truoc do la cv; khong tinh dong thu vien/conflict cua cung nhom)
    mv = D[D.split_role == 'train_only_dominant_group']
    C['moved_out_of_cv_by_dominant_groups'] = {
        'decision': 'D33: dominant groups train-only (default)', 'rows': int(len(mv)), 'pos': int(mv.label.sum()),
        'pos_per_class': mv[mv.label == 1]['anchor_vuln_type'].value_counts().sort_index().to_dict(),
        'rows_per_class': mv['anchor_vuln_type'].value_counts().sort_index().to_dict()}
    precv = D[D.split_role.isin(['cv', 'train_only_dominant_group'])]
    C['cv_pos_per_class_before_dominant_removal'] = precv[precv.label == 1]['anchor_vuln_type'].value_counts().sort_index().to_dict()
    postcv = D[D.split_role == 'cv']
    C['cv_pos_per_class_after_dominant_removal'] = postcv[postcv.label == 1]['anchor_vuln_type'].value_counts().sort_index().to_dict()

    # thanh phan nhom theo fold (C107)
    comp = {}
    worst = 0.0
    for k_ in range(a.folds):
        g_ = D[D.fold == k_].groupby('group_id').size().sort_values(ascending=False, kind='mergesort')
        tot = int(g_.sum())
        comp[k_] = {'rows': tot, 'groups': int(len(g_)),
                    'top5': [{'group_id': gi, 'rows': int(v), 'share': round(float(v / max(tot, 1)), 4)} for gi, v in g_.head(5).items()]}
        worst = max(worst, float(g_.iloc[0] / tot) if tot else 0.0)
    C['per_fold_group_composition'] = comp
    C['max_group_share_in_a_fold'] = round(worst, 4)
    C['gate_group_share_per_fold_le_25pct'] = bool(worst <= MAX_GROUP_FOLD_SHARE)

    # seen_fn_template: file cua dong CV co ham (>= FN_MIN_TOKENS, khuon khong-thu-vien) xuat hien o file cua fold CV khac
    # hoac o file khac co dong chi-train -> tang "da thay"; harness bao ca tang "chua thay" (seen_fn_template == 0)
    file_folds = collections.defaultdict(set)
    for f_, k_ in zip(D['file_name'], D['fold']):
        file_folds[f_].add(int(k_))
    t_where = collections.defaultdict(set)      # khuon -> {(file, fold)}
    for n in kept:
        for t_ in ftm[n] - library_fn:
            for k_ in file_folds.get(n, ()):
                if k_ != -2:
                    t_where[t_].add((n, k_))
    seen = []
    for f_, k_ in zip(D['file_name'], D['fold']):
        if k_ < 0:
            seen.append(0)
            continue
        seen.append(int(any(any(ff != f_ and kk != k_ for ff, kk in t_where[t_]) for t_ in ftm.get(f_, set()) - library_fn)))
    D['seen_fn_template'] = seen
    C['cv_rows_seen_fn_template'] = int(D.loc[D.fold >= 0, 'seen_fn_template'].sum())
    C['cv_pos_seen_fn_template'] = int(D.loc[(D.fold >= 0) & (D.label == 1), 'seen_fn_template'].sum())

    # ---- D63: --exclude-no-ast (phia GOLD). Co tat -> khong them cot / so dem nao (dau ra giong het)
    if a.exclude_no_ast:
        noast, src_name = file_no_ast(an, a.compile_status)
        D['train_excluded_no_ast'] = D['file_name'].isin(noast).astype(int)
        D['compile_ok'] = 1 - D['train_excluded_no_ast']
        D['is_window'] = (D['slice_method'].astype(str) == 'window').astype(int) if 'slice_method' in D.columns else 0
        ex = D[D.train_excluded_no_ast == 1]
        gl = [(n, acc[0]) for n in noast for (line, acc, dasp, code) in gold.get(n, [])]
        C['exclude_no_ast'] = {
            'source': src_name, 'parse_only': False,
            'gold_files_kept': len(kept), 'gold_files_no_ast': len(noast),
            'gold_rows_flagged_per_class': ex['anchor_vuln_type'].value_counts().sort_index().to_dict(),
            'gold_cv_rows_flagged_per_class': ex[ex.fold >= 0]['anchor_vuln_type'].value_counts().sort_index().to_dict(),
            'gold_pos_rows_flagged_per_class': ex[ex.label == 1]['anchor_vuln_type'].value_counts().sort_index().to_dict(),
            'gold_lines_in_no_ast_files_per_class': dict(sorted(collections.Counter(c for _, c in gl).items())),
            'note': 'gold rows keep their fold (still scored); harness must drop train_excluded_no_ast==1 from every TRAIN split'}
        pop = D[D.fold >= 0]
        C['exclude_no_ast']['probe_gold'] = {
            'before': shortcut_probe(pop, 'label', 'group_id', fold_col='fold'),
            'after': shortcut_probe(pop[pop.train_excluded_no_ast == 0], 'label', 'group_id', fold_col='fold')}
        log(f"D63 gold: {len(noast)} file khong AST ({src_name})")

    # ---- nhan yeu (tuy chon)
    W = None
    if a.weak:
        gold_fn_tmpl = set().union(*[ftm[n] for n in kept]) - library_fn
        W = build_weak(a, D, an, kept, sh, sig, library, library_tmpl, gold_fn_tmpl, km, drop_ids, C, log)

    # ---- ghep, cot cuoi
    allD = pd.concat([D] + ([W] if W is not None and len(W) else []), ignore_index=True)
    allD = allD.sort_values(['source', 'file_name', 'anchor_line', 'anchor_vuln_type', 'seq_sha1'], kind='mergesort').reset_index(drop=True)

    # ---- kiem tra ro ri
    leak = leak_check(allD, a.folds, clone_pairs_set=set(pairs), file_tmpl={n: ftm[n] - library_fn for n in kept})
    C['leak_check_summary'] = leak['summary']

    # so dem theo fold
    pf = {}
    for k in range(a.folds):
        g = allD[(allD.fold == k)]
        pf[k] = {'rows': int(len(g)), 'pos': int(g.label.sum()),
                 'pos_per_class': g.groupby('anchor_vuln_type')['label'].sum().astype(int).sort_index().to_dict()}
    C['per_fold'] = pf
    tr = allD[allD.fold == -1]
    C['train_only'] = {s: {'rows': int(len(g)), 'pos': int(g.label.sum()),
                           'pos_per_class': g.groupby('anchor_vuln_type')['label'].sum().astype(int).sort_index().to_dict()}
                       for s, g in tr.groupby('source')}
    gp = allD[(allD.source == 'gold_handlabel') & (allD.label == 1)]
    C['gold_positive_rows_with_gold_line_in_slice_frac'] = float(gp['_gis'].mean()) if len(gp) else None

    # ---- B3: bang ke toan dong vang (moi dong vang cua moi file dau vao)
    ginfo = {r: (l, c, il, f) for r, l, c, il, f in zip(D.row_id, D.label, D.conflict, D.is_library, D.fold)}
    gid_fold = {}
    for g_, f_ in zip(D.loc[D.fold >= 0, 'group_id'], D.loc[D.fold >= 0, 'fold']):
        gid_fold[g_] = int(f_)
    dup_of = {x['file_name']: x for x in fdedup}
    unc_key = {(u['file_name'], u['line'], u['class']): u['reason'] for u in unc}
    G = []
    for n in sorted(idx):
        for line, acc, dasp, code in gold[n]:
            rec = {'file_name': n, 'bench': idx[n]['bench'], 'line': line, 'class': acc[0], 'accept': '|'.join(acc), 'dasp': dasp,
                   'status': '', 'reason': '', 'group_row_ids': '', 'group_folds': '', 'unit_group_id': '', 'unit_fold': '',
                   'kept_as': ''}
            if n not in keptset:
                x = dup_of[n]
                if x['reason'] == 'duplicate_content':
                    rec['status'], rec['reason'], rec['kept_as'] = 'duplicate_file', 'counted once under kept_as file', x['kept_as']
                elif x['reason'].startswith('sealed:'):
                    rec['status'], rec['reason'] = 'excluded_sealed', x['reason']
                else:
                    rec['status'], rec['reason'] = 'excluded_bad_file', x['reason']
                G.append(rec)
                continue
            rec['unit_group_id'] = uf.find(n)
            rec['unit_fold'] = gid_fold.get(uf.find(n), -1)
            rows_ = sorted({gmap[(t, q)] for (t, L, al, q) in by_file.get(n, []) if t in acc and
                            any((line + d) in L for d in range(-TIMESTAMP_TOL.get(t, 0), TIMESTAMP_TOL.get(t, 0) + 1))})
            if not rows_:
                rec['status'], rec['reason'] = 'uncovered', unc_key.get((n, line, acc[0]), 'uncovered')
            else:
                pos = [r for r in rows_ if ginfo[r][0] == 1 and ginfo[r][1] == 0]
                nonc = [r for r in rows_ if ginfo[r][1] == 0]
                pos_cv = [r for r in pos if ginfo[r][3] >= 0]
                if pos_cv:
                    use_ = pos_cv
                    rec['status'], rec['reason'] = 'covered', 'positive CV group(s) contain line'
                elif pos:
                    # moi nhom duong phu dong nay deu chi-train (thu vien/khuon hoac nhom ap dao), REVIEW_EVAL 6 B3
                    use_ = pos
                    why = sorted({'library_or_template' if ginfo[r][2] else 'dominant_group' for r in pos})
                    rec['status'], rec['reason'] = 'covered_train_only', 'positive group(s) all train-only: ' + '+'.join(why)
                elif nonc:
                    use_ = nonc
                    rec['status'], rec['reason'] = 'covered_by_label0_group', 'line in slice but dedup majority = 0'
                else:
                    use_ = rows_
                    rec['status'], rec['reason'] = 'conflict', 'only conflict groups (fold -2) contain line'
                rec['group_row_ids'] = '|'.join(use_)
                rec['group_folds'] = '|'.join(str(int(ginfo[r][3])) for r in use_)
            G.append(rec)
    gold_df = pd.DataFrame(G)
    # tang danh gia cua tung dong vang: eval / seen (chi duoc phu boi nhom chi-train nhung file o fold CV) /
    # not_evaluated_train_only_group (file thuoc nhom khong co fold CV) / not_a_unit (file trung/bi loai)
    def _stratum(r):
        if r['status'] in ('duplicate_file', 'excluded_sealed', 'excluded_bad_file'):
            return 'not_a_unit'
        if int(r['unit_fold']) < 0:
            return 'not_evaluated_train_only_group'
        return 'seen' if r['status'] == 'covered_train_only' else 'eval'
    gold_df['stratum'] = [_stratum(r) for r in gold_df.to_dict('records')]
    C['gold_lines_stratum'] = gold_df['stratum'].value_counts().sort_index().to_dict()
    C['gold_lines_status_x_stratum'] = {f'{a_}|{b_}': int(v) for (a_, b_), v in
                                        gold_df.groupby(['status', 'stratum']).size().sort_index().items()}
    C['gold_lines_accounting'] = gold_df['status'].value_counts().sort_index().to_dict()
    C['gold_lines_accounting_per_class'] = {k: g['status'].value_counts().sort_index().to_dict()
                                            for k, g in gold_df.groupby('class')}
    gold_df.to_csv(os.path.join(OUT, 'gold_lines.csv'), index=False, lineterminator='\n')
    # moi thanh vien cua MOI nhom (ca fold -1/-2, ca gold_outside_slice); member_label = nhan cua CHINH thanh vien do
    rfold = dict(zip(D.row_id, D.fold))
    mem = an[['group_row_id', 'file_name', 'anchor_line', 'anchor_vuln_type', 'slice_lines', 'label', 'gold_in_slice_v6',
              'gold_outside_slice']].rename(columns={'label': 'member_label', 'gold_in_slice_v6': 'member_gold_in_slice_v6'})
    mem['member_fold'] = mem['group_row_id'].map(rfold).astype(int)
    mem = mem.sort_values(['group_row_id', 'file_name', 'anchor_line', 'anchor_vuln_type'], kind='mergesort')
    mem.to_csv(os.path.join(OUT, 'dedup_members.csv'), index=False, lineterminator='\n')
    # file -> nhom -> fold cho MOI file dau vao
    FG = []
    for n in sorted(idx):
        if n in keptset:
            k, st = n, 'kept'
        elif dup_of[n]['reason'] == 'duplicate_content':
            k, st = dup_of[n]['kept_as'], 'duplicate'
        else:
            k, st = '', 'excluded:' + dup_of[n]['reason']
        g_ = uf.find(k) if k else ''
        FG.append({'file_name': n, 'status': st, 'kept_as': k, 'group_id': g_, 'fold': gid_fold.get(g_, -1) if g_ else -2,
                   'clean_file': int(clean[n])})
    pd.DataFrame(FG).to_csv(os.path.join(OUT, 'file_groups.csv'), index=False, lineterminator='\n')

    # ---- ghi
    new_cols = ['row_id', 'label', 'weight', 'fold', 'source', 'dup_count', 'dup_pos', 'dup_files', 'conflict', 'split_role',
                'label_notion', 'gold_outside_slice', 'seen_fn_template', 'dominant_group', 'largest_group', 'is_library', 'group_id', 'clean_file', 'gold_in_slice_v6', 'gold_in_function', 'fn_start', 'fn_end',
                'seq_sha1', 'seq_len', 't6_key', 'body_key', 'tmpl_key']
    orig = [c for c in df.columns if c not in new_cols and c != '_ord' and c not in D108_DROP_COLS] + \
        (['label_orig'] if 'label_orig' in allD.columns else [])
    C['d108_dropped_columns'] = [c for c in D108_DROP_COLS if c in df.columns]
    if 'label_source' in allD.columns:
        allD['label_source'] = allD['label_source'].fillna('')
        new_cols = new_cols + ['label_source']
    if a.exclude_no_ast:
        new_cols = new_cols + ['train_excluded_no_ast']
        allD['train_excluded_no_ast'] = allD.get('train_excluded_no_ast', pd.Series(0, index=allD.index)).fillna(0).astype(int)
    cols = new_cols + [c for c in orig if c in allD.columns and c not in new_cols]
    out_csv = os.path.join(OUT, 'dataset_v6.csv')
    allD[cols].to_csv(out_csv, index=False, lineterminator='\n')

    ex = an_all[an_all['file_name'].isin(set(bad))].copy()
    ex['exclude_reason'] = ex['file_name'].map(bad)
    ex_cols = ['file_name', 'anchor_line', 'anchor_vuln_type', 'anchor_pattern_id', 'anchor_tier', 'slice_lines', 'exclude_reason']
    ex.sort_values(['file_name', 'anchor_line', 'anchor_vuln_type'], kind='mergesort')[
        [c for c in ex_cols if c in ex.columns]].to_csv(os.path.join(OUT, 'excluded_slices.csv'), index=False, lineterminator='\n')
    unc_df.sort_values(['file_name', 'line', 'class'], kind='mergesort').to_csv(os.path.join(OUT, 'uncovered_gold.csv'), index=False,
                                                                                  lineterminator='\n')
    pd.DataFrame(fdedup, columns=['file_name', 'kept_as', 'norm_md5', 'reason']).sort_values(['reason', 'file_name']).to_csv(
        os.path.join(OUT, 'file_dedup.csv'), index=False, lineterminator='\n')

    gd = allD[allD.source == 'gold_handlabel']
    split = {'script_version': SCRIPT_VERSION, 'seed': a.seed, 'n_folds': a.folds,
             'fold_codes': {'0..k-1': 'cv test fold', '-1': 'train-only (library function/template / weak label)',
                            '-2': 'excluded (conflict)'},
             'rows': {r: int(f) for r, f in zip(allD.row_id, allD.fold)},
             'file_group': {n: uf.find(n) for n in kept},
             'file_fold': {n: sorted({int(x) for x in gd.loc[gd.file_name == n, 'fold'] if x >= 0}) for n in kept},
             'library_function_keys': sorted(library),
             'library_template_keys': sorted(library_tmpl),
             'clone_pairs': [list(p) for p in pairs]}
    json.dump(split, open(os.path.join(OUT, 'split.json'), 'w'), indent=1, sort_keys=True)
    json.dump(leak, open(os.path.join(OUT, 'leak_check.json'), 'w'), indent=1, sort_keys=True)

    inputs = {in_csv: None, os.path.join(S, 'files.json'): None, vocab: None}
    for d in BENCH_DIR.values():
        inputs[os.path.join(REPO, d, 'line_labels.json')] = None
    for f in ('build_dataset_v6.py', 'function_keys.py', 'eval_token_v2_tfidf.py', 'build_sealed_test.py', 'external_benchmarks/handlabel_slices_v2/vocab_run.json'):
        inputs[os.path.join(REPO, f)] = None
    if a.weak:
        inputs[a.weak] = None
    if a.weak_labels:
        inputs[a.weak_labels] = None
    for f in (LOCK_JSON, DEV_JSON, SEALED_HASHES):
        if os.path.exists(os.path.join(REPO, f)):
            inputs[os.path.join(REPO, f)] = None
    rel = lambda p: os.path.relpath(os.path.abspath(p), REPO)
    J = C.pop('_weak_joined_labels', None)
    C.pop('_d110_eval_sets', None)
    out_files = ['dataset_v6.csv', 'split.json', 'leak_check.json', 'uncovered_gold.csv', 'excluded_slices.csv', 'file_dedup.csv',
                 'gold_lines.csv', 'dedup_members.csv', 'file_groups.csv', 'DATASHEET.md']
    if J is not None:
        J.to_csv(os.path.join(OUT, 'weak_labels_joined.csv'), index=False, lineterminator='\n', float_format='%.10g')
        out_files.append('weak_labels_joined.csv')
    if a.dapt_export:
        C['dapt_corpus'] = export_dapt(a, D, an, kept, sh, sig, ftm, library_fn, OUT, log)
        out_files.append('dapt_corpus.csv')
    write_datasheet(os.path.join(OUT, 'DATASHEET.md'), C, a, S)
    prov = module_provenance()
    man = {'purpose': ('PLUMBING CHECK ONLY - NOT FOR TRAINING' + (f" (uses banned {C['weak']['banned_labels']})"
                                                                     if C.get('weak', {}).get('banned_labels') else '')
                       if a.plumbing_check else ('SANITY/DRY RUN (--no-sealed)' if a.no_sealed else 'build')),
           'script': 'build_dataset_v6.py', 'script_version': SCRIPT_VERSION, 'git_head': git_head(),
           'git_file_status': git_state([v['file'] for v in prov.values()]),
           'runtime': {'sys_flags_isolated': int(sys.flags.isolated), 'pythonhashseed': os.environ.get('PYTHONHASHSEED'),
                       'python': sys.version.split()[0]},
           'modules': prov,
           'args': {'slices': rel(S), 'csv': a.csv, 'out': rel(OUT), 'weak': rel(a.weak) if a.weak else None,
                    'weak_weight': a.weak_weight, 'weak_labels': rel(a.weak_labels) if a.weak_labels else None,
                    'weak_weight_scale': a.weak_weight_scale, 'dominant_groups': a.dominant_groups, 'sealed_roles': a.sealed_roles, 'weak_dedup_weight': a.weak_dedup_weight,
                    'plumbing_check': a.plumbing_check,
                    **({'dev_slices': True} if a.dev_slices else {}),
                    **({'dapt_export': os.path.relpath(os.path.abspath(a.dapt_export), REPO)} if a.dapt_export else {}),
                    **({'exclude_no_ast': True, 'compile_status': a.compile_status, 'weak_compile_status': a.weak_compile_status}
                       if a.exclude_no_ast else {}), 'overwrite': a.overwrite, 'folds': a.folds, 'seed': a.seed, 'no_sealed': a.no_sealed},
           'params': {'timestamp_tolerance': TIMESTAMP_TOL, 'conflict_minority': CONFLICT_MINORITY, 'library_clusters_gt': LIBRARY_CLUSTERS,
                      'library_template_clusters_gt': LIBRARY_TEMPLATE_CLUSTERS, 'fn_min_tokens': FN_MIN_TOKENS,
                      'jaccard': JACCARD_T, 'shingle_k': SHINGLE_K, 'num_perm': NUM_PERM, 'bands': NUM_BANDS,
                      'pythonhashseed': os.environ.get('PYTHONHASHSEED'),
                      'max_group_frac': MAX_GROUP_FRAC, 'max_group_fold_share': MAX_GROUP_FOLD_SHARE, 'clean_definition': "salzano groups == ['(sach)'] and no vulnerable_lines"},
           'keep_words_missing_in_function_keys_vocab_added': missing_keep,
           'keep_words_modifiers_added': len(mods),
           'inputs_md5': {rel(p): md5_file(p) for p in sorted(inputs)},
           'outputs_md5': {f: md5_file(os.path.join(OUT, f)) for f in out_files},
           'counts': C}
    json.dump(man, open(os.path.join(OUT, 'MANIFEST.json'), 'w'), indent=1, sort_keys=False, default=_json_default)
    log('xong ->', OUT)
    print(json.dumps(C, indent=1, default=_json_default))
    if not C['gate_largest_group_le_20pct'] or (a.dominant_groups == 'train_only' and not C['gate_group_share_per_fold_le_25pct']) or leak['summary']['max_t6_overlap'] > 0 or leak['summary']['max_body_overlap'] > 0 \
            or leak['summary']['max_template_overlap'] > 0 or leak['summary']['max_unseen_test_files_sharing_function_template'] > 0:
        log('CANH BAO: cong buoc 2 KHONG dat (xem leak_check.json / largest_group_frac)')
        sys.exit(2)


def write_datasheet(path, C, a, S):
    """Datasheet ngan, tat dinh (chi tu so dem C), kem bang dong bi rut khoi CV (D33)."""
    L = [f'# Datasheet: dataset_v6 {SCRIPT_VERSION}', '']
    # Dau danh tinh ban dung: purpose + md5 script + git commit (+ trang thai file). Mot diff khong chua duoc md5 cua chinh no,
    # nen md5 diff tra qua deliverables/PATCH_INDEX.txt (md5 script da va -> md5 diff).
    _purpose = ('PLUMBING CHECK ONLY - NOT FOR TRAINING' if a.plumbing_check else
                ('SANITY/DRY RUN (--no-sealed)' if a.no_sealed else 'build'))
    _me = os.path.abspath(__file__)
    L += [f"- purpose: **{_purpose}**; build_dataset_v6.py md5 {md5_file(_me)}; git HEAD {git_head()}; "
          f"file status vs HEAD: {git_state([_me]).get(os.path.relpath(_me, REPO), 'unknown')}; "
          'patch id: see external_benchmarks/_runs/builder/deliverables/PATCH_INDEX.txt (script md5 -> diff md5).', '']
    if a.plumbing_check:
        L += ['> **PLUMBING CHECK ONLY - NOT FOR TRAINING.**'
              + (f" Weak labels = banned {C['weak']['banned_labels']}." if C.get('weak', {}).get('banned_labels') else ''), '']
    L += [
         f'- Slices: `{os.path.relpath(os.path.abspath(S), REPO)}`; folds {a.folds}, seed {a.seed}; '
         f'dominant groups: {a.dominant_groups}; sealed hashes: {"NOT USED (--no-sealed)" if a.no_sealed else "used"}.',
         '- Label: 1 = gold line of the class inside slice_lines (Timestamp +-1); 0 weight 1.0 = Salzano clean contract; '
         '0 weight 0.5 = no gold of the class in the function; gold_outside_slice=1 = gold in function but outside slice (label 0).',
         '- Split: union-find (MinHash>=0.7, exact body, anchor template, dedup members); library/template rows and dominant groups '
         'are train-only (fold -1); conflict groups fold -2. seen_fn_template marks rows whose file shares a function template '
         'with another fold (report the unseen stratum separately).', '',
         '## Rows removed from CV by the dominant-group rule (D33)', '',
         '| Class | CV positives before | removed | CV positives after |', '|---|---|---|---|']
    b, r, af = (C.get('cv_pos_per_class_before_dominant_removal', {}), C['moved_out_of_cv_by_dominant_groups']['pos_per_class'],
                C.get('cv_pos_per_class_after_dominant_removal', {}))
    for k in sorted(set(b) | set(af)):
        L.append(f'| {k} | {b.get(k, 0)} | -{r.get(k, 0)} | {af.get(k, 0)} |')
    mv = C['moved_out_of_cv_by_dominant_groups']
    L += ['', f"Total rows removed from CV: {mv['rows']} ({mv['pos']} positives). Groups: "
          + ', '.join(f"`{g}` ({v['rows']} rows)" for g, v in sorted(C.get('dominant_groups', {}).items())) + '.',
          f"Max group share in a fold after removal: {C.get('max_group_share_in_a_fold')}; largest remaining CV group: "
          f"{C.get('largest_cv_group', {}).get('rows')} rows (column largest_group).", '',
          '## Sealed-test exclusion (D50)', '',
          f"Main policy: exclude sealed_hashes roles {a.sealed_roles}; keep `overlap` matches only under roots scanned at seal time. "
          f"Files excluded (sealed/context/INDEP): {C.get('files_excluded_sealed_or_lock', 0)}; "
          f"overlap_unscanned excluded: {C.get('files_excluded_overlap_unscanned', 0)}.",
          (f"Strict-mode sensitivity (--sealed-roles all): would remove {C['strict_mode_sensitivity']['extra_files_removed']} more "
           f"files ({C['strict_mode_sensitivity']['extra_gold_lines_removed']} gold lines; "
           f"{C['strict_mode_sensitivity']['per_bench']})." if 'strict_mode_sensitivity' in C else
           'Strict-mode sensitivity: not computed (sealed hashes not used or --sealed-roles all).'),
          'erebus: excluded from dataset v6 (D50).', '',
          '## Stable names (locked by the L101 probe)', '',
          "label_notion values: gold_line_in_slice, gold_in_function_not_in_slice, clean_contract_negative, no_gold_in_function; "
          "split_role values: cv, train_only_library, train_only_dominant_group, train_only_weak, excluded_conflict.",
          f"Gold source vs original dataset_clean: {C.get('gold_src_vs_original', {}).get('differ')} files differ; "
          f"vs probe source ({PROBE_GOLD_SRC}): {C.get('gold_src_vs_probe_fixv3b', {}).get('differ')} differ, "
          f"{C.get('gold_src_vs_probe_fixv3b', {}).get('missing_in_probe')} missing.", '']
    if C.get('weak'):
        wk = C['weak']
        L += ['## Weak labels (train-only)', '',
              f"Labels md5 {wk.get('labels_md5')}; joined {wk.get('labels_joined_to_slices')}/{wk.get('labels_input')}; "
              f"join-rate gate >=95% per type: {wk.get('gate_join_rate_ge_95pct')}; dedup weight: {wk.get('weak_dedup_weight')}.",
              f"**Weak positive rate: {wk.get('positive_rate')}** (report next to every GOLD+weak result).", '',
              'Dedup changes the 1:1 class balance of the weak labels (accepted: the shortcut gate is measured on exactly this set).',
              '| class | n | pos rate | weight pos | weight neg |', '|---|---|---|---|---|']
        L += [f"| {k} | {v['n']} | {v['pos_rate']} | {v['weight_pos']} | {v['weight_neg']} |"
              for k, v in sorted(wk.get('positive_rate_per_class', {}).items())]
        d117 = wk.get('d117_bad_span_dropped')
        if isinstance(d117, dict):
            L += ['', f"D117: weak rows dropped for an empty/<BLOCK>-only/punctuation-only VULN span: {d117.get('rows', 0)} "
                      f"(per kind {d117.get('per_kind', {})}; per class|pattern {d117.get('per_class_pattern', {})}); "
                      'remaining bad spans on the weak side: 0 (asserted).']
        c113 = wk.get('c113_dos_gas_negatives_dropped', {})
        if isinstance(c113, dict):
            L += ['', f"C113 (D106): DoS/Gas weak negatives kept = {c113.get('kept_whitelisted_rows', 0)} "
                      f"(whitelist {', '.join(c113.get('whitelist_kept_pids', []))}; per pid {c113.get('kept_per_pid', {})}); "
                      f"dropped = {c113.get('rows', 0)} (per pid {c113.get('dropped_per_pid', {})}). "
                      + ('This version has NO DoS/Gas weak negatives: they arrive with merged_v5 (DOS_V2_EMIT_NEG=1) in a later '
                         'dataset version.' if not c113.get('kept_whitelisted_rows') else '')]
        prc = wk.get('positive_rate_per_class', {})
        single = sorted(k for k, v in prc.items() if v.get('pos', 0) == 0 or v.get('neg', 0) == 0)
        L += ['', f"Weak classes with a single label after C113 + D111 (C104 will drop them): "
                  f"{', '.join(f'{k} ({prc[k].get(chr(112)+chr(111)+chr(115), 0)} pos / {prc[k].get(chr(110)+chr(101)+chr(103), 0)} neg)' for k in single) or 'none'}; "
                  f"classes with no weak rows: "
                  f"{', '.join(sorted({'DenialOfService', 'GasException', 'Reentrancy', 'IntegerUO', 'MishandledException', 'Timestamp', 'UnusedReturn', 'WeakAccessMod', 'TransactionOrderDependence'} - set(prc))) or 'none'}."]
        L += ['']
    L += [
          '## Gold-line accounting', '', '| status | lines |', '|---|---|']
    L += [f'| {k} | {v} |' for k, v in sorted(C.get('gold_lines_accounting', {}).items())]
    sx = C.get('gold_lines_status_x_stratum', {})
    L += ['', f"Scoring rule: in the eval stratum, `conflict` ({sx.get('conflict|eval', 0)}) and `covered_by_label0_group` "
          f"({sx.get('covered_by_label0_group|eval', 0)}) lines have no OOF prediction -> score 0 (miss), reported separately."]
    pc = C.get('gold_lines_accounting_per_class', {})
    for k in sorted(pc):
        tot = sum(v for st, v in pc[k].items() if st != 'duplicate_file')
        to = pc[k].get('covered_train_only', 0)
        if tot and to / tot >= 0.10:
            L.append(f"- {k}: {to}/{tot} gold lines ({to / tot:.0%}) are covered only by train-only groups "
                     f"(library/template or dominant) and are NOT evaluated; every {k} number must state this.")
    if a.exclude_no_ast and C.get('exclude_no_ast'):
        e = C['exclude_no_ast']
        L += ['', '## --exclude-no-ast (D63)', '',
              f"No-AST source: {e['source']} (parse-only OFF). GOLD: {e['gold_files_no_ast']}/{e['gold_files_kept']} files; "
              'their rows keep their fold (scored) but are dropped from every TRAIN split (column train_excluded_no_ast).', '',
              '| class | gold rows flagged | of which CV | positive rows flagged | gold lines in no-AST files |', '|---|---|---|---|---|']
        ks = sorted(set(e['gold_rows_flagged_per_class']) | set(e['gold_lines_in_no_ast_files_per_class']))
        L += [f"| {k} | {e['gold_rows_flagged_per_class'].get(k, 0)} | {e['gold_cv_rows_flagged_per_class'].get(k, 0)} | "
              f"{e['gold_pos_rows_flagged_per_class'].get(k, 0)} | {e['gold_lines_in_no_ast_files_per_class'].get(k, 0)} |" for k in ks]
        pb = e['probe_gold']
        L += ['', f"Shortcut probe GOLD (LR on is_window+compile_ok, OOF AUC, 95% cluster-bootstrap CI): before {pb['before'].get('auc')} "
              f"{pb['before'].get('ci95')} -> after {pb['after'].get('auc')} {pb['after'].get('ci95')}."]
        we = C.get('weak', {}).get('exclude_no_ast')
        if we:
            L += [f"WEAK: {we['files_no_ast']}/{we['files']} files no-AST ({we['source']}), {we['rows_removed']} rows removed; "
                  f"per class|label: {we['rows_removed_per_class_label']}.",
                  f"Per BCCC folder (DIAGNOSTIC ONLY, never a label): {we['files_no_ast_per_bccc_folder_DIAGNOSTIC_ONLY']} "
                  f"of {we['files_per_bccc_folder_DIAGNOSTIC_ONLY']}.",
                  f"Shortcut probe WEAK: before {we['probe_weak']['before'].get('auc')} {we['probe_weak']['before'].get('ci95')} -> "
                  f"after {we['probe_weak']['after'].get('auc')} {we['probe_weak']['after'].get('ci95')}."]
    L += ['', '## Leak check (max over folds)', '']
    L += [f'- {k}: {v}' for k, v in sorted(C.get('leak_check_summary', {}).items())]
    open(path, 'w', encoding='utf-8').write('\n'.join(L) + '\n')


def _json_default(o):
    if isinstance(o, (np.integer,)):
        return int(o)
    if isinstance(o, (np.floating,)):
        return float(o)
    if isinstance(o, (set, tuple)):
        return list(o)
    raise TypeError(type(o))


def export_dapt(a, D, an, kept, sh, sig, ftm, library_fn, OUT, log):
    """D110: danh sach corpus DAPT/TAPT da khu trung voi vang danh gia (cho Ban 5). Moi file .sol trong --dapt-export DIR."""
    src = a.dapt_export
    names = sorted(x for x in os.listdir(src) if x.endswith('.sol'))
    eval_ids = set(D.loc[D.fold >= 0, 'row_id'])
    ev = an[an['group_row_id'].isin(eval_ids)]
    gsrc = os.path.join(a.slices, 'src', 'NonVulnerable')
    cache = {}
    ev_ex, ev_tm = set(), set()
    for f_, l_ in zip(ev['file_name'], ev['anchor_line']):
        ex_, tm_ = anchor_fn_keys(os.path.join(gsrc, f_), int(l_), cache)
        if ex_:
            ev_ex.add(ex_); ev_tm.add(tm_)
    ev_files = sorted(set(ev['file_name']))
    ev_file_tm = set().union(*[ftm[n] for n in ev_files if n in ftm]) - library_fn if ev_files else set()
    gold_hash = {h for h, _ in file_filter(kept, gsrc).values()}
    H_all = load_sealed(a.no_sealed, None)[0]
    roles = None if a.sealed_roles == 'all' else set(a.sealed_roles.split(','))
    H_use = load_sealed(a.no_sealed, roles)[0]
    sealed = sealed_match(names, src, H_use)
    sealed.update(overlap_unscanned(names, lambda n: os.path.join(src, n), H_all, sealed))
    ff = file_filter(names, src)
    buckets = collections.defaultdict(list)
    for n in kept:
        for k in band_keys(sig[n]):
            buckets[k].append(n)
    rows = []
    for n in names:
        fns = file_functions(os.path.join(src, n))
        exs, tms = {x[2] for x in fns}, {x[3] for x in fns}
        shs = shingle_set(read_text(os.path.join(src, n)))
        cand = sorted({g for k in band_keys(minhash(shs)) for g in buckets.get(k, [])})
        r = {'file': n, 'bad_or_injected': ff[n][1], 'sealed_or_indep': sealed.get(n, ''),
             'file_dup_of_gold': int(ff[n][0] in gold_hash),
             'clone_of_gold_j07': int(any(jaccard(shs, sh[g]) >= JACCARD_T for g in cand)),
             'shares_eval_anchor_fn_exact': int(bool(exs & ev_ex)), 'shares_eval_anchor_fn_template': int(bool(tms & ev_tm)),
             'shares_eval_file_fn_template_nonlib': int(bool(tms & ev_file_tm))}
        r['keep_default'] = int(not (r['bad_or_injected'] or r['sealed_or_indep'] or r['file_dup_of_gold'] or r['clone_of_gold_j07']
                                     or r['shares_eval_anchor_fn_exact'] or r['shares_eval_anchor_fn_template']))
        r['keep_strict'] = int(r['keep_default'] and not r['shares_eval_file_fn_template_nonlib'])
        rows.append(r)
    df = pd.DataFrame(rows)
    df.to_csv(os.path.join(OUT, 'dapt_corpus.csv'), index=False, lineterminator='\n')
    cnt = {c: (int((df[c].astype(str) != '').sum()) if df[c].dtype == object else int(df[c].sum()))
           for c in df.columns if c != 'file'}
    log(f"D110 DAPT: {len(df)} file, giu {int(df.keep_default.sum())} (mac dinh), {int(df.keep_strict.sum())} (chat)")
    return {'src': os.path.relpath(os.path.abspath(src), REPO), 'files': int(len(df)), 'counts': cnt,
            'rule_default': 'drop: bad/injected, sealed/INDEP, file dup or MinHash>=0.7 clone of gold, any function (>=20 tokens) '
                            'exact or template equal to an anchor function of a gold EVAL row (fold>=0)',
            'rule_strict': 'default + any non-library function template shared with a gold EVAL file'}


def leak_check(allD, folds, clone_pairs_set, file_tmpl):
    res, mx6, mxb = {}, 0.0, 0.0
    nbr = collections.defaultdict(set)
    for x, y in clone_pairs_set:
        nbr[x].add(y); nbr[y].add(x)
    for k in range(folds):
        te = allD[allD.fold == k]
        tr = allD[(allD.fold != k) & (allD.fold != -2)]
        trcv = tr[tr.fold >= 0]
        k6, kb, ks, kt = set(tr.t6_key), set(tr.body_key), set(tr.seq_sha1), set(tr.tmpl_key)
        tp = te[te.label == 1]
        files_tr, files_trcv = set(tr.file_name), set(trcv.file_name)
        n = max(len(te), 1)
        r = {'test_rows': int(len(te)), 'train_rows': int(len(tr)),
             't6_key_overlap': round(float(te.t6_key.isin(k6).sum() / n), 6),
             'function_body_key_overlap': round(float(te.body_key.isin(kb).sum() / n), 6),
             'template_key_overlap': round(float(te.tmpl_key.isin(kt).sum() / n), 6),
             'template_key_overlap_pos': round(float(tp.tmpl_key.isin(kt).sum() / max(len(tp), 1)), 6),
             'token_seq_overlap_any_type': round(float(te.seq_sha1.isin(ks).sum() / n), 6),
             'test_rows_file_in_cv_train': round(float(te.file_name.isin(files_trcv).sum() / n), 6),
             'test_rows_file_clone_in_cv_train': round(float(sum(bool(nbr[f] & files_trcv) for f in te.file_name) / n), 6),
             'test_rows_file_also_gives_train_only_rows': round(float(te.file_name.isin(files_tr - files_trcv).sum() / n), 6)}
        trt = set().union(*[file_tmpl.get(f, set()) for f in files_trcv]) if files_trcv else set()
        tef = sorted(set(te.file_name))
        r['test_files'] = len(tef)
        r['test_files_sharing_any_function_template_with_cv_train'] = int(sum(bool(file_tmpl.get(f, set()) & trt) for f in tef))
        un = te[te.seen_fn_template == 0]
        unf = sorted(set(un.file_name))
        r['test_rows_unseen'] = int(len(un))
        r['test_pos_unseen'] = int(un.label.sum())
        r['unseen_test_files_sharing_function_template_with_cv_train'] = int(sum(bool(file_tmpl.get(f, set()) & trt) for f in unf))
        res[f'fold{k}'] = r
        mx6, mxb = max(mx6, r['t6_key_overlap']), max(mxb, r['function_body_key_overlap'])
    res['summary'] = {'max_t6_overlap': mx6, 'max_body_overlap': mxb,
                      'max_template_overlap': max(res[f'fold{k}']['template_key_overlap'] for k in range(folds)),
                      'max_template_overlap_pos': max(res[f'fold{k}']['template_key_overlap_pos'] for k in range(folds)),
                      'max_test_files_sharing_function_template': max(
                          res[f'fold{k}']['test_files_sharing_any_function_template_with_cv_train'] for k in range(folds)),
                      'max_unseen_test_files_sharing_function_template': max(
                          res[f'fold{k}']['unseen_test_files_sharing_function_template_with_cv_train'] for k in range(folds)),
                      'max_token_seq_overlap': max(res[f'fold{k}']['token_seq_overlap_any_type'] for k in range(folds)),
                      'max_file_clone_overlap_cv': max(res[f'fold{k}']['test_rows_file_clone_in_cv_train'] for k in range(folds)),
                      'gate_t6_zero': mx6 == 0.0}
    return res


def build_weak(a, D, an, kept, sh, sig, library, library_tmpl, gold_fn_tmpl, km, drop_ids, C, log):
    """Slice BCCC nhan yeu -> chi train. Bo moi thu trung voi GOLD."""
    wsrc = a.weak_src
    if wsrc is None:
        d0 = os.path.dirname(os.path.abspath(a.weak))
        for cand in (os.path.join(d0, 'src', 'NonVulnerable'), os.path.join(os.path.dirname(d0), 'src', 'NonVulnerable')):
            if os.path.isdir(cand):
                wsrc = cand
                break
    if wsrc is None:
        raise SystemExit('--weak-src khong tim thay')
    w = pd.read_csv(a.weak, low_memory=False)
    w['_ord'] = np.arange(len(w))
    w = w[w['tokenization_source'] == 'anchor_slice'].copy()
    WC = collections.OrderedDict()
    WC['rows_input'] = int(len(w))
    w['_orig_type'] = w['anchor_vuln_type'].astype(str)   # loai anchor goc cua slice (truoc khi bo Safe_), cho bo loc C113
    src_w = None
    if a.weak_labels:
        # nhan + trong so CEM tu weak_train_v1.csv: join (file, anchor_line, anchor_vuln_type); GIU NGUYEN cot weight (C103)
        lab = pd.read_csv(a.weak_labels)
        lab = lab.rename(columns={'file': 'file_name'})
        lab['_lk'] = np.arange(len(lab))
        WC['labels_input'] = int(len(lab))
        WC['labels_md5'] = md5_file(a.weak_labels)
        if WC['labels_md5'] in BANNED_WEAK_LABEL_MD5:
            if not a.plumbing_check:
                raise SystemExit(f"{BANNED_WEAK_LABEL_MD5[WC['labels_md5']]} bi cam cho train; chi dung voi --plumbing-check")
            WC['banned_labels'] = BANNED_WEAK_LABEL_MD5[WC['labels_md5']]
        if 'weight' not in lab.columns or lab['weight'].isna().any():
            raise SystemExit('--weak-labels phai co cot weight day du (C103)')
        if 'label_notion' in w.columns:
            w = w.drop(columns=['label_notion'])
        # join (file, anchor_line, class); class = loai anchor bo tien to Safe_. Neu ca anchor thuong va Safe_ cung khop,
        # uu tien dong co anchor_vuln_type trung dung voi nhan.
        w['class'] = w['anchor_vuln_type'].astype(str).str.replace(r'^Safe_', '', regex=True)
        w = w.rename(columns={'anchor_vuln_type': 'slice_anchor_vuln_type'})
        w = w.merge(lab[['file_name', 'anchor_line', 'class', 'anchor_vuln_type', 'weak_label', 'weak_tier', 'weak_rule', 'weight',
                         'template_group', 'label_notion', '_lk']].rename(columns={'weight': 'weight_src'}),
                    on=['file_name', 'anchor_line', 'class'], how='inner')
        w['_exact'] = (w['slice_anchor_vuln_type'] != w['anchor_vuln_type']).astype(int)
        w = w.sort_values(['_lk', '_exact', '_ord'], kind='mergesort').drop_duplicates('_lk', keep='first')
        w = w.sort_values('_ord', kind='mergesort')
        WC['labels_joined_to_slices'] = int(len(w))
        WC['labels_without_slice'] = int(len(lab) - len(w))
        WC['labels_without_slice_per_type'] = lab[~lab._lk.isin(set(w._lk))]['anchor_vuln_type'].value_counts().sort_index().to_dict()
        tot_t = lab['anchor_vuln_type'].value_counts()
        got_t = lab[lab._lk.isin(set(w._lk))]['anchor_vuln_type'].value_counts()
        WC['join_rate_per_type'] = {t: round(float(got_t.get(t, 0) / n), 4) for t, n in sorted(tot_t.items())}
        low = {t: r for t, r in WC['join_rate_per_type'].items() if r < WEAK_JOIN_MIN}
        WC['gate_join_rate_ge_95pct'] = not low
        if low and not a.plumbing_check:
            raise SystemExit(f'cong noi nhan yeu truot (< {WEAK_JOIN_MIN:.0%}): {low}. Sinh lai nhan yeu tren anchor moi, '
                             'khong noi gan dung (RESEARCH_NOTE_v6 muc 9)')
        # assert: trong so sau join == trong so nguon (theo tung dong nhan)
        src_w = lab.set_index('_lk')['weight']
        j = w.sort_values('_lk')
        h_out = hashlib.md5(','.join(f'{x:.10g}' for x in j['weight_src']).encode()).hexdigest()
        h_src = hashlib.md5(','.join(f'{x:.10g}' for x in src_w.loc[j['_lk']]).encode()).hexdigest()
        if h_out != h_src:
            raise SystemExit('weak weight column changed during join (C103)')
        WC['weight_md5_joined_equals_source'] = h_out
        w['label'] = w['weak_label'].astype(int)
        w['_label_type'] = w['anchor_vuln_type'].astype(str)
        w['anchor_vuln_type'] = w['class']
    elif 'weak_label' in w.columns:
        w['label'] = w['weak_label'].astype(int)
        w['label_notion'] = 'weak_label_column'
    else:
        tier = w['anchor_tier'].astype(str)
        safe = w['anchor_vuln_type'].astype(str).str.startswith('Safe_') | (tier == 'N')
        w['label'] = np.where(tier == 'A', 1, np.where(safe, 0, -1))
        w['label_notion'] = np.where(tier == 'A', 'rule_tierA_positive', np.where(safe, 'safe_anchor_negative', 'unlabelled_tierBC'))
        w['anchor_vuln_type'] = w['anchor_vuln_type'].astype(str).str.replace(r'^Safe_', '', regex=True)
    WC['rows_by_notion'] = w['label_notion'].value_counts().sort_index().to_dict()
    w = w[w['label'] >= 0].copy()
    # C113 (dong theo D106): CHI GIU am DoS/Gas co pid trong danh sach trang DOS_N1/N2/N4, gan label_source =
    # label_notion = rule_llm_validated (kiem dinh = LLM-LLM dong thuan); BO moi am DoS/Gas khac (DOS_N3, SAFE_DOS cu,
    # Safe_DenialOfService/Safe_GasException pid khac, nhan 0 DoS/Gas khong thuoc danh sach). Luon bat; chi ap len --weak.
    if len(w):
        DOS_SAFE = {'Safe_DenialOfService', 'Safe_GasException'}
        def _col(c):
            return w[c].astype(str) if c in w.columns else pd.Series('', index=w.index)
        pid, rule = _col('anchor_pattern_id'), _col('weak_rule')
        m_type = _col('_orig_type').isin(DOS_SAFE) | _col('slice_anchor_vuln_type').isin(DOS_SAFE) | _col('_label_type').isin(DOS_SAFE)
        m_pid = pid.str.startswith('DOS_N') | (pid == 'SAFE_DOS') | rule.str.startswith('DOS_N') | (rule == 'SAFE_DOS')
        m_neg = (w['label'] == 0) & w['anchor_vuln_type'].astype(str).isin({'DenialOfService', 'GasException'})
        cand = m_type | m_pid | m_neg
        keep = cand & (w['label'] == 0) & (pid.isin(C113_PID_WHITELIST) | rule.isin(C113_PID_WHITELIST))
        m = cand & ~keep
        key = pid.where(pid.isin(C113_PID_WHITELIST) | pid.str.startswith('DOS') | (pid == 'SAFE_DOS'), rule)
        WC['c113_dos_gas_negatives_dropped'] = {
            'scope': 'weak labels only (--weak); hand labels (GOLD) untouched',
            'whitelist_kept_pids': sorted(C113_PID_WHITELIST),
            'rows': int(m.sum()), 'by_safe_type': int((m_type & m).sum()), 'by_pid_or_rule': int((m_pid & m).sum()),
            'by_label0_dos_gas_class': int((m_neg & m).sum()),
            'kept_whitelisted_rows': int(keep.sum()),
            'kept_per_pid': dict(sorted(collections.Counter(key[keep]).items())),
            'dropped_per_pid': dict(sorted(collections.Counter(key[m].replace('', 'none')).items())),
            'per_class_label': {f'{k[0]}|{k[1]}': int(v) for k, v in w[m].groupby(['anchor_vuln_type', 'label']).size().sort_index().items()}}
        log(f"C113: bo {int(m.sum())} dong am DoS/Gas, giu {int(keep.sum())} dong danh sach trang")
        if keep.any():
            w.loc[keep, 'label_notion'] = 'rule_llm_validated'
            w['label_source'] = np.where(keep, 'rule_llm_validated', '')
        w = w[~m].copy()
    else:
        WC['c113_dos_gas_negatives_dropped'] = {'rows': 0, 'scope': 'weak labels only (--weak); hand labels (GOLD) untouched'}
    w['anchor_line'] = w['anchor_line'].fillna(0).astype(int)
    # file
    names = sorted(set(w['file_name']))
    ff = file_filter(names, wsrc)
    gold_hash = {h for h, _ in file_filter(kept, os.path.join(a.slices, 'src', 'NonVulnerable')).values()}
    wroles = None if a.sealed_roles == 'all' else set(a.sealed_roles.split(','))
    SH, sinfo = load_sealed(a.no_sealed, wroles)
    wsealed = sealed_match(names, wsrc, SH)
    if wroles is not None and isinstance(sinfo.get('sealed_hashes'), dict):
        unsc = overlap_unscanned(names, lambda n: os.path.join(wsrc, n), load_sealed(a.no_sealed, None)[0], wsealed)
        wsealed.update(unsc)
        WC['files_excluded_overlap_unscanned'] = len(unsc)
    WC['files_excluded_sealed_or_lock'] = len(wsealed)
    bad = {n for n, (h, r) in ff.items() if r or h in gold_hash or n in wsealed}
    seenh, dupw = {}, set()
    for n in names:
        if n in bad:
            continue
        h = ff[n][0]
        if h in seenh:
            dupw.add(n)
        else:
            seenh[h] = n
    # clone voi gold
    buckets = collections.defaultdict(list)
    for n in kept:
        for k in band_keys(sig[n]):
            buckets[k].append(n)
    clone_gold = set()
    for n in names:
        if n in bad or n in dupw:
            continue
        s = shingle_set(read_text(os.path.join(wsrc, n)))
        cand = sorted({g for k in band_keys(minhash(s)) for g in buckets.get(k, [])})
        if any(jaccard(s, sh[g]) >= JACCARD_T for g in cand):
            clone_gold.add(n)
    WC['files'] = len(names)
    WC['files_bad_or_same_as_gold'] = len(bad)
    WC['files_internal_duplicate'] = len(dupw)
    WC['files_clone_of_gold'] = len(clone_gold)
    w = w[~w['file_name'].isin(bad | dupw | clone_gold)].copy()
    # khoa
    t6, body, tm, sq, sqlen, fs, fe = [], [], [], [], [], [], []
    for r in w.itertuples(index=False):
        k6, kb, kt, s, e = km.keys(os.path.join(wsrc, r.file_name), int(r.anchor_line), r.anchor_vuln_type)
        h, ln = seq_hash(r.indices, drop_ids)
        t6.append(k6); body.append(kb); tm.append(kt); sq.append(h); sqlen.append(ln); fs.append(s); fe.append(e)
    w['t6_key'], w['body_key'], w['tmpl_key'], w['seq_sha1'], w['seq_len'], w['fn_start'], w['fn_end'] = t6, body, tm, sq, sqlen, fs, fe
    gold_body = set(an['body_key']) - library
    gold_tmpl = set(an['tmpl_key']) - library_tmpl
    gold_seq = set(zip(an['anchor_vuln_type'], an['seq_sha1']))
    hit = w['body_key'].isin(gold_body) | w['tmpl_key'].isin(gold_tmpl) | w['tmpl_key'].isin(gold_fn_tmpl) | pd.Series([(t, q) in gold_seq for t, q in zip(w.anchor_vuln_type, w.seq_sha1)], index=w.index)
    WC['rows_sharing_gold_key_dropped'] = int(hit.sum())
    w = w[~hit].copy()
    # D63 truoc D110/D111 (REVIEW_PIPELINE 17 MINOR 1): dai dien nhom D111 phai lay tu file bien dich duoc
    if a.exclude_no_ast and len(w):
        wnoast, wsrc_name = file_no_ast(w, a.weak_compile_status)
        w['compile_ok'] = (~w['file_name'].isin(wnoast)).astype(int)
        w['is_window'] = (w['slice_method'].astype(str) == 'window').astype(int) if 'slice_method' in w.columns else 0
        fmap = {}
        fm = os.path.join(REPO, BCCC_FILES_MAP)
        if os.path.exists(fm):
            fmap = json.load(open(fm, encoding='utf-8'))
        def folder(n):   # chan doan, KHONG phai nhan
            p_ = fmap.get(n, '')
            return p_.split('/')[1] if p_.count('/') >= 2 else (p_.split('/')[0] if p_ else 'unknown')
        exw = w[w.compile_ok == 0]
        WC['exclude_no_ast'] = {
            'source': wsrc_name, 'files': int(w.file_name.nunique()), 'files_no_ast': int(exw.file_name.nunique()),
            'rows_removed': int(len(exw)),
            'rows_removed_per_class_label': {f'{k[0]}|{k[1]}': int(v) for k, v in
                                             exw.groupby(['anchor_vuln_type', 'label']).size().sort_index().items()},
            'files_no_ast_per_bccc_folder_DIAGNOSTIC_ONLY': dict(sorted(collections.Counter(
                folder(n) for n in sorted(set(exw.file_name))).items())),
            'files_per_bccc_folder_DIAGNOSTIC_ONLY': dict(sorted(collections.Counter(
                folder(n) for n in sorted(set(w.file_name))).items())),
            'files_map': BCCC_FILES_MAP if fmap else 'MISSING'}
        WC['exclude_no_ast']['probe_weak'] = {
            'before': shortcut_probe(w, 'label', 'file_name'),
            'after': shortcut_probe(w[w.compile_ok == 1], 'label', 'file_name')}
        w = w[w.compile_ok == 1].copy()
    # ---- D110 (mac dinh BAT): bo moi dong yeu co ham anchor trung (exact hoac khuon) voi ham anchor cua BAT KY dong
    # vang dung de danh gia (fold CV >= 0; gom ca thanh vien dedup cua nhom do). Cung trich xuat ham cho hai phia.
    eval_ids = set(D.loc[D.fold >= 0, 'row_id'])
    ev = an[an['group_row_id'].isin(eval_ids)]
    gsrc = os.path.join(a.slices, 'src', 'NonVulnerable')
    fcache = {}
    ev_ex, ev_tm = set(), set()
    for f_, l_ in zip(ev['file_name'], ev['anchor_line']):
        ex_, tm_ = anchor_fn_keys(os.path.join(gsrc, f_), int(l_), fcache)
        if ex_:
            ev_ex.add(ex_); ev_tm.add(tm_)
    wk = [anchor_fn_keys(os.path.join(wsrc, f_), int(l_), fcache) for f_, l_ in zip(w['file_name'], w['anchor_line'])]
    w['_fn_exact'] = [k[0] for k in wk]
    w['_fn_tmpl'] = [k[1] for k in wk]
    ev_t6, ev_body, ev_tk = set(ev['t6_key']), set(ev['body_key']), set(ev['tmpl_key'])
    d110 = (w['_fn_exact'].isin(ev_ex) | w['_fn_tmpl'].isin(ev_tm) | w['t6_key'].isin(ev_t6) | w['body_key'].isin(ev_body)
            | w['tmpl_key'].isin(ev_tk))
    WC['d110_eval_function_overlap_dropped'] = {
        'gold_eval_rows': int(len(ev)), 'gold_eval_anchor_functions_exact': len(ev_ex), 'gold_eval_anchor_templates': len(ev_tm),
        'rows': int(d110.sum()),
        'by_exact_fn': int(w['_fn_exact'].isin(ev_ex).sum()), 'by_template_fn': int(w['_fn_tmpl'].isin(ev_tm).sum()),
        'by_function_keys_t6_body_tmpl': int((w['t6_key'].isin(ev_t6) | w['body_key'].isin(ev_body) | w['tmpl_key'].isin(ev_tk)).sum()),
        'per_class_label': {f'{k[0]}|{k[1]}': int(v) for k, v in
                            w[d110].groupby(['anchor_vuln_type', 'label']).size().sort_index().items()}}
    log(f"D110: bo {int(d110.sum())} dong yeu trung ham voi dong vang danh gia")
    w = w[~d110].copy()
    # ---- D111: phia yeu toi da 1 anchor cho moi (lop, ham) - khu trung theo KHUON ham (khong ap len vang). Nhom co nhan
    # khac nhau -> bo ca nhom; con lai giu dong dau theo (file, anchor_line, thu tu goc).
    if len(w):
        w['_fkey'] = [ft if isinstance(ft, str) and ft else 'T6:' + tk for ft, tk in zip(w['_fn_tmpl'], w['tmpl_key'])]
        w = w.sort_values(['file_name', 'anchor_line', '_ord'], kind='mergesort')
        g = w.groupby(['anchor_vuln_type', '_fkey'], sort=False)['label']
        mixed = g.transform('nunique') > 1
        first = ~w.duplicated(['anchor_vuln_type', '_fkey'], keep='first')
        keep = first & ~mixed
        WC['d111_one_anchor_per_class_function'] = {
            'rows_in': int(len(w)), 'rows_kept': int(keep.sum()), 'rows_dropped_duplicate': int((~first & ~mixed).sum()),
            'rows_dropped_mixed_label_groups': int(mixed.sum()), 'mixed_groups': int(w.loc[mixed, ['anchor_vuln_type', '_fkey']]
                                                                                    .drop_duplicates().shape[0]),
            'kept_per_class_label': {f'{k[0]}|{k[1]}': int(v) for k, v in
                                     w[keep].groupby(['anchor_vuln_type', 'label']).size().sort_index().items()},
            'dropped_per_class_label': {f'{k[0]}|{k[1]}': int(v) for k, v in
                                        w[~keep].groupby(['anchor_vuln_type', 'label']).size().sort_index().items()}}
        w = w[keep].sort_values('_ord', kind='mergesort').copy()
    C['_d110_eval_sets'] = (ev_ex, ev_tm, ev_t6, ev_body, ev_tk)
    wv = next((p_ for p_ in (os.path.join(os.path.dirname(os.path.abspath(a.weak)), 'vocab_run.json'),
                             os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(a.weak))), 'vocab_run.json'))
               if os.path.exists(p_)), None)
    if wv and len(w):
        # D117: phia yeu/khong nhan -> BO dong co doan VULN rong / chi <BLOCK> / chi dau cau (vd TIME_001 roi vao `_;` cua
        # modifier), ghi so theo lop + pattern, roi kiem = 0. Phia GOLD van la cong cung (dung build).
        kinds = blockspan_kinds(w, wv)
        badm = pd.Series([k in ('empty', 'block_only', 'punct_only') for k in kinds], index=w.index)
        pcol = w['anchor_pattern_id'].astype(str) if 'anchor_pattern_id' in w.columns else pd.Series('?', index=w.index)
        WC['d117_bad_span_dropped'] = {
            'rows': int(badm.sum()),
            'per_kind': dict(sorted(collections.Counter(k for k, b in zip(kinds, badm) if b).items())),
            'per_class_pattern': {f'{c}|{p_}': int(v) for (c, p_), v in
                                  pd.DataFrame({'c': w.loc[badm, 'anchor_vuln_type'].astype(str), 'p': pcol[badm]})
                                  .groupby(['c', 'p']).size().sort_index().items()}}
        if badm.any():
            log(f"D117: bo {int(badm.sum())} dong yeu co doan VULN rong/chi BLOCK/chi dau cau")
            w = w[~badm].copy()
        wb = blockspan_counts(w, wv)
        WC['blockspan_gate'] = dict(wb, gate_pass=wb['bad_span'] == 0, enforced=True, after_d117_drop=True)
        if wb['bad_span']:
            raise SystemExit(f"D117 (weak): van con {wb['bad_span']} dong co doan VULN xau sau khi bo")
    elif not a.plumbing_check:
        raise SystemExit('D67 (weak): khong tim thay vocab_run.json de kiem doan VULN')
    if 'weight_src' in w.columns:
        w['weight'] = w['weight_src'].astype(float) * a.weak_weight_scale
        WC['weight_source'] = f'weak labels CEM weight x {a.weak_weight_scale}'
        WC['weight_mass_kept_before_dedup'] = round(float(w['weight'].sum()), 6)
    elif 'weight' in w.columns:
        w['weight'] = w['weight'].astype(float) * a.weak_weight_scale
        WC['weight_source'] = f'weak csv weight column x {a.weak_weight_scale}'
    else:
        w['weight'] = a.weak_weight
        WC['weight_source'] = f'constant {a.weak_weight} (no weight column)'
    w['clean_file'] = 0
    w['gold_in_slice_v6'] = np.nan
    w['gold_in_function'] = np.nan
    w['gold_outside_slice'] = 0
    # Phan bien Nhan (v2): trong so = max (giu trong so tang); nhom trung co BAT KY nhan khac nhau -> bo ca nhom;
    # dai dien chon tat dinh (sap theo file, anchor_line, loai, thu tu goc)
    if len(w):
        WD, wmap = dedup_slices(w, a.weak_source, weight_agg=a.weak_dedup_weight, conflict_min=1e-9)
    else:
        WD, wmap = w, {}
    WC['weak_dedup_weight'] = a.weak_dedup_weight
    WC['conflict_rule'] = 'any label disagreement in a (class, token-seq) group -> whole group dropped'
    if len(WD):
        WC['conflict_groups_dropped'] = int(WD.conflict.sum())
        WC['conflict_rows_dropped'] = int(WD.loc[WD.conflict == 1, 'dup_count'].sum())
        keep_ids = set(WD.loc[WD.conflict == 0, 'row_id'])
        # LABELS sau join: moi dong nhan yeu da noi, nhom dedup cua no, va co giu/khong
        J = w[['file_name', 'anchor_line', 'anchor_vuln_type', 'label', 'weight'] +
              [c for c in ('weak_tier', 'weak_rule', 'template_group', 'label_notion', 'weight_src', 'slice_anchor_vuln_type')
               if c in w.columns]].rename(columns={'anchor_vuln_type': 'class', 'label': 'weak_label'}).copy()
        J['group_row_id'] = [wmap[(t, q)] for t, q in zip(w['anchor_vuln_type'], w['seq_sha1'])]
        J['kept_group'] = J['group_row_id'].isin(keep_ids).astype(int)
        WC['_joined_labels'] = J.sort_values(['file_name', 'anchor_line', 'class'], kind='mergesort')
        WD = WD[WD.conflict == 0].reset_index(drop=True)
    if len(WD):
        WD['is_library'] = [int(b in library or t in library_tmpl) for b, t in zip(WD['body_key'], WD['tmpl_key'])]
        WD['split_role'] = np.where(WD.conflict == 1, 'excluded_conflict', 'train_only_weak')
        WD['fold'] = np.where(WD.conflict == 1, -2, -1)
        WD['group_id'] = ''
        WD['seen_fn_template'] = 0
        WD['dominant_group'] = 0
        WD['largest_group'] = 0
    WC['slices_after_dedup'] = int(len(WD))
    if len(WD):
        WC['weight_mass_after_dedup_nonconflict'] = round(float(WD.loc[WD.conflict == 0, 'weight'].sum()), 6)
    WC['conflict_groups'] = int(WD['conflict'].sum()) if len(WD) else 0
    WC['pos_per_class'] = WD[WD.get('conflict', 0) == 0].groupby('anchor_vuln_type')['label'].sum().astype(int).sort_index().to_dict() if len(WD) else {}
    WC['neg_total'] = int(((WD.label == 0) & (WD.conflict == 0)).sum()) if len(WD) else 0
    if len(WD):
        okw = WD[WD.conflict == 0]
        # REVIEW_EVAL 9.1: ty le duong cua nhan yeu phai bao kem moi ket qua GOLD + yeu
        WC['positive_rate'] = round(float(okw.label.mean()), 4)
        WC['positive_rate_per_class'] = {k: {'n': int(len(g)), 'pos_rate': round(float(g.label.mean()), 4),
                                             'pos': int((g.label == 1).sum()), 'neg': int((g.label == 0).sum()),
                                             'weight_pos': round(float(g.loc[g.label == 1, 'weight'].sum()), 4),
                                             'weight_neg': round(float(g.loc[g.label == 0, 'weight'].sum()), 4)}
                                         for k, g in okw.groupby('anchor_vuln_type')}
    J = WC.pop('_joined_labels', None)
    if len(WD):
        ev_ex, ev_tm, ev_t6, ev_body, ev_tk = C['_d110_eval_sets']
        ov = int((WD['t6_key'].isin(ev_t6) | WD['body_key'].isin(ev_body) | WD['tmpl_key'].isin(ev_tk)).sum())
        WC['d110_assert_weak_vs_gold_eval_function_key_overlap'] = ov
        if ov:
            raise SystemExit(f'D110: {ov} dong yeu con trung khoa ham voi dong vang danh gia')
    C['weak'] = WC
    C['_weak_joined_labels'] = J
    log(f"weak: {WC['rows_input']} dong -> {len(WD)} nhom")
    return WD


if __name__ == '__main__':
    main()

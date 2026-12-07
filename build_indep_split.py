#!/usr/bin/env python3
"""
build_indep_split.py  (2026-11-12)
================================================================================
Niem phong bo TEST DOC LAP thanh 2 phan theo CUM: INDEP-DEV va INDEP-LOCK
(PLAN.md muc 2.3 buoc 5). Chi DOC; khong sua gi trong independent_test/ hay
independent_slices/ (dong bang).

Nguon (pool doc lap):
  external_benchmarks/independent_slices/src/NonVulnerable/{cgt,scrubd}__*.sol  (1956 file)
  external_benchmarks/independent_slices/files.json      (ten stage -> duong dan goc, nguon CGT)
  external_benchmarks/independent_test/cgt_contract_labels.json   (CGT, cap contract, DASP)
  external_benchmarks/independent_test/scrubd_function_labels.json (SCRUBD-CD, cap ham, RE/UX)

Bench cua tung CAP (file, lop) CGT, theo cot `dataset` cua cgt/consolidated.csv:
  cgt_human     moi nguon cua cap thuoc HUMAN = {CodeSmells, JiuZhou, SWCregistry, NotSoSmartC, EverEvolvingG}
  cgt_solidifi  co nguon SolidiFI (loi tiem theo khuon; chi bao rieng)
  cgt_tool      con lai (nhan cong cu: Zeus, ContractFuzzer, ...; chi bao rieng)
Bench cua FILE = cgt_human neu co >=1 cap human, cgt_solidifi neu co cap SolidiFI, nguoc lai cgt_tool; scrubd.

Buoc:
 1. Kiem ke: so file moi bench; so contract duong theo lop (CGT) va so ham duong (SCRUBD).
 2. "Da bi mo" -> bat buoc DEV: teacher pilot (teacher_pilot/api_pilot_files.txt), gold-check
    (cac duong dan external_benchmarks/* trong teacher_labels_v1/manifest), hybrid_eval_v1
    (CHI doc truong 'path' cua manifest), teacher_labels_v1 (1000 file BCCC: so trung noi dung).
 3. Khu trung voi du lieu train: handlabel_slices_v5/src, handlabel_slices_fixv3b/src,
    bccc_clean_v1/src, va file BCCC cua teacher_labels_v1. Ba phep:
      (a) hash noi dung chuan hoa (bo chu thich, gop khoang trang);
      (b) MinHash cap contract (shingle 5 token, 64 perm, 16 band) + Jaccard THAT >= 0.7;
      (c) khoa than ham (function_keys: tokenize '+delims', doi ten VAR_n/FUNC_n), bo khoa
          "thu vien" (xuat hien o > 20 cum MinHash cua toan kho) va khoa < MIN_KEY_TOKENS token.
    File trung -> co co, ca CUM cua no vao DEV, khong bao gio vao LOCK.
 4. Cum trong pool = union-find tren (a) + (b) + (c) giua cac file pool. Cum con lai (khong
    bi ep DEV) chia ~50/50 DEV/LOCK, phan tang theo (bench, lop duong hiem nhat cua cum),
    thu tu trong tang = sha256(SEED:cluster_id) -> tat dinh.
 5. Bao cao so cum duong moi lop trong DEV/LOCK; lop < 30 cum duong o LOCK = "chi mo ta".

Chay:  /home/lvnhuong/anaconda3/bin/python -I build_indep_split.py [--out external_benchmarks/indep_split_v1]
Ket qua (trong --out): inventory.txt, DEV.json, LOCK.json, DEV_labels.json, LOCK_labels.json,
  LOCK.sha256, split_report.txt, overlap_report.json, EVAL_LOG.md
Khong ghi thoi gian vao file -> chay lai cho md5 giong het.
================================================================================
"""
import argparse
import csv
import glob
import hashlib
import json
import os
import re
import sys
import zlib
from collections import Counter, defaultdict

import numpy as np

BASE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, BASE)  # python -I bo thu muc script khoi sys.path; code repo la code tin cay
import eval_token_v2_tfidf as E  # noqa: E402
from function_keys import keep_words  # noqa: E402

SEED = 20261112
SHINGLE_K, NUM_PERM, NUM_BANDS = 5, 64, 16
ROWS = NUM_PERM // NUM_BANDS
M31 = (1 << 31) - 1
JACCARD_T = 0.7
LIB_CLUSTERS = 20          # khoa ham o > 20 cum MinHash = code thu vien, khong dung de noi
MIN_KEY_TOKENS = 25        # khoa ham ngan hon (getter, setter 1 dong) khong dung de noi
DESCRIBE_ONLY = 30         # < 30 cum duong trong LOCK -> chi mo ta

HUMAN = {'CodeSmells', 'JiuZhou', 'SWCregistry', 'NotSoSmartC', 'EverEvolvingG'}
DASP = {'1': 'reentrancy', '2': 'access_control', '3': 'arithmetic', '4': 'unchecked_low_level_calls',
        '5': 'denial_of_service', '6': 'bad_randomness', '7': 'front_running', '8': 'time_manipulation'}
CGT_CLASSES = list(DASP.values())
SCRUBD_CLASSES = ['RE', 'UX']
BENCHES = ['cgt_human', 'scrubd', 'cgt_tool', 'cgt_solidifi']
HEADLINE = ('cgt_human', 'scrubd')
BENCH_PRIORITY = {b: i for i, b in enumerate(BENCHES)}

EB = 'external_benchmarks'
POOL_SRC = f'{EB}/independent_slices/src/NonVulnerable'
TRAIN_DIRS = {'handlabel_v5': f'{EB}/handlabel_slices_v5/src',
              'handlabel_fixv3b': f'{EB}/handlabel_slices_fixv3b/src',
              'bccc_clean_v1': f'{EB}/bccc_clean_v1/src'}

_COMMENT = re.compile(r'//[^\n]*|/\*.*?\*/', re.S)
_STRING = re.compile(r'"[^"\n]*"|\'[^\'\n]*\'')
_TOKEN = re.compile(r'[A-Za-z_]\w*|[^\s]')


def sha256_file(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''):
            h.update(b)
    return h.hexdigest()


def read(p):
    with open(p, encoding='utf-8', errors='replace') as f:
        return f.read()


def norm_hash(code):
    """hash noi dung chuan hoa: bo chu thich, gop moi khoang trang."""
    t = ' '.join(_COMMENT.sub(' ', code).split())
    return hashlib.sha256(t.encode('utf-8')).hexdigest()


def shingles(code):
    """tap hash (crc32, on dinh giua cac lan chay) cua n-gram 5 token; bo chu thich + chuoi."""
    toks = _TOKEN.findall(_STRING.sub('"', _COMMENT.sub(' ', code)))
    if len(toks) < SHINGLE_K:
        return {zlib.crc32(' '.join(toks).encode()) & M31} if toks else set()
    return {zlib.crc32(' '.join(toks[i:i + SHINGLE_K]).encode()) & M31 for i in range(len(toks) - SHINGLE_K + 1)}


def minhash(arr, pa, pb):
    if not len(arr):
        return np.full(NUM_PERM, M31, dtype=np.int64)
    out = np.empty(NUM_PERM, dtype=np.int64)
    for s in range(0, len(arr), 4096):  # chia khoi de tiet kiem RAM
        v = ((pa[None, :] * arr[s:s + 4096, None] + pb[None, :]) % M31).min(axis=0)
        out = v if s == 0 else np.minimum(out, v)
    return out


def jac(a, b):
    """Jaccard that tren 2 mang shingle da sap xep, khong trung."""
    if not len(a) and not len(b):
        return 1.0
    i = len(np.intersect1d(a, b, assume_unique=True))
    return i / (len(a) + len(b) - i)


def function_keys(code, keep):
    """khoa (sha1 16 byte) cua TUNG than ham trong file, cung token hoa voi function_keys.py."""
    lines = E._COMMENT_RE.sub(lambda m: re.sub(r'[^\n]', ' ', m.group()), code).split('\n')
    out, i, n = set(), 0, len(lines)
    while i < n:
        if not E._FUNC_RE.search(lines[i]):
            i += 1
            continue
        depth, seen, end = 0, False, None
        for j in range(i, n):
            depth += lines[j].count('{') - lines[j].count('}')
            seen = seen or '{' in lines[j]
            if (seen and depth <= 0) or (not seen and ';' in lines[j]):
                end = j
                break
        if end is None:
            break
        if seen:
            toks = E.tokenize('\n'.join(lines[i:end + 1]), keep, '+delims')
            if len(toks) >= MIN_KEY_TOKENS:
                out.add(hashlib.sha1(' '.join(toks).encode('utf-8')).digest()[:16])
        i = end + 1
    return out


class UF:
    def __init__(self, n):
        self.p = list(range(n))

    def find(self, x):
        while self.p[x] != x:
            self.p[x] = self.p[self.p[x]]
            x = self.p[x]
        return x

    def union(self, a, b):
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            if ra < rb:
                ra, rb = rb, ra
            self.p[ra] = rb


def load_pool():
    index = json.load(open(f'{EB}/independent_slices/files.json', encoding='utf-8'))
    cgt = json.load(open(f'{EB}/independent_test/cgt_contract_labels.json', encoding='utf-8'))
    scr = json.load(open(f'{EB}/independent_test/scrubd_function_labels.json', encoding='utf-8'))
    pair_src = defaultdict(set)
    with open(f'{EB}/cgt/consolidated.csv', newline='', encoding='utf-8') as fh:
        for r in csv.DictReader(fh, delimiter=';'):
            c = DASP.get((r.get('dasp') or '').strip())
            if c and r.get('fp_sol'):
                pair_src[(os.path.normpath(os.path.join(f'{EB}/cgt/source', r['fp_sol'] + '.sol')), c)].add(r['dataset'])
    pool = {}
    for name in sorted(index):
        v = index[name]
        path = os.path.normpath(v['path'])
        rec = {'name': name, 'orig_path': path, 'src': os.path.join(POOL_SRC, name)}
        if v['bench'] == 'cgt':
            lab = {}
            for c, y in sorted(cgt[v['path']].items()):
                s = pair_src[(path, c)]
                tier = 'human' if s and s <= HUMAN else 'solidifi' if 'SolidiFI' in s else 'tool'
                lab[c] = {'y': int(y), 'tier': tier, 'sources': sorted(s)}
            tiers = {d['tier'] for d in lab.values()}
            rec['bench'] = 'cgt_human' if 'human' in tiers else 'cgt_solidifi' if 'solidifi' in tiers else 'cgt_tool'
            rec['labels'] = {'cgt': lab}
        else:
            rec['bench'] = 'scrubd'
            rec['labels'] = {'scrubd': {f: {'RE': int(d['RE']), 'UX': int(d['UX'])} for f, d in sorted(scr[v['path']].items())}}
        pool[name] = rec
    return pool


def file_classes(rec):
    """{(bench, lop): 0|1} o cap contract cua 1 file (SCRUBD: 1 neu co ham duong)."""
    out = {}
    if 'cgt' in rec['labels']:
        for c, d in rec['labels']['cgt'].items():
            out[('cgt_' + d['tier'], c)] = d['y']
    else:
        fn = rec['labels']['scrubd'].values()
        for c in SCRUBD_CLASSES:
            out[('scrubd', c)] = int(any(d[c] for d in fn))
    return out


def seen_paths():
    seen = defaultdict(set)
    for l in open(f'{EB}/teacher_pilot/api_pilot_files.txt', encoding='utf-8'):
        if l.strip():
            seen[os.path.normpath(l.strip())].add('teacher_pilot')
    man = json.load(open(f'{EB}/teacher_labels_v1/manifest_DO_NOT_SHOW_AGENTS.json', encoding='utf-8'))
    teacher_bccc = set()
    for p in man.values():  # gia tri = duong dan, khong co nhan
        p = os.path.normpath(p)
        if p.startswith(EB + os.sep):
            seen[p].add('gold_check')
        else:
            teacher_bccc.add(p)
    hyb = json.load(open(f'{EB}/hybrid_eval_v1/manifest_DO_NOT_SHOW_AGENTS.json', encoding='utf-8'))
    for k in sorted(hyb):
        seen[os.path.normpath(hyb[k]['path'])].add('hybrid_eval_v1')  # chi doc truong 'path'
    return seen, sorted(teacher_bccc)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--out', default=f'{EB}/indep_split_v1')
    a = ap.parse_args()
    os.chdir(BASE)
    os.makedirs(a.out, exist_ok=True)
    log = []

    def say(s=''):
        print(s, flush=True)
        log.append(s)

    pool = load_pool()
    names = sorted(pool)
    # ---------------------------------------------------------------- 1. kiem ke
    say('=== 1. KIEM KE pool doc lap ===')
    bc = Counter(pool[n]['bench'] for n in names)
    for b in BENCHES:
        say(f'  {b:13s} {bc[b]:5d} file')
    say(f'  {"tong":13s} {len(names):5d} file')
    pos, neg = Counter(), Counter()
    for n in names:
        for k, y in file_classes(pool[n]).items():
            (pos if y else neg)[k] += 1
    say('  CGT cap contract (cap (file,lop) theo tier nhan):')
    for b in ('cgt_human', 'cgt_tool', 'cgt_solidifi'):
        say(f'    [{b}]')
        for c in CGT_CLASSES:
            say(f'      {c:28s} duong {pos[(b, c)]:4d}  am {neg[(b, c)]:4d}')
    fn = [d for n in names if pool[n]['bench'] == 'scrubd' for d in pool[n]['labels']['scrubd'].values()]
    say(f'  SCRUBD cap ham: {len(fn)} ham | ' + ' | '.join(
        f'{c} duong {sum(d[c] for d in fn)} am {sum(1 - d[c] for d in fn)}' for c in SCRUBD_CLASSES))
    say('  SCRUBD cap contract (>=1 ham duong): ' + ' | '.join(
        f'{c} duong {pos[("scrubd", c)]} am {neg[("scrubd", c)]}' for c in SCRUBD_CLASSES))
    sfd = f'{EB}/solidifi/buggy_contracts'
    if os.path.isdir(sfd):
        say(f'  (ngoai pool) external_benchmarks/solidifi/buggy_contracts: {len(glob.glob(sfd + "/**/*.sol", recursive=True))} file '
            f'- khong co trong pool, khong chia (chi bao rieng, "nhan tao")')
    inv_end = len(log)

    # ---------------------------------------------------------------- 2. da bi mo
    seen, teacher_bccc = seen_paths()
    path2name = {pool[n]['orig_path']: n for n in names}
    forced = defaultdict(set)
    for p, why in seen.items():
        if p in path2name:
            forced[path2name[p]] |= why
    say('\n=== 2. FILE DA BI MO (bat buoc DEV) ===')
    for w in ('teacher_pilot', 'gold_check', 'hybrid_eval_v1'):
        tot = sum(w in v for v in seen.values())
        inp = sum(w in v for v in forced.values())
        say(f'  {w:15s} {tot:4d} duong dan, {inp:4d} nam trong pool')
    say(f'  teacher_labels_v1 (BCCC): {len(teacher_bccc)} file -> dung lam kho doi chieu o buoc 3')
    say(f'  tong file pool da bi mo: {len(forced)}')

    # ---------------------------------------------------------------- 3. dac trung moi file
    ref = []  # (corpus, path)
    for corp, d in TRAIN_DIRS.items():
        ref += [(corp, p) for p in sorted(glob.glob(os.path.join(d, '*', '*.sol')))]
    ref += [('teacher_v1', p) for p in teacher_bccc if os.path.exists(p)]
    files = [('pool', pool[n]['src']) for n in names] + ref
    npool = len(names)
    say(f'\n=== 3. KHU TRUNG voi du lieu train ===')
    say('  kho doi chieu: ' + ', '.join(f'{c} {k}' for c, k in sorted(Counter(c for c, _ in ref).items())))
    keep = keep_words()
    rs = np.random.RandomState(SEED)
    pa = rs.randint(1, M31, size=NUM_PERM).astype(np.int64)
    pb = rs.randint(0, M31, size=NUM_PERM).astype(np.int64)
    H, SH, SIG, FK = [], [], [], []
    for i, (_, p) in enumerate(files):
        code = read(p)
        H.append(norm_hash(code))
        s = np.array(sorted(shingles(code)), dtype=np.int64)
        SH.append(s)
        SIG.append(minhash(s, pa, pb))
        FK.append(function_keys(code, keep))
        if (i + 1) % 2000 == 0:
            print(f'    ... {i + 1}/{len(files)}', flush=True)
    N = len(files)
    is_pool = np.array([i < npool for i in range(N)])

    # LSH: cap ung vien. Cap co file pool: so voi MOI thanh vien; cap train-train: sao quanh rep.
    buckets = defaultdict(list)
    for i in range(N):
        sig = SIG[i]
        for b in range(NUM_BANDS):
            buckets[(b, sig[b * ROWS:(b + 1) * ROWS].tobytes())].append(i)
    uf_all = UF(N)
    near = defaultdict(set)  # pool i -> {j: Jaccard >= T}
    checked = set()
    for key in sorted(buckets):
        m = buckets[key]
        if len(m) < 2:
            continue
        pm = [i for i in m if i < npool]
        pairs = [(m[0], j) for j in m[1:]]
        pairs += [(i, j) for i in pm for j in m if j != i]
        for i, j in pairs:
            pr = (min(i, j), max(i, j))
            if pr in checked:
                continue
            checked.add(pr)
            if jac(SH[pr[0]], SH[pr[1]]) >= JACCARD_T:
                uf_all.union(*pr)
                if pr[0] < npool:
                    near[pr[0]].add(pr[1])
                if pr[1] < npool:
                    near[pr[1]].add(pr[0])
    hgrp = defaultdict(list)
    for i in range(N):
        hgrp[H[i]].append(i)
    for g in hgrp.values():
        for j in g[1:]:
            uf_all.union(g[0], j)
    croot = [uf_all.find(i) for i in range(N)]
    key_clusters = defaultdict(set)
    for i in range(N):
        for k in FK[i]:
            key_clusters[k].add(croot[i])
    lib = {k for k, cs in key_clusters.items() if len(cs) > LIB_CLUSTERS}
    say(f'  {len(key_clusters)} khoa ham (>= {MIN_KEY_TOKENS} token), {len(lib)} khoa thu vien (> {LIB_CLUSTERS} cum) bi bo')
    key_files = defaultdict(list)
    for i in range(N):
        for k in FK[i]:
            if k not in lib:
                key_files[k].append(i)

    # co trung voi train cho tung file pool
    train_hash = defaultdict(set)
    for i in range(npool, N):
        train_hash[H[i]].add(files[i][0])
    overlap = {}
    for i in range(npool):
        f = {}
        if H[i] in train_hash:
            f['hash'] = sorted(train_hash[H[i]])
        mh = sorted({files[j][0] for j in near[i] if j >= npool})
        if mh:
            f['minhash'] = mh
        fk = sorted({files[j][0] for k in FK[i] if k not in lib for j in key_files[k] if j >= npool})
        if fk:
            f['funckey'] = fk
        if f:
            overlap[names[i]] = f
    oc = Counter()
    for f in overlap.values():
        for t, cs in f.items():
            for c in cs:
                oc[(t, c)] += 1
    say('  file pool trung voi train (mot file co the trung nhieu phep):')
    for corp in list(TRAIN_DIRS) + ['teacher_v1']:
        say(f'    {corp:17s} hash {oc[("hash", corp)]:4d} | MinHash>=0.7 {oc[("minhash", corp)]:4d} | khoa ham {oc[("funckey", corp)]:4d}')
    by_bench = Counter(pool[n]['bench'] for n in overlap)
    say(f'  tong file pool trung train: {len(overlap)}  ' + str({b: by_bench[b] for b in BENCHES}))

    # ---------------------------------------------------------------- 4. cum trong pool + chia
    uf = UF(npool)
    for i in range(npool):
        for j in near[i]:
            if j < npool:
                uf.union(i, j)
    for g in hgrp.values():
        pg = [i for i in g if i < npool]
        for j in pg[1:]:
            uf.union(pg[0], j)
    for k, fl in key_files.items():
        pf = [i for i in fl if i < npool]
        for j in pf[1:]:
            uf.union(pf[0], j)
    members = defaultdict(list)
    for i in range(npool):
        members[uf.find(i)].append(names[i])
    clusters = {min(m): sorted(m) for m in members.values()}
    cl_of = {n: cid for cid, m in clusters.items() for n in m}
    say(f'\n=== 4. CUM va CHIA ===')
    sizes = sorted((len(m) for m in clusters.values()), reverse=True)
    say(f'  {len(clusters)} cum tu {npool} file; cum lon nhat {sizes[0]} file ({100 * sizes[0] / npool:.1f}%), '
        f'top5 {sizes[:5]}, so cum 1 file {sum(s == 1 for s in sizes)}')

    def cl_bench(m):
        cnt = Counter(pool[n]['bench'] for n in m)
        return min(cnt, key=lambda b: (-cnt[b], BENCH_PRIORITY[b]))

    def cl_pos(m):
        out = {}
        for n in m:
            for k, y in file_classes(pool[n]).items():
                out[k] = max(out.get(k, 0), y)
        return out

    reason = {}
    for cid, m in clusters.items():
        r = set()
        for n in m:
            r |= {'seen:' + w for w in forced.get(n, ())}
            if n in overlap:
                r.add('train_overlap')
        if r:
            reason[cid] = sorted(r)
    side = {cid: 'DEV' for cid in reason}
    rest = sorted(c for c in clusters if c not in reason)
    pos_cnt = Counter()
    for c in rest:
        for k, y in cl_pos(clusters[c]).items():
            pos_cnt[k] += y
    strata = defaultdict(list)
    for c in rest:
        b = cl_bench(clusters[c])
        pk = [k for k, y in cl_pos(clusters[c]).items() if y and k[0] == b]
        rare = min(pk, key=lambda k: (pos_cnt[k], k))[1] if pk else 'neg'
        strata[(b, rare)].append(c)
    for st in sorted(strata):
        cs = sorted(strata[st], key=lambda c: hashlib.sha256(f'{SEED}:{c}'.encode()).hexdigest())
        first = int(hashlib.sha256(f'{SEED}:{st}'.encode()).hexdigest(), 16) & 1
        for r, c in enumerate(cs):
            side[c] = 'LOCK' if (r + first) % 2 == 0 else 'DEV'
    say(f'  cum bi ep DEV: {len(reason)} ({sum(len(clusters[c]) for c in reason)} file) | '
        f'ly do: ' + str(dict(sorted(Counter(x for r in reason.values() for x in r).items()))))
    say(f'  cum con lai chia 50/50: {len(rest)} -> LOCK {sum(side[c] == "LOCK" for c in rest)}, DEV {sum(side[c] == "DEV" for c in rest)}')

    # ---------------------------------------------------------------- xuat file
    def entry(n):
        r = pool[n]
        e = {'name': n, 'orig_path': r['orig_path'], 'bench': r['bench'], 'sha256': sha256_file(r['src']),
             'orig_sha256': sha256_file(r['orig_path']) if os.path.exists(r['orig_path']) else None,
             'cluster': cl_of[n]}
        fl = sorted({'seen:' + w for w in forced.get(n, ())} | ({'train_overlap'} if n in overlap else set()))
        if fl:
            e['flags'] = fl
        if cl_of[n] in reason:
            e['cluster_forced_dev'] = reason[cl_of[n]]
        return e

    def dump(obj, path):
        with open(path, 'w', encoding='utf-8') as f:
            json.dump(obj, f, indent=1, sort_keys=True, ensure_ascii=False)
            f.write('\n')

    meta = {'version': 'indep_split_v1', 'seed': SEED, 'script': 'build_indep_split.py', 'jaccard': JACCARD_T,
            'shingle_k': SHINGLE_K, 'num_perm': NUM_PERM, 'lib_clusters': LIB_CLUSTERS, 'min_key_tokens': MIN_KEY_TOKENS,
            'pool_src': POOL_SRC}
    out_lists = {}
    for s in ('DEV', 'LOCK'):
        ns = sorted(n for n in names if side[cl_of[n]] == s)
        out_lists[s] = ns
        dump({**meta, 'split': s, 'n_files': len(ns), 'n_clusters': sum(side[c] == s for c in clusters),
              'files': [entry(n) for n in ns]}, os.path.join(a.out, f'{s}.json'))
        dump({n: {'bench': pool[n]['bench'], 'cluster': cl_of[n], **pool[n]['labels']} for n in ns},
             os.path.join(a.out, f'{s}_labels.json'))
    dump({n: overlap[n] for n in sorted(overlap)}, os.path.join(a.out, 'overlap_report.json'))

    lock_list = ''.join(f'{e["sha256"]}  {e["name"]}\n' for e in json.load(open(os.path.join(a.out, 'LOCK.json')))['files'])
    lab_sha = sha256_file(os.path.join(a.out, 'LOCK_labels.json'))
    combined = hashlib.sha256((lock_list + 'LOCK_labels.json ' + lab_sha + '\n').encode()).hexdigest()
    with open(os.path.join(a.out, 'LOCK.sha256'), 'w', encoding='utf-8') as f:
        f.write(f'{sha256_file(os.path.join(a.out, "LOCK.json"))}  LOCK.json\n')
        f.write(f'{lab_sha}  LOCK_labels.json\n')
        f.write(f'# SEAL = sha256( "<sha256 file>  <ten>\\n" cho moi file LOCK theo ten tang dan + "LOCK_labels.json <sha256>\\n" )\n')
        f.write(f'# SEAL {combined}\n')

    # ---------------------------------------------------------------- 5. bao cao
    say('\n=== 5. SO CUM DUONG / FILE DUONG moi lop (cap contract) ===')
    say(f'  "chi mo ta" = LOCK co < {DESCRIBE_ONLY} cum duong. Bench chinh: cgt_human, scrubd; cgt_tool/cgt_solidifi chi bao rieng.')
    say(f'  {"bench":13s} {"lop":27s} | {"DEV cum+":>8s} {"DEV f+":>6s} {"DEV f-":>6s} | {"LOCK cum+":>9s} {"LOCK f+":>7s} {"LOCK f-":>7s} | ghi chu')
    for b in BENCHES:
        for c in (SCRUBD_CLASSES if b == 'scrubd' else CGT_CLASSES):
            row = {}
            for s in ('DEV', 'LOCK'):
                cp = sum(1 for cid, m in clusters.items() if side[cid] == s and cl_pos(m).get((b, c)) == 1)
                fp = sum(1 for n in out_lists[s] if file_classes(pool[n]).get((b, c)) == 1)
                fneg = sum(1 for n in out_lists[s] if file_classes(pool[n]).get((b, c)) == 0)
                row[s] = (cp, fp, fneg)
            note = ('chi mo ta' if row['LOCK'][0] < DESCRIBE_ONLY else 'bao duoc') + ('' if b in HEADLINE else ' (bao rieng)')
            if row['LOCK'][2] < 10:
                note += '; it am'
            say(f'  {b:13s} {c:27s} | {row["DEV"][0]:8d} {row["DEV"][1]:6d} {row["DEV"][2]:6d} | '
                f'{row["LOCK"][0]:9d} {row["LOCK"][1]:7d} {row["LOCK"][2]:7d} | {note}')
    for s in ('DEV', 'LOCK'):
        ns = out_lists[s]
        fns = [d for n in ns if pool[n]['bench'] == 'scrubd' for d in pool[n]['labels']['scrubd'].values()]
        say(f'  {s}: {len(ns)} file ' + str({b: sum(pool[n]["bench"] == b for n in ns) for b in BENCHES}) +
            f' | SCRUBD cap ham: {len(fns)} ham, RE+ {sum(d["RE"] for d in fns)}, UX+ {sum(d["UX"] for d in fns)}')
    say(f'\n  SEAL (LOCK.sha256): {combined}')
    with open(os.path.join(a.out, 'split_report.txt'), 'w', encoding='utf-8') as f:
        f.write('\n'.join(log) + '\n')
    with open(os.path.join(a.out, 'inventory.txt'), 'w', encoding='utf-8') as f:
        f.write('\n'.join(log[:inv_end]) + '\n')

    with open(os.path.join(a.out, 'EVAL_LOG.md'), 'w', encoding='utf-8') as f:
        f.write(f"""# EVAL_LOG - INDEP-LOCK (indep_split_v1)

SEAL (`LOCK.sha256`): `{combined}`

Quy tac:
1. Moi lan doc nhan LOCK (`LOCK_labels.json`) hoac chay mo hinh tren file LOCK roi tinh diem, ghi MOT dong vao bang duoi TRUOC khi xem ket qua.
2. Truoc khi mo: kiem `sha256sum -c LOCK.sha256` (trong thu muc nay) va so SEAL voi dong tren. Sai -> dung lai.
3. Nguong, checkpoint, tien xu ly phai chot tren INDEP-DEV truoc; ghi commit + md5 checkpoint vao bang.
4. Ket qua LOCK khong duoc dung de chinh mo hinh/nguong/luat. Neu da chinh sau khi mo -> lan mo sau ghi "LOCK da bi lo" va bao rieng.
5. Lop "chi mo ta" (xem `split_report.txt`) chi bao n, so duong va vi du; khong bao F1/AP nhu ket qua chinh.

| # | Ngay gio | Nguoi/agent | Muc dich | Commit code | Checkpoint (md5) | Nguong chot tren DEV (file) | SEAL kiem OK? | Chi so da tinh | Ket qua (duong dan) | Ghi chu |
|---|---|---|---|---|---|---|---|---|---|---|
| 1 |  |  |  |  |  |  |  |  |  |  |
""")
    print(f'\nda ghi vao {a.out}')


if __name__ == '__main__':
    main()

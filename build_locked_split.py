#!/usr/bin/env python3
"""
build_locked_split.py
================================================================================
(2026-11-11) CHIA-KHOA (split-lock) cho pipeline phat hien lo hong smart contract.

Muc tieu: tao mot tap TEST niem phong khong ro ri, de con so bao cao duoc.
  - Analyzer da DONG BANG tai commit 583be33 (script nay KHONG dung analyzer; chi
    ghi lai ref de truy vet). Tu moc do khong sua luat theo diem benchmark nua.
  - Khu trung CHUNG cap-CONTRACT tren MOI corpus bang MinHash + LSH + Union-Find,
    dung tham so giong near_duplicate_grouping.py (shingle k=5, num_perm=64, 16 band).
  - Tinh cum o CA HAI nguong Jaccard 0.7 VA 0.9 (CHUA niem phong - de so sanh roi
    nguoi dung chon nguong truoc khi chot).
  - Tap TEST-khoa UU TIEN SCRUBD: chon ~test_frac so CUM co chua file SCRUBD, chon
    bang hash(dinh-danh-cum) nen tat dinh, khong cherry-pick. Moi file (ke ca o
    corpus khac) nam cung cum voi 1 file test -> bi loai khoi train (chong ro ri).
  - Bao cao ro ri cheo: cum nao chua file cua nhieu corpus; file train bi keo vao
    cum test.
  - Xuat manifest JSON + sha256 cho tung nguong; KHONG tu dong niem phong.

Dang chay (khong doi gi): python3 build_locked_split.py
  [--roots scrubd=...,salzano=...,...] [--test-frac 0.2] [--seed 0] [--out locked_split]

Ket qua: locked_split/manifest_t0.7.json, manifest_t0.9.json, va report in ra stdout.
De NIEM PHONG sau khi chon nguong: ghi lai sha256 cua manifest da chon vao git.
================================================================================
"""
import argparse
import glob
import hashlib
import json
import os
import re
from collections import Counter, defaultdict

import numpy as np

FROZEN_ANALYZER = "583be33"

# shingle/MinHash giong near_duplicate_grouping.py
SHINGLE_K = 5
NUM_PERM = 64
NUM_BANDS = 16
ROWS_PER_BAND = NUM_PERM // NUM_BANDS
M31 = (1 << 31) - 1

# corpus mac dinh lien quan den viec chia (duong dan tuong doi tu dataset/)
DEFAULT_ROOTS = {
    "scrubd":    "external_benchmarks/scrubd",                       # UU TIEN test (nhan ham + mau sach)
    "salzano":   "external_benchmarks/salzano2025/dataset_clean",
    "smartbugs": "external_benchmarks/smartbugs-curated/dataset_clean",
    "solidifi":  "external_benchmarks/solidifi",
    "cgt":       "external_benchmarks/cgt",
}
TEST_PRIORITY = "scrubd"

_COMMENT = re.compile(r"//[^\n]*|/\*.*?\*/", re.S)
_STRING = re.compile(r'"[^"\n]*"|\'[^\'\n]*\'')
_TOKEN = re.compile(r"[A-Za-z_]\w*|[^\s]")


def tokenize(code: str):
    """Token nguon: bo chu thich + chuoi, giu dinh danh + ky hieu (nhu gold_baseline)."""
    code = _STRING.sub('"', _COMMENT.sub(" ", code))
    return _TOKEN.findall(code)


def shingle_hashes(tokens):
    """Tap hash cua cac n-gram token (k=SHINGLE_K)."""
    if len(tokens) < SHINGLE_K:
        joined = " ".join(tokens)
        return {hash(joined) & M31} if tokens else set()
    out = set()
    for i in range(len(tokens) - SHINGLE_K + 1):
        out.add(hash(" ".join(tokens[i:i + SHINGLE_K])) & M31)
    return out


def minhash(sh: set, pa, pb):
    if not sh:
        return np.full(NUM_PERM, M31, dtype=np.int64)
    arr = np.fromiter(sh, dtype=np.int64, count=len(sh))
    vals = (pa[None, :] * arr[:, None] + pb[None, :]) % M31   # (S, NUM_PERM)
    return vals.min(axis=0)


def band_keys(sig):
    return [(b, tuple(sig[b * ROWS_PER_BAND:(b + 1) * ROWS_PER_BAND].tolist()))
            for b in range(NUM_BANDS)]


def jaccard(a: set, b: set):
    if not a and not b:
        return 1.0
    return len(a & b) / len(a | b)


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
            self.p[ra] = rb


def cluster(shingle_sets, sigs, threshold):
    """Union-Find cac cap ung vien LSH co Jaccard >= threshold -> nhan cum moi file."""
    n = len(sigs)
    uf = UF(n)
    buckets = defaultdict(list)
    for i, sig in enumerate(sigs):
        for key in band_keys(sig):
            buckets[key].append(i)
    checked = set()
    for members in buckets.values():
        if len(members) < 2:
            continue
        rep = members[0]
        for j in members[1:]:
            pair = (rep, j) if rep < j else (j, rep)
            if pair in checked:
                continue
            checked.add(pair)
            if jaccard(shingle_sets[rep], shingle_sets[j]) >= threshold:
                uf.union(rep, j)
    return [uf.find(i) for i in range(n)]


def cluster_label(root_id, files, labels):
    """Dinh-danh on dinh cua cum = ten file nho nhat trong cum (de hash chon test)."""
    members = [files[i] for i in range(len(files)) if labels[i] == root_id]
    return min(members)


def assign_test(labels, datasets, files, test_frac, seed):
    """Chon ~test_frac CUM co chua file TEST_PRIORITY, tat dinh bang hash(dinh-danh-cum)."""
    by_cluster = defaultdict(list)
    for i, c in enumerate(labels):
        by_cluster[c].append(i)
    # cum ung vien = co it nhat 1 file thuoc corpus uu tien
    cand = [c for c, idxs in by_cluster.items()
            if any(datasets[i] == TEST_PRIORITY for i in idxs)]
    chosen = set()
    for c in cand:
        lab = cluster_label(c, files, labels)
        h = int(hashlib.sha256(f"{seed}:{lab}".encode()).hexdigest(), 16)
        if (h % 10_000) / 10_000 < test_frac:
            chosen.add(c)
    split = []
    for i, c in enumerate(labels):
        split.append("test" if c in chosen else "train")
    return split, chosen, by_cluster


def run_threshold(threshold, files, datasets, shingle_sets, sigs, test_frac, seed, out_dir):
    labels = cluster(shingle_sets, sigs, threshold)
    split, test_clusters, by_cluster = assign_test(labels, datasets, files, test_frac, seed)

    # thong ke
    n = len(files)
    n_clusters = len(set(labels))
    sizes = Counter(Counter(labels).values())
    # cum co nhieu corpus (chong lan cheo)
    cross = 0
    cross_pairs = Counter()
    for c, idxs in by_cluster.items():
        dss = set(datasets[i] for i in idxs)
        if len(dss) > 1:
            cross += 1
            sorted_ds = sorted(dss)
            for ai in range(len(sorted_ds)):
                for bi in range(ai + 1, len(sorted_ds)):
                    cross_pairs[(sorted_ds[ai], sorted_ds[bi])] += 1
    # test
    test_idx = [i for i in range(n) if split[i] == "test"]
    test_scrubd = sum(1 for i in test_idx if datasets[i] == TEST_PRIORITY)
    test_pulled = sum(1 for i in test_idx if datasets[i] != TEST_PRIORITY)  # keo tu corpus khac
    test_pull_by_ds = Counter(datasets[i] for i in test_idx if datasets[i] != TEST_PRIORITY)

    manifest = {
        "frozen_analyzer": FROZEN_ANALYZER,
        "threshold": threshold, "seed": seed, "test_frac": test_frac,
        "shingle_k": SHINGLE_K, "num_perm": NUM_PERM, "num_bands": NUM_BANDS,
        "n_files": n, "n_clusters": n_clusters,
        "test_cluster_ids": sorted(int(c) for c in test_clusters),
        "files": {files[i]: {"dataset": datasets[i], "cluster": int(labels[i]), "split": split[i]}
                  for i in range(n)},
    }
    os.makedirs(out_dir, exist_ok=True)
    path = os.path.join(out_dir, f"manifest_t{threshold}.json")
    blob = json.dumps(manifest, sort_keys=True, ensure_ascii=False).encode()
    sha = hashlib.sha256(blob).hexdigest()
    with open(path, "wb") as f:
        f.write(blob)
    with open(path + ".sha256", "w") as f:
        f.write(sha + "\n")

    # report
    print(f"\n{'='*72}\nNGUONG Jaccard = {threshold}\n{'='*72}")
    print(f"  files={n}  cum={n_clusters}  (giam {100*(1-n_clusters/n):.1f}% do trung lap)")
    print("  kich co cum: " + ", ".join(f"{sz}file x{cnt}" for sz, cnt in sorted(sizes.items())[:8])
          + (" ..." if len(sizes) > 8 else ""))
    print(f"  cum DA-CORPUS (chong lan cheo): {cross}")
    for (a, b), c in cross_pairs.most_common(8):
        print(f"      {a} <-> {b}: {c} cum chung")
    print(f"  --- TEST-khoa (uu tien {TEST_PRIORITY}) ---")
    print(f"    so cum test = {len(test_clusters)}  |  file test = {len(test_idx)}")
    print(f"    trong do {TEST_PRIORITY} = {test_scrubd}; KEO tu corpus khac (phai bo khoi train) = {test_pulled}")
    for ds, c in test_pull_by_ds.most_common():
        print(f"        {ds}: {c} file")
    print(f"  manifest -> {path}  sha256={sha[:16]}...")
    return manifest, sha


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--roots", default=None, help="name=path,name=path (mac dinh DEFAULT_ROOTS)")
    ap.add_argument("--test-frac", type=float, default=0.2)
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--out", default="locked_split")
    ap.add_argument("--max-per-dataset", type=int, default=0, help="0=tat ca (de thu nhanh)")
    args = ap.parse_args()

    roots = DEFAULT_ROOTS.copy()
    if args.roots:
        roots = dict(kv.split("=", 1) for kv in args.roots.split(","))

    # 1) nap file nguon
    files, datasets = [], []
    for name, root in roots.items():
        fs = sorted(glob.glob(os.path.join(root, "**", "*.sol"), recursive=True))
        if args.max_per_dataset:
            fs = fs[:args.max_per_dataset]
        files += fs
        datasets += [name] * len(fs)
        print(f"  {name}: {len(fs)} file")
    print(f"TONG: {len(files)} file tu {len(roots)} corpus. Dong bang analyzer={FROZEN_ANALYZER}")

    # 2) shingle + MinHash
    rng = np.random.RandomState(args.seed)
    pa = rng.randint(1, M31, size=NUM_PERM).astype(np.int64)
    pb = rng.randint(0, M31, size=NUM_PERM).astype(np.int64)
    shingle_sets, sigs = [], []
    for k, p in enumerate(files):
        try:
            with open(p, encoding="utf-8", errors="replace") as f:
                sh = shingle_hashes(tokenize(f.read()))
        except Exception:
            sh = set()
        shingle_sets.append(sh)
        sigs.append(minhash(sh, pa, pb))
        if (k + 1) % 5000 == 0:
            print(f"    minhash {k+1}/{len(files)}")
    sigs = np.array(sigs)

    # 3) clustering o CA HAI nguong (chung LSH, loc Jaccard khac nhau)
    for thr in (0.7, 0.9):
        run_threshold(thr, files, datasets, shingle_sets, sigs, args.test_frac, args.seed, args.out)
    print("\nCHUA niem phong. Chon nguong, roi commit sha256 cua manifest tuong ung de khoa.")


if __name__ == "__main__":
    main()

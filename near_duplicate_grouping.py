#!/usr/bin/env python3
"""
near_duplicate_grouping.py
================================================================================
Item #3 trong cai_thien.txt: "dedup_and_group_split.py hien chi loai bo va
nhom theo Exact Duplicate (trung khop 100% chuoi token). Rui ro: doi ten 1
bien (owner -> _owner) lam chuoi hash thay doi du cau truc giong nhau 99%."

Script nay bo sung 1 lop nhom NUA truoc GroupShuffleSplit:
  1. Tinh exact-group nhu dedup_and_group_split.py (rows co sequence GIONG
     HET nhau -> cung 1 group).
  2. Lay 1 representative moi exact-group, tinh MinHash signature tren tap
     shingle (n-gram token, n=SHINGLE_K) cua sequence do.
  3. Dung LSH banding de tim NHANH cac cap representative co the giong nhau
     (candidate pairs) thay vi so sanh O(n^2).
  4. Voi moi candidate pair, tinh lai Jaccard THAT tren tap shingle day du de
     xac nhan (loai false-positive cua LSH banding).
  5. Union-Find: gop cac exact-group co representative near-duplicate (Jaccard
     >= --threshold) thanh 1 "super-group" duy nhat.
  6. Xuat group_id moi (index theo row cua file .pt goc) de dedup_and_group_
     split.py dung thay cho exact-group khi GroupShuffleSplit -> near-duplicate
     (doi ten bien, sua 1-2 dong) se luon nam TRON trong 1 split, khong con
     leak qua bien the ~99% giong nhau.

KHONG dung datasketch (chua co trong venv) - tu cai dat MinHash + LSH bang
numpy thuan, deterministic (co seed), khong them dependency moi.

CACH DUNG:
    # Buoc 1: chi do/bao cao, chua ghi gi (an toan, nen chay truoc)
    python3 near_duplicate_grouping.py --data-path outputs/processed_data_dedup_groupsplit.pt

    # Gioi han so representative de test nhanh truoc khi chay full
    python3 near_duplicate_grouping.py --data-path outputs/processed_data_dedup_groupsplit.pt --sample 8000

    # Ghi group_id moi ra file de dedup_and_group_split.py dung
    python3 near_duplicate_grouping.py --data-path outputs/processed_data_dedup_groupsplit.pt \
        --output outputs/near_dup_group_ids.npy
================================================================================
"""
import argparse
import time
from collections import defaultdict
from pathlib import Path

import numpy as np
import torch

SHINGLE_K = 5                 # kich thuoc n-gram token cho 1 shingle
NUM_PERM = 64                 # so ham hash MinHash (kich thuoc signature)
NUM_BANDS = 16                # LSH band (16 band x 4 hang = 64 = NUM_PERM)
ROWS_PER_BAND = NUM_PERM // NUM_BANDS
M31 = (1 << 31) - 1           # Mersenne prime 32-bit, du nho de tich a*x khong tran int64
# 5 so nguyen to khac nhau, dung lam trong so cho polynomial hash cua shingle
SHINGLE_PRIMES = np.array([1000003, 1000033, 1000037, 1000039, 1000081], dtype=np.int64)


def log(msg):
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def to_numpy(x):
    return x.numpy() if isinstance(x, torch.Tensor) else np.asarray(x)


def compute_exact_groups(sequences: np.ndarray):
    """Giong dedup_and_group_split.py: group = sequence (da pad) giong het nhau."""
    seq_c = np.ascontiguousarray(sequences)
    row_bytes = seq_c.view(np.dtype((np.void, seq_c.dtype.itemsize * seq_c.shape[1]))).ravel()
    _, inverse = np.unique(row_bytes, return_inverse=True)
    return inverse  # (n_rows,) group id cho tung row


def shingles_of(seq_row: np.ndarray) -> np.ndarray:
    """Tra ve mang shingle-hash (int64, da unique) cua 1 sequence (co the con pad=0)."""
    nz = seq_row[seq_row != 0]
    if len(nz) == 0:
        return np.array([0], dtype=np.int64)
    if len(nz) < SHINGLE_K:
        h = int((nz.astype(np.int64) * SHINGLE_PRIMES[:len(nz)]).sum() % M31)
        return np.array([h], dtype=np.int64)
    windows = np.lib.stride_tricks.sliding_window_view(nz, SHINGLE_K)  # (S, K)
    h = (windows.astype(np.int64) * SHINGLE_PRIMES[None, :]).sum(axis=1) % M31
    return np.unique(h)


def minhash_signature(shingle_hashes: np.ndarray, perm_a: np.ndarray, perm_b: np.ndarray) -> np.ndarray:
    """MinHash signature (NUM_PERM,) cua 1 tap shingle."""
    vals = (perm_a[None, :] * shingle_hashes[:, None] + perm_b[None, :]) % M31  # (S, NUM_PERM)
    return vals.min(axis=0)


def lsh_keys(signature: np.ndarray):
    """List (NUM_BANDS,) khoa bucket - moi khoa gom band-index + gia tri band."""
    return [(b, tuple(signature[b * ROWS_PER_BAND:(b + 1) * ROWS_PER_BAND].tolist()))
            for b in range(NUM_BANDS)]


def jaccard(a: set, b: set) -> float:
    if not a and not b:
        return 1.0
    inter = len(a & b)
    union = len(a | b)
    return inter / union if union else 0.0


class UnionFind:
    def __init__(self, n):
        self.parent = list(range(n))

    def find(self, x):
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def union(self, a, b):
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.parent[ra] = rb


def main():
    ap = argparse.ArgumentParser()
    # 2026-11-10: mac dinh chay tren processed_data.pt GOC (truoc dedup) - output
    # .npy phai CUNG index voi --data-path cua dedup_and_group_split.py.
    ap.add_argument("--data-path", default=str(
        Path(__file__).parent / "outputs" / "processed_data.pt"))
    ap.add_argument("--sample", type=int, default=None,
                     help="Chi lay N exact-group dau (random, co seed) de test nhanh. "
                          "Mac dinh: chay tren TAT CA exact-group (co the cham voi dataset lon).")
    ap.add_argument("--threshold", type=float, default=0.85,
                     help="Nguong Jaccard that (sau khi loc bang LSH) de coi la near-duplicate")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--output", default=None,
                     help="Neu co: ghi group_id moi (sau khi gop near-dup) ra file .npy, "
                          "1 gia tri/row, dung index giong file --data-path goc")
    args = ap.parse_args()

    log(f"Loading {args.data_path} ...")
    try:
        data = torch.load(args.data_path, weights_only=False, map_location="cpu", mmap=True)
    except TypeError:
        data = torch.load(args.data_path, weights_only=False, map_location="cpu")
    sequences = to_numpy(data["sequences"])
    n_total = sequences.shape[0]
    log(f"  Loaded {n_total:,} row, seq shape {sequences.shape}")

    log("Tinh exact-group (giong dedup_and_group_split.py)...")
    t0 = time.time()
    exact_group = compute_exact_groups(sequences)
    n_exact_groups = int(exact_group.max()) + 1
    log(f"  Done in {time.time()-t0:.1f}s. {n_exact_groups:,} exact-group / {n_total:,} row.")

    # 1 representative (index goc) cho moi exact-group
    rep_of_group = np.full(n_exact_groups, -1, dtype=np.int64)
    order = np.argsort(exact_group, kind="stable")
    g_sorted = exact_group[order]
    first_mask = np.concatenate(([True], g_sorted[1:] != g_sorted[:-1]))
    rep_of_group[g_sorted[first_mask]] = order[first_mask]
    assert (rep_of_group >= 0).all()

    group_ids_to_process = np.arange(n_exact_groups)
    if args.sample and args.sample < n_exact_groups:
        rng_s = np.random.RandomState(args.seed)
        group_ids_to_process = rng_s.choice(n_exact_groups, size=args.sample, replace=False)
        group_ids_to_process.sort()
        log(f"  --sample duoc dat: chi xu ly {len(group_ids_to_process):,}/{n_exact_groups:,} exact-group")

    log(f"Tinh shingle + MinHash signature cho {len(group_ids_to_process):,} representative "
        f"(k={SHINGLE_K}, num_perm={NUM_PERM})...")
    rng = np.random.RandomState(args.seed)
    perm_a = rng.randint(1, M31, size=NUM_PERM).astype(np.int64)
    perm_b = rng.randint(0, M31, size=NUM_PERM).astype(np.int64)

    t0 = time.time()
    shingle_sets = {}     # group_id -> set(shingle hash) (de tinh Jaccard that sau)
    buckets = defaultdict(list)  # (band, band_value) -> [group_id, ...]
    for i, gid in enumerate(group_ids_to_process):
        row = sequences[rep_of_group[gid]]
        sh = shingles_of(row)
        shingle_sets[gid] = set(sh.tolist())
        sig = minhash_signature(sh, perm_a, perm_b)
        for key in lsh_keys(sig):
            buckets[key].append(gid)
        if (i + 1) % 20000 == 0:
            log(f"  ... {i+1:,}/{len(group_ids_to_process):,} ({time.time()-t0:.0f}s)")
    log(f"  Done in {time.time()-t0:.1f}s.")

    log("Tim candidate pair tu LSH bucket, xac nhan bang Jaccard that...")
    t0 = time.time()
    candidate_pairs = set()
    for key, members in buckets.items():
        if len(members) < 2:
            continue
        members = sorted(set(members))
        for a_idx in range(len(members)):
            for b_idx in range(a_idx + 1, len(members)):
                candidate_pairs.add((members[a_idx], members[b_idx]))
    log(f"  {len(candidate_pairs):,} candidate pair (truoc khi verify Jaccard that)")

    uf = UnionFind(n_exact_groups)
    n_confirmed = 0
    sim_values = []
    for a, b in candidate_pairs:
        j = jaccard(shingle_sets[a], shingle_sets[b])
        if j >= args.threshold:
            uf.union(a, b)
            n_confirmed += 1
            sim_values.append(j)
    log(f"  Done in {time.time()-t0:.1f}s. {n_confirmed:,}/{len(candidate_pairs):,} candidate "
        f"pair vuot nguong Jaccard >= {args.threshold} (false-positive rate cua LSH banding: "
        f"{100*(1-n_confirmed/max(1,len(candidate_pairs))):.1f}%)")

    # Gom exact-group da xu ly thanh super-group (theo union-find root)
    processed_set = set(group_ids_to_process.tolist())
    roots = {gid: uf.find(gid) for gid in processed_set}
    super_group_members = defaultdict(list)
    for gid, root in roots.items():
        super_group_members[root].append(gid)

    merged_clusters = {root: members for root, members in super_group_members.items() if len(members) > 1}
    n_exact_groups_merged = sum(len(m) for m in merged_clusters.values())
    # Tinh so row (trong tap da xu ly) roi vao cac super-group co >1 exact-group gop lai,
    # bang cach map row -> co nam trong processed_set khong, roi group theo root.
    group_to_root = np.full(n_exact_groups, -1, dtype=np.int64)
    for gid, root in roots.items():
        group_to_root[gid] = root
    row_root = group_to_root[exact_group]  # -1 cho row thuoc group chua xu ly
    root_counts = defaultdict(int)
    for r in row_root[row_root >= 0]:
        root_counts[int(r)] += 1
    n_rows_in_merged_clusters = sum(c for root, c in root_counts.items() if len(super_group_members[root]) > 1)

    log("=" * 80)
    log("KET QUA")
    log("=" * 80)
    log(f"Exact-group da xu ly           : {len(group_ids_to_process):,} / {n_exact_groups:,} tong so")
    log(f"Exact-group bi gop vao 1 cluster near-dup lon hon: {n_exact_groups_merged:,} "
        f"({100*n_exact_groups_merged/max(1,len(group_ids_to_process)):.2f}%)")
    log(f"So cluster near-dup (>=2 exact-group gop lai)     : {len(merged_clusters):,}")
    if merged_clusters:
        sizes = sorted((len(m) for m in merged_clusters.values()), reverse=True)
        log(f"  Cluster lon nhat: {sizes[0]} exact-group gop lam 1. Top 10: {sizes[:10]}")
    log(f"So ROW (trong tap {len(group_ids_to_process):,} representative da xu ly, quy doi ve "
        f"toan bo {n_total:,} row goc) nam trong 1 cluster near-dup: {n_rows_in_merged_clusters:,}")
    if sim_values:
        log(f"Jaccard trung binh cac cap da xac nhan: {np.mean(sim_values):.3f} "
            f"(min={min(sim_values):.3f}, max={max(sim_values):.3f})")
    log("")
    log("Vi du 3 cluster near-dup lon nhat (de kiem tra thu cong co hop ly khong):")
    top_clusters = sorted(merged_clusters.items(), key=lambda kv: -len(kv[1]))[:3]
    for root, members in top_clusters:
        rep_row = sequences[rep_of_group[root]]
        nz = rep_row[rep_row != 0]
        log(f"  Cluster root={root}, {len(members)} exact-group gop lai, "
            f"do dai representative={len(nz)} token, vai token dau: {nz[:15].tolist()}")

    if args.output:
        log("")
        log(f"Ghi group_id moi (sau gop near-dup) ra {args.output} ...")
        final_group_id = exact_group.copy()
        for gid in processed_set:
            root = roots[gid]
            if root != gid:
                final_group_id[exact_group == gid] = root
        np.save(args.output, final_group_id)
        log(f"  Da ghi {args.output} - truyen vao dedup_and_group_split.py qua "
            f"--near-dup-group-ids (cung --data-path {args.data_path}).")


if __name__ == "__main__":
    main()

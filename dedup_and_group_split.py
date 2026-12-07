#!/usr/bin/env python3
"""
dedup_and_group_split.py
================================================================================
Tao lai processed_data.pt: loai bo duplicate row va split lai train/val/test
theo GROUP (sequence token giong het nhau -> luon nam cung 1 split), de
loai bo hoan toan leakage da phat hien truoc do (91% test trung train).

KHONG dong den logic gan nhan (label theo file/folder van giu nguyen chu
dich thiet ke cua dataset) — script nay CHI xu ly 2 viec:

  1. DEDUP: nhieu row co CUNG sequence VA CUNG label (ban sao y het cua
     nhau) -> chi giu 1 dai dien. Giam ~84% du thua khong mang them
     thong tin.
     (Row co CUNG sequence nhung KHAC label — vd boilerplate SafeMath bi
     gan nhan khac nhau theo tung file — VAN duoc giu lai het, vi day la
     du lieu that theo thiet ke; chi khong duoc PHAN TAN qua nhieu split.)

  2. GROUP SPLIT: dinh nghia group = sequence token giong het nhau (bat
     ke label). Dung GroupShuffleSplit de dam bao 1 group luon nam tron
     trong 1 split (train HOAC val HOAC test, khong bao gio 2 split tro
     len). -> Khong con truong hop test co ban sao y het trong train.

Output: 1 file .pt moi (default: processed_data_dedup_groupsplit.pt) voi
cung cau truc key nhu processed_data.pt goc (sequences/auxiliary/labels/
train_idx/val_idx/test_idx/...) — co the tro thang Config.data_path vao
file nay de train lai, KHONG can doi processed_metadata.pt (vocab/scaler/
num_classes khong doi).

CACH DUNG:
    python3 dedup_and_group_split.py \
        --data-path /path/to/processed_data.pt \
        --output   /path/to/processed_data_dedup_groupsplit.pt \
        --train-ratio 0.70 --val-ratio 0.15 --test-ratio 0.15
================================================================================
"""
import argparse
import time
from pathlib import Path

import numpy as np
import torch
from sklearn.model_selection import GroupShuffleSplit, train_test_split


def log(msg):
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def to_numpy(x):
    return x.numpy() if isinstance(x, torch.Tensor) else np.asarray(x)


def _nonvuln_class_id(data):
    """Chi so lop NonVulnerable tu label_info cua processed_data.pt (None neu khong ro)."""
    info = data.get("label_info") or {}
    for key in ("label_mapping", "mapping", "label_to_id"):
        m = info.get(key)
        if isinstance(m, dict) and "NonVulnerable" in m:
            return int(m["NonVulnerable"])
    rev = info.get("reverse_mapping") or info.get("label_names") or {}
    for k, v in rev.items():
        if v == "NonVulnerable":
            return int(k)
    return None


def union_with_file_groups(group_ids, file_ids, max_iter=1000):
    """
    (2026-11-10) Group cuoi = thanh phan lien thong cua quan he "cung group
    sequence/near-dup" HOAC "cung file goc". Tranh 2 slice cua cung 1 file
    (chung dac trung muc file: graph_*, struct_* tinh tren ca file) roi vao 2
    split khac nhau - model co the nhan ra "dau van tay" file thay vi hoc lo
    hong. Lan truyen min-label qua lai giua 2 quan he den khi hoi tu (thuan
    numpy, khong can scipy).
    Tra ve (component_ids da danh lai 0..K-1, so vong lap).
    """
    _, comp = np.unique(group_ids, return_inverse=True)
    comp = comp.astype(np.int64)
    _, g = np.unique(group_ids, return_inverse=True)
    _, f = np.unique(file_ids, return_inverse=True)
    for it in range(1, max_iter + 1):
        prev = comp
        f_min = np.full(f.max() + 1, np.iinfo(np.int64).max, dtype=np.int64)
        np.minimum.at(f_min, f, comp)
        comp = f_min[f]
        g_min = np.full(g.max() + 1, np.iinfo(np.int64).max, dtype=np.int64)
        np.minimum.at(g_min, g, comp)
        comp = g_min[g]
        if np.array_equal(comp, prev):
            break
    else:
        raise RuntimeError(f"union_with_file_groups khong hoi tu sau {max_iter} vong")
    _, comp = np.unique(comp, return_inverse=True)
    return comp.astype(np.int64), it


def group_split(rep_group_ids, train_ratio, val_ratio, test_ratio, seed):
    """2-buoc GroupShuffleSplit: train vs (val+test), roi val vs test."""
    n = len(rep_group_ids)
    positions = np.arange(n)

    gss1 = GroupShuffleSplit(n_splits=1, train_size=train_ratio, random_state=seed)
    train_pos, temp_pos = next(gss1.split(positions, groups=rep_group_ids[positions]))

    val_frac_of_temp = val_ratio / (val_ratio + test_ratio)
    gss2 = GroupShuffleSplit(n_splits=1, train_size=val_frac_of_temp, random_state=seed)
    val_pos_local, test_pos_local = next(
        gss2.split(temp_pos, groups=rep_group_ids[temp_pos])
    )
    val_pos = temp_pos[val_pos_local]
    test_pos = temp_pos[test_pos_local]
    return train_pos, val_pos, test_pos


def majority_label_per_group(group_ids, labels):
    """
    Voi moi group (unique group_ids), tra ve nhan CHIEM DA SO trong group do
    (dung de stratify - 1 group van chi co 1 "nhan dai dien" du ben trong co
    the con vai row nhan khac do label-ambiguity chua duoc don sach het).
    Tra ve: (unique_groups da sap xep, nhan da so tuong ung, so group "khong
    thuan" - co >1 nhan khac nhau ben trong).
    """
    order = np.argsort(group_ids, kind="stable")
    g_sorted = group_ids[order]
    l_sorted = labels[order]
    boundaries = np.flatnonzero(np.diff(g_sorted)) + 1
    starts = np.concatenate(([0], boundaries))
    ends = np.concatenate((boundaries, [len(g_sorted)]))
    unique_groups = g_sorted[starts]
    maj_labels = np.empty(len(unique_groups), dtype=labels.dtype)
    n_impure = 0
    for i, (s, e) in enumerate(zip(starts, ends)):
        seg = l_sorted[s:e]
        vals, counts = np.unique(seg, return_counts=True)
        maj_labels[i] = vals[np.argmax(counts)]
        if len(vals) > 1:
            n_impure += 1
    return unique_groups, maj_labels, n_impure


def group_split_stratified(rep_group_ids, labels, train_ratio, val_ratio, test_ratio, seed):
    """
    (Item #3, cai_thien.txt) Stratified + Group Split.

    GroupShuffleSplit thuan (ham group_split() o tren) chia GROUP hoan toan
    ngau nhien -> voi lop hiem (vd WeakAccessMod chi ~900 group), ty le lop
    giua train/val/test co the lech dang ke vi so group qua nho de trung binh
    hoa ngau nhien tu on dinh.

    Cach lam: dua ve bai toan "1 dai dien / group" (group-safety tu dong dam
    bao vi moi group chi xuat hien DUNG 1 lan trong mang nay - khac voi
    group_split() phai dung GroupShuffleSplit vi lam viec truc tiep tren tung
    ROW), roi dung train_test_split(..., stratify=nhan_da_so_cua_group) 2 lan
    (train vs temp, roi val vs test) - giu dung ty le % lop qua ca 3 split
    nhu StratifiedKFold, nhung group-safe vi thao tac o cap group.
    """
    unique_groups, maj_labels, n_impure = majority_label_per_group(rep_group_ids, labels)
    log(f"  Stratify theo nhan da so cua {len(unique_groups):,} group "
        f"({n_impure:,} group khong thuan/con >1 nhan, {100*n_impure/max(1,len(unique_groups)):.2f}%)")

    val_frac_of_temp = val_ratio / (val_ratio + test_ratio)
    try:
        g_train, g_temp, l_train, l_temp = train_test_split(
            unique_groups, maj_labels, train_size=train_ratio,
            random_state=seed, stratify=maj_labels
        )
    except ValueError as e:
        log(f"  CANH BAO: khong stratify duoc buoc train/temp ({e}) - fallback khong stratify.")
        g_train, g_temp, l_train, l_temp = train_test_split(
            unique_groups, maj_labels, train_size=train_ratio, random_state=seed
        )
    try:
        g_val, g_test, _, _ = train_test_split(
            g_temp, l_temp, train_size=val_frac_of_temp,
            random_state=seed, stratify=l_temp
        )
    except ValueError as e:
        log(f"  CANH BAO: khong stratify duoc buoc val/test ({e}) - fallback khong stratify.")
        g_val, g_test = train_test_split(g_temp, train_size=val_frac_of_temp, random_state=seed)

    # Map group -> vi tri row (trong mang rep_group_ids, tuc mang da dedup)
    group_to_split = {}
    for g in g_train.tolist():
        group_to_split[g] = 0
    for g in g_val.tolist():
        group_to_split[g] = 1
    for g in g_test.tolist():
        group_to_split[g] = 2
    row_split = np.array([group_to_split[g] for g in rep_group_ids.tolist()], dtype=np.int8)
    train_pos = np.where(row_split == 0)[0]
    val_pos = np.where(row_split == 1)[0]
    test_pos = np.where(row_split == 2)[0]
    return train_pos, val_pos, test_pos


def label_balance_report(labels, train_pos, val_pos, test_pos, train_ratio, val_ratio, test_ratio):
    """
    Do do lech ty le moi lop so voi ty le muc tieu (train_ratio/val_ratio/
    test_ratio) - metric de so sanh GroupShuffleSplit thuan vs stratified.
    Tra ve max_deviation (ti le, VD 0.05 = lech 5 diem % o lop lech nhieu
    nhat) va avg_deviation.
    """
    num_classes = int(labels.max()) + 1
    deviations = []
    for c in range(num_classes):
        n_tr = int((labels[train_pos] == c).sum())
        n_va = int((labels[val_pos] == c).sum())
        n_te = int((labels[test_pos] == c).sum())
        n_c = n_tr + n_va + n_te
        if n_c == 0:
            continue
        deviations.append(abs(n_tr / n_c - train_ratio))
        deviations.append(abs(n_va / n_c - val_ratio))
        deviations.append(abs(n_te / n_c - test_ratio))
    return (max(deviations) if deviations else 0.0,
            float(np.mean(deviations)) if deviations else 0.0)


def verify_no_leakage(group_ids, train_pos, val_pos, test_pos):
    g_train = set(group_ids[train_pos].tolist())
    g_val = set(group_ids[val_pos].tolist())
    g_test = set(group_ids[test_pos].tolist())
    ok = True
    for name_a, set_a, name_b, set_b in [
        ("train", g_train, "val", g_val),
        ("train", g_train, "test", g_test),
        ("val", g_val, "test", g_test),
    ]:
        overlap = set_a & set_b
        if overlap:
            ok = False
            log(f"  !!! LEAK: {name_a} va {name_b} chia se {len(overlap)} group !!!")
    if ok:
        log("  OK: khong co group nao xuat hien o >1 split.")
    return ok


def print_label_distribution(labels, train_pos, val_pos, test_pos, label_names=None):
    log("-" * 80)
    log("Phan bo label theo split (sau dedup + group split):")
    num_classes = int(labels.max()) + 1
    header = f"  {'label':<28}{'train':>10}{'val':>10}{'test':>10}"
    log(header)
    for c in range(num_classes):
        name = label_names.get(c, str(c)) if label_names else str(c)
        n_tr = int((labels[train_pos] == c).sum())
        n_va = int((labels[val_pos] == c).sum())
        n_te = int((labels[test_pos] == c).sum())
        flag = "  <-- CANH BAO: thieu trong 1 split!" if min(n_tr, n_va, n_te) == 0 else ""
        log(f"  {name:<28}{n_tr:>10,}{n_va:>10,}{n_te:>10,}{flag}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data-path", default=str(
        Path(__file__).parent / "outputs" / "processed_data.pt"))
    ap.add_argument("--metadata-path", default=str(
        Path(__file__).parent / "outputs" / "processed_metadata.pt"))
    ap.add_argument("--output", default=str(
        Path(__file__).parent / "outputs" / "processed_data_dedup_groupsplit.pt"))
    ap.add_argument("--train-ratio", type=float, default=0.70)
    ap.add_argument("--val-ratio", type=float, default=0.15)
    ap.add_argument("--test-ratio", type=float, default=0.15)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--no-dedup", action="store_true",
                     help="Giu NGUYEN TOAN BO row (khong loai bo row nao) - chi dung group id "
                          "(exact hoac near-dup neu co --near-dup-group-ids) de dam bao group-safe "
                          "khi chia split, KHONG xoa du lieu. Khac voi mac dinh (dedup that su, giam "
                          "so row): dung khi muon giu ca cac ban gan-giong nhau trong tap train "
                          "(vd de tan dung nhu mot dang oversampling ngam) nhung van tuyet doi khong "
                          "de mot group (va moi ban gan-trung cua no) bi phan tan qua nhieu split.")
    ap.add_argument("--near-dup-group-ids", default=None,
                     help="Duong dan .npy sinh boi near_duplicate_grouping.py (item #3, "
                          "cai_thien.txt) - 1 group_id/row, CUNG index voi --data-path goc "
                          "(truoc dedup). Neu duoc truyen: dung group nay (da gop ca "
                          "near-duplicate, khong chi exact-match) de GroupShuffleSplit, thay vi "
                          "chi group theo exact-duplicate nhu mac dinh. Khuyen nghi luon truyen "
                          "tham so nay khi da co san file, vi exact-match bo sot ~42% group la "
                          "near-duplicate (doi ten bien, sua 1-2 dong) - xem near_duplicate_"
                          "grouping.py de tu sinh file nay truoc.")
    ap.add_argument("--no-stratify", action="store_true",
                     help="(Item #3, cai_thien.txt) Mac dinh script nay STRATIFY theo nhan "
                          "da so cua group khi split (giu dung ty le % lop qua train/val/test, "
                          "khong chi group-safe). Truyen co nay de quay lai GroupShuffleSplit "
                          "thuan (hoan toan ngau nhien, khong stratify) nhu hanh vi cu.")
    ap.add_argument("--multilabel", action="store_true",
                     help="Gop cac row cung sequence thanh 1 mau nhan multi-hot (hop cac nhan) "
                          "thay vi giu 1 row/(sequence, nhan). Luu them 'labels_multi'.")
    ap.add_argument("--keep-nonvuln-conflict", action="store_true",
                     help="(--multilabel) Giu bit NonVulnerable ke ca khi sequence cung co nhan lo hong.")
    ap.add_argument("--no-group-by-file", action="store_true",
                     help="KHONG gop group theo file goc (mac dinh: co gop neu processed_data.pt "
                          "co 'file_ids' - 2 slice cung file luon nam cung 1 split).")
    ap.add_argument("--bridge-max-files", type=int, default=5,
                     help="Cum near-dup co mat o NHIEU HON so file nay = boilerplate: khong dung de "
                          "noi file, thay vao do bo khoi val/test neu cum da co o train.")
    ap.add_argument("--max-group-frac", type=float, default=0.10,
                     help="Dung lai neu group lon nhat (sau khi gop file + near-dup) vuot ty le "
                          "nay cua du lieu - dau hieu noi chuoi qua muc, split se lech.")
    args = ap.parse_args()

    assert abs(args.train_ratio + args.val_ratio + args.test_ratio - 1.0) < 1e-6, \
        "train+val+test ratio phai bang 1.0"

    # -------------------------------------------------------------------
    # Load
    # -------------------------------------------------------------------
    log(f"Loading {args.data_path} ...")
    try:
        data = torch.load(args.data_path, weights_only=False, map_location="cpu", mmap=True)
    except TypeError:
        data = torch.load(args.data_path, weights_only=False, map_location="cpu")

    sequences = to_numpy(data["sequences"])
    auxiliary = to_numpy(data["auxiliary"])
    labels = to_numpy(data["labels"]).astype(np.int64)
    n_total = sequences.shape[0]
    log(f"  Loaded {n_total:,} rows, seq shape {sequences.shape}")

    label_names = None
    old_scaler = None
    try:
        meta = torch.load(args.metadata_path, weights_only=False, map_location="cpu")
        rev_map = (meta.get("label_info") or {}).get("reverse_mapping")
        if rev_map:
            label_names = {int(k): v for k, v in rev_map.items()}
        old_scaler = meta.get("scaler")
    except Exception as e:
        log(f"  (Khong doc duoc metadata de lay ten lop/scaler: {e})")

    # -------------------------------------------------------------------
    # 1) Xac dinh group = sequence giong het nhau (bat ke label)
    # -------------------------------------------------------------------
    log("Hashing rows de xac dinh group (sequence trung lap)...")
    t0 = time.time()
    seq_c = np.ascontiguousarray(sequences)
    row_bytes = seq_c.view(np.dtype((np.void, seq_c.dtype.itemsize * seq_c.shape[1]))).ravel()
    _, inverse = np.unique(row_bytes, return_inverse=True)
    del row_bytes, seq_c
    n_groups = inverse.max() + 1
    log(f"  Done in {time.time() - t0:.1f}s. {n_groups:,} group duy nhat / {n_total:,} row.")

    # -------------------------------------------------------------------
    # 2) DEDUP: giu 1 dai dien cho moi cap (group, label) — row dau tien
    #    xuat hien theo thu tu goc.
    # -------------------------------------------------------------------
    # (2026-11-10) pre_data7 dem num_classes = so lop CO MAT, nhung id nhan lay tu
    # bang 12 lop co dinh -> thieu 1 lop (vd mau nho khong co slice TOD) thi id
    # lon nhat vuot num_classes va np.add.at ben duoi IndexError.
    num_classes = max(int(data.get("num_classes") or 0), int(labels.max()) + 1)
    if args.multilabel:
        # (2026-11-10) DA NHAN: BCCC-SCsVul-2024 xep cung 1 contract vao nhieu thu muc
        # lop -> cung 1 sequence mang nhieu nhan (pilot: 23,4% sequence). Gop thanh 1
        # mau voi nhan multi-hot = hop cac nhan; NonVulnerable bi xoa neu sequence do
        # cung xuat hien trong lop lo hong (doan code giong het -> loi van co the xay ra).
        counts = np.zeros((n_groups, num_classes), dtype=np.int32)
        np.add.at(counts, (inverse, labels), 1)
        group_multi = (counts > 0).astype(np.uint8)
        nonvuln_id = _nonvuln_class_id(data)
        if nonvuln_id is not None and not args.keep_nonvuln_conflict:
            vuln_cols = [c for c in range(num_classes) if c != nonvuln_id]
            has_vuln = group_multi[:, vuln_cols].any(axis=1)
            n_cleared = int((has_vuln & (group_multi[:, nonvuln_id] == 1)).sum())
            group_multi[has_vuln, nonvuln_id] = 0
            counts[has_vuln, nonvuln_id] = 0
            log(f"  Da xoa nhan NonVulnerable o {n_cleared:,} sequence cung xuat hien trong lop lo hong.")
        # Nhan chinh (de stratify + tuong thich nguoc): nhan xuat hien nhieu nhat cua sequence
        group_primary = counts.argmax(axis=1).astype(np.int64)
        n_lab = group_multi.sum(axis=1)
        log(f"  Da nhan: {int((n_lab > 1).sum()):,}/{n_groups:,} sequence co >1 nhan "
            f"({100 * float((n_lab > 1).mean()):.1f}%), toi da {int(n_lab.max())} nhan/sequence.")

    if args.no_dedup:
        log("--no-dedup: giu nguyen TOAN BO row, khong loai bo gi (chi dung group de split an toan)...")
        rep_idx = np.arange(n_total, dtype=np.int64)
    elif args.multilabel:
        log("Dedup (da nhan): giu 1 dai dien cho moi sequence-group...")
        _, rep_idx = np.unique(inverse, return_index=True)
        rep_idx = np.sort(rep_idx).astype(np.int64)
        log(f"  {n_total:,} -> {len(rep_idx):,} row sau dedup ({100 * len(rep_idx) / n_total:.2f}% giu lai).")
    else:
        log("Dedup: giu 1 dai dien cho moi cap (sequence-group, label)...")
        t0 = time.time()
        seen = {}
        rep_idx = []
        for i in range(n_total):
            key = (int(inverse[i]), int(labels[i]))
            if key not in seen:
                seen[key] = i
                rep_idx.append(i)
        rep_idx = np.array(rep_idx, dtype=np.int64)
        log(f"  Done in {time.time() - t0:.1f}s. {n_total:,} -> {len(rep_idx):,} row sau dedup "
            f"({100 * len(rep_idx) / n_total:.2f}% giu lai).")

    dedup_sequences = sequences[rep_idx]
    dedup_auxiliary = auxiliary[rep_idx]
    dedup_labels = labels[rep_idx]
    dedup_group_ids = inverse[rep_idx]  # group id (theo sequence) cho tung row da dedup
    dedup_labels_multi = None
    if args.multilabel:
        dedup_labels = group_primary[dedup_group_ids]
        dedup_labels_multi = group_multi[dedup_group_ids]

    # -------------------------------------------------------------------
    # 2b) (Item #3, cai_thien.txt) Neu co --near-dup-group-ids: thay group
    # exact-match bang group da gop ca near-duplicate (MinHash/LSH, xem
    # near_duplicate_grouping.py) - group nay CHUA tap exact-match nhu 1
    # tap con, chi gop THEM cac group near-duplicate lai voi nhau, nen van
    # dung index goc (truoc dedup) -> chi can lay theo rep_idx la khop.
    # -------------------------------------------------------------------
    grouping_method = "exact-duplicate sequence"
    if args.near_dup_group_ids:
        log(f"Nap near-dup group ids tu {args.near_dup_group_ids} ...")
        near_dup_group_ids = np.load(args.near_dup_group_ids)
        if near_dup_group_ids.shape[0] != n_total:
            raise ValueError(
                f"--near-dup-group-ids co {near_dup_group_ids.shape[0]:,} phan tu, "
                f"khac n_total={n_total:,} cua --data-path - phai sinh tu CUNG file .pt nay."
            )
        n_before = len(np.unique(dedup_group_ids))
        dedup_group_ids = near_dup_group_ids[rep_idx]
        n_after = len(np.unique(dedup_group_ids))
        log(f"  Group truoc (exact-match): {n_before:,} -> sau khi gop near-dup: {n_after:,} "
            f"(giam {100*(1 - n_after/max(1,n_before)):.1f}%)")
        grouping_method = "exact-duplicate + near-duplicate (MinHash/LSH, threshold in near_duplicate_grouping.py)"

    file_ids = data.get("file_ids")
    dedup_file_ids = None
    seq_group_ids = None   # chi khac None khi gop theo file (xem 3a)
    n_dropped_eval = 0
    if file_ids is not None:
        file_ids = to_numpy(file_ids).astype(np.int64)
        if file_ids.shape[0] != n_total:
            raise ValueError(f"file_ids co {file_ids.shape[0]:,} phan tu, khac n_total={n_total:,}")
        dedup_file_ids = file_ids[rep_idx]
    if args.no_group_by_file:
        log("  --no-group-by-file: KHONG gop theo file goc.")
    elif dedup_file_ids is None:
        log("  CANH BAO: processed_data.pt khong co 'file_ids' (sinh boi pre_data7_enhanced.py "
            "ban cu) - KHONG group duoc theo file, 2 slice cung file co the roi vao 2 split.")
    else:
        # Cum near-dup trai tren NHIEU file (boilerplate: SafeMath, Ownable...)
        # KHONG dung lam cau noi file - neu khong se noi chuoi hang nghin file
        # thanh 1 group khong lo. Row cua cac cum nay duoc xu ly SAU split: bo
        # khoi val/test neu cum da co mat o train (xem buoc 3a).
        n_before = len(np.unique(dedup_group_ids))
        seq_group_ids = dedup_group_ids
        pairs = np.unique(np.stack([seq_group_ids, dedup_file_ids], axis=1), axis=0)
        sg, files_per_group = np.unique(pairs[:, 0], return_counts=True)
        bridge_groups = sg[files_per_group > args.bridge_max_files]
        is_bridge = np.isin(seq_group_ids, bridge_groups)
        log(f"  Cum near-dup trai > {args.bridge_max_files} file (boilerplate, khong dung lam "
            f"cau noi): {len(bridge_groups):,} cum, {is_bridge.sum():,} row.")
        # Row thuoc cum boilerplate chi lien ket theo file (group rieng, am de khong trung id)
        link_ids = np.where(is_bridge, -1 - np.arange(len(seq_group_ids)), seq_group_ids)
        dedup_group_ids, n_iter = union_with_file_groups(link_ids, dedup_file_ids)
        sizes = np.bincount(dedup_group_ids)
        n_after = len(sizes)
        largest_frac = sizes.max() / len(dedup_group_ids)
        log(f"  Gop them theo file goc: {n_before:,} group -> {n_after:,} group "
            f"({n_iter} vong). Group lon nhat: {sizes.max():,} row ({100 * largest_frac:.1f}%).")
        if largest_frac > args.max_group_frac:
            raise RuntimeError(
                f"Group lon nhat chiem {100 * largest_frac:.1f}% du lieu (> --max-group-frac "
                f"{args.max_group_frac}) - near-dup/file noi chuoi qua nhieu, khong chia "
                f"duoc {args.train_ratio}/{args.val_ratio}/{args.test_ratio}. Kiem tra "
                f"--threshold cua near_duplicate_grouping.py hoac chay voi --no-group-by-file.")
        grouping_method += " + same source file (connected components)"

    # -------------------------------------------------------------------
    # 3) GROUP SPLIT tren du lieu da dedup — 1 group luon o tron 1 split
    # -------------------------------------------------------------------
    split_method = "GroupShuffleSplit (khong stratify)" if args.no_stratify else "Stratified Group Split"
    log(f"Group-splitting [{split_method}] ({args.train_ratio}/{args.val_ratio}/{args.test_ratio}, "
        f"seed={args.seed})...")
    if args.no_stratify:
        train_pos, val_pos, test_pos = group_split(
            dedup_group_ids, args.train_ratio, args.val_ratio, args.test_ratio, args.seed
        )
    else:
        train_pos, val_pos, test_pos = group_split_stratified(
            dedup_group_ids, dedup_labels, args.train_ratio, args.val_ratio, args.test_ratio, args.seed
        )
    n_dedup = len(rep_idx)
    log(f"  Train: {len(train_pos):,} ({100 * len(train_pos) / n_dedup:.1f}%)  "
        f"Val: {len(val_pos):,} ({100 * len(val_pos) / n_dedup:.1f}%)  "
        f"Test: {len(test_pos):,} ({100 * len(test_pos) / n_dedup:.1f}%)")

    # 3a) Cum boilerplate (khong dung lam cau noi o tren): bo row o val/test neu
    # cung cum (sequence/near-dup) da co o train (va o test neu da co o val).
    if seq_group_ids is not None:
        train_g = set(seq_group_ids[train_pos].tolist())
        keep_val = np.array([g not in train_g for g in seq_group_ids[val_pos].tolist()], dtype=bool)
        val_pos = val_pos[keep_val] if len(val_pos) else val_pos
        seen_g = train_g | set(seq_group_ids[val_pos].tolist())
        keep_test = np.array([g not in seen_g for g in seq_group_ids[test_pos].tolist()], dtype=bool)
        test_pos = test_pos[keep_test] if len(test_pos) else test_pos
        n_dropped_eval = int((~keep_val).sum() + (~keep_test).sum())
        log(f"  Bo {int((~keep_val).sum()):,} row val + {int((~keep_test).sum()):,} row test "
            f"trung cum (near-dup) voi split truoc.")
        log(f"  Sau loc: Train {len(train_pos):,}  Val {len(val_pos):,}  Test {len(test_pos):,}")

    log("Kiem tra leakage sau khi split...")
    ok = verify_no_leakage(dedup_group_ids, train_pos, val_pos, test_pos)
    if seq_group_ids is not None:
        log("Kiem tra leakage theo cum sequence/near-dup...")
        ok = verify_no_leakage(seq_group_ids, train_pos, val_pos, test_pos) and ok
    if not ok:
        raise RuntimeError("Group split van con leakage — co bug, dung lai truoc khi luu file.")

    print_label_distribution(dedup_labels, train_pos, val_pos, test_pos, label_names)
    max_dev, avg_dev = label_balance_report(
        dedup_labels, train_pos, val_pos, test_pos,
        args.train_ratio, args.val_ratio, args.test_ratio
    )
    log(f"Do lech ty le lop so voi muc tieu ({args.train_ratio}/{args.val_ratio}/{args.test_ratio}): "
        f"max={100*max_dev:.2f} diem%  avg={100*avg_dev:.2f} diem%")

    # -------------------------------------------------------------------
    # 3b) FIX StandardScaler leakage: pre_data7_enhanced.py da fit scaler
    # tren mot split TAM (truoc khi script nay chia lai theo group). Vi
    # split CUOI CUNG o day khac split tam do, scaler cu khong con dung
    # nghia "chi fit tren train that su" nua (mot phan tap test o day co
    # the da gop vao viec tinh mean/std cua scaler cu). Sua bang cach: lay
    # lai gia tri auxiliary CHUA scale (dao nguoc qua scaler cu), roi fit
    # scaler MOI chi tren train_pos (split THAT SU o day), transform lai
    # toan bo.
    # -------------------------------------------------------------------
    if old_scaler is not None and hasattr(old_scaler, "mean_") and dedup_auxiliary.shape[1] > 0:
        log("Sua StandardScaler leakage: dao nguoc scale cu, fit lai CHI tren train_pos "
            "(split that su sau group-safe split)...")
        raw_auxiliary = dedup_auxiliary * old_scaler.scale_ + old_scaler.mean_
        from sklearn.preprocessing import StandardScaler
        new_scaler = StandardScaler()
        new_scaler.fit(raw_auxiliary[train_pos])
        dedup_auxiliary = new_scaler.transform(raw_auxiliary).astype(np.float32)
        log(f"  Da refit StandardScaler tren {len(train_pos):,} mau train that su "
            f"(thay vi split tam cua pre_data7_enhanced.py).")
    else:
        new_scaler = old_scaler
        log("  CANH BAO: khong tim thay scaler cu hop le trong metadata - bo qua buoc refit, "
            "auxiliary giu nguyen nhu trong processed_data.pt goc (co the van con leakage nhe "
            "tu split tam neu processed_data.pt da duoc scale truoc do).")

    # -------------------------------------------------------------------
    # 4) Save — cung cau truc key voi processed_data.pt goc
    # -------------------------------------------------------------------
    out = {
        "sequences": torch.as_tensor(dedup_sequences),
        "auxiliary": torch.as_tensor(dedup_auxiliary),
        "scaler": new_scaler,
        "labels": torch.as_tensor(dedup_labels),
        # (B, num_classes) multi-hot khi --multilabel, None neu don nhan
        "labels_multi": None if dedup_labels_multi is None else torch.as_tensor(dedup_labels_multi),
        "multilabel": bool(args.multilabel),
        "train_idx": train_pos,
        "val_idx": val_pos,
        "test_idx": test_pos,
        "vocab_size": data.get("vocab_size"),
        "max_len": data.get("max_len"),
        "num_classes": data.get("num_classes"),
        "label_info": data.get("label_info"),
        "num_auxiliary": data.get("num_auxiliary"),
        "auxiliary_features": data.get("auxiliary_features"),
        "n_train": len(train_pos),
        "n_val": len(val_pos),
        "n_test": len(test_pos),
        "n_total": n_dedup,
        "file_ids": dedup_file_ids,
        "file_names": data.get("file_names"),
        "group_ids": dedup_group_ids,
        # Provenance — de biet file nay sinh ra tu dau, ratio nao
        "_provenance": {
            "source_data_path": str(args.data_path),
            "n_total_before_dedup": int(n_total),
            "n_total_after_dedup": int(n_dedup),
            "n_unique_sequence_groups": int(n_groups),
            "train_ratio": args.train_ratio,
            "val_ratio": args.val_ratio,
            "test_ratio": args.test_ratio,
            "seed": args.seed,
            "method": (f"NO dedup (--no-dedup, giu nguyen toan bo row); "
                       if args.no_dedup else
                       f"exact-duplicate-sequence dedup by group, multi-hot labels (union); "
                       if args.multilabel else
                       f"exact-duplicate-sequence dedup by (group,label); ") +
                      f"{split_method} by {grouping_method} to avoid leakage",
            "near_dup_group_ids_file": args.near_dup_group_ids,
            "stratified": not args.no_stratify,
            "grouped_by_file": dedup_file_ids is not None and not args.no_group_by_file,
            "bridge_max_files": args.bridge_max_files,
            "n_eval_rows_dropped_as_cross_split_near_dup": n_dropped_eval,
            "no_dedup": args.no_dedup,
            "standardscaler_refit_on_final_train": old_scaler is not None and hasattr(old_scaler, "mean_"),
            "label_ratio_deviation_max_pct": 100 * max_dev,
            "label_ratio_deviation_avg_pct": 100 * avg_dev,
        },
    }
    log(f"Saving to {args.output} ...")
    torch.save(out, args.output, pickle_protocol=4)
    log("Done.")


if __name__ == "__main__":
    main()

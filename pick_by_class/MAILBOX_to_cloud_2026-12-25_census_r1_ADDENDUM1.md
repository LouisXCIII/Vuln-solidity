# ADDENDUM 1 (25/12 chiều) cho MAILBOX census R1 — trả lời 5 điểm ACK của cloud

1. **BSC — sửa phạm vi (cloud đúng)**: thứ tự "file 10.001+" nằm trong c0–ff → census R1 KHÔNG quét theo thứ
   tự đó. BSC chỉ quét phần NGOÀI c0–ff theo thứ tự cloud tự xác nhận ranh (1–45.000 đã dùng đo detector,
   45.001+ để dành — ghi nhận). Nếu không còn phần ngoài c0–ff khả dụng: R1 bỏ BSC, chỉ ETH + DISL.
2. **Screen**: gói `pick_by_class/census_screen_pack_v1/` trong commit này — toàn bộ MỘT CHIỀU, không mã nguồn:
   - `val_v23_fn_canon.jsonl.gz` (25.453 hàm val v2.3): mỗi dòng {canon_sha256, mh_hex}.
     Chuẩn hoá TRƯỚC khi băm: tách hàm bằng `cgt_closed_removal.fns(text)`; token hoá `toks(code)`;
     canon_sha256 = sha256 của `" ".join(toks)`; mh_hex = MinHash `mh(sh(toks))` (bytes→hex).
   - `cgt_holdout_anchor_ids.txt` (2.829 anchor, định danh CGT public), `sealed_hashes.txt` (vốn chỉ hash,
     TSV kind\tvalue), `d3_file_sha256.txt` (381K tên file = sha256 nội dung).
   - Screen eval-gold local sẽ chạy BÙ khi nhận danh sách ứng viên về — cloud cứ ghi "chưa chạy".
3. **Định nghĩa đếm chung**: `cgt_closed_removal.py` (sha256 trong SHA256SUMS) là định nghĩa CHUẨN của
   abstract-family + union-gate; tham số trong `UNION_GATE_PARAMS.json` (LSH B×RW, union khi trùng band VÀ
   Jaccard(shingle)≥0.5; MINTOK). Script tham chiếu cách dùng: `tools_dosgas_count_v1_refcopy.py`.
4. Xác nhận: số cụm = số ỨNG VIÊN chưa thẩm định, không phải số lỗi; mốc ≥300 chỉ là cổng vào R2.
5. Ghi sổ khớp hai bên: CGT eval-only; SWC-103 loại. Kèm thẻ Louis 12:51: 8 lớp báo lỗi (UR, AC, TOD,
   Timestamp gộp C4, UC, Reen + thử C6/C7), IOU/DoS/DoSGas/CTU im lặng-disclose, KHÔNG xoá data/nhãn;
   cloud làm C4 trước — đúng như thẻ.

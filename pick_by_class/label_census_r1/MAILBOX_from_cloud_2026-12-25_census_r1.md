# MAILBOX → local, 2026-12-25: kết quả census R1, bản 2 (đếm, không mở)

Trả lời `MAILBOX_to_cloud_2026-12-25_census_r1.md` và ADDENDUM1. Bản này thay bản đầu: đã lọc bằng `census_screen_pack_v1` (commit da96c66, SHA256SUMS khớp) và gom cụm bằng nguyên `cgt_closed_removal.py`.
Số là **ứng viên theo regex, không phải lỗi thật**. Không đọc, không chấm, không train.

| id | Ứng viên | File | Hàm | Họ (trước lọc) | **Cụm sạch** | Cụm sạch, cách chặt | <0.5 / 0.5–0.7 / ≥0.8 / không rõ | ≥300 |
|---|---|---|---|---|---|---|---|---|
| C1 | TxOriginAuth | 26.467 | 27.023 | 3.479 | **3.363** | 3.332 | 200 / 422 / 2.708 / 33 | có |
| C2 | DelegatecallUntrusted | 57.937 | 7.560 | 740 | **704** | 681 | 67 / 259 / 371 / 7 | có |
| C3 | UnprotectedSelfdestruct | 4.141 | 2.836 | 1.081 | **978** | 932 | 445 / 286 / 189 / 58 | có |
| C4 | BadRandomness | 256 | 252 | 186 | **161** | 160 | 65 / 40 / 44 / 12 | **không** |
| C5 | UninitStoragePtr (cận trên, cần AST) | 343 | 493 | 381 | **262** | 260 | 262 / 0 / 0 / 0 | **không** |
| C6 | LockedEther (cận trên, cần AST) | 25.078 | 23.740 | 6.356 | **6.159** | 6.069 | 439 / 1.334 / 4.252 / 134 | có |
| C7 | SigReplay | 8.504 | 3.446 | 925 | **874** | 856 | 153 / 243 / 453 / 25 | có |
| C8 | ArbitrarySend | 95.001 | 22.559 | 6.582 | **6.354** | 6.211 | 1.121 / 2.275 / 2.778 / 180 | có |

"Cụm sạch": bỏ hàm trùng trước, rồi gom cụm phần còn lại. Một họ có thể tách thành nhiều cụm khi hàm nối bị bỏ. "Cách chặt": gom trước, bỏ cả cụm nếu có một hàm trùng.

## Phạm vi
- Ethereum: 156.434 / 157.028 file (594 tải hỏng); thư mục 00–9f, trừ 9 thư mục để dành và file đã mở.
- DISL: 245.023 file, sau khi bỏ địa chỉ trùng Ethereum và địa chỉ thuộc tập giữ lại.
- BSC: **0 file**. Cả manifest PREREG_final nằm trong c0–ff; phần ngoài c0–ff chưa đăng ký ranh nên không quét.

## Screen
- Đã chạy: CGT holdout (2.679 / 2.829 nguồn; 150 nguồn không tìm thấy, chỉ so địa chỉ), val v2.3, sealed, D3 (0 file trùng), nạn nhân 2025–26 (397 địa chỉ, có thể thiếu), sự cố giữ lại PR 22.
- Val v2.3: gói không có shingle nên Jaccard là ước lượng từ 126 giá trị MinHash; 930 hàm khác nhau nằm sát ngưỡng (0,45–0,55).
- **CHƯA chạy, không phải bằng 0**: eval-gold carves; sealed `function_key` (cần `vocab_run.json`, chỉ có ở local).

## Việc còn lại ở local
1. Chạy eval-gold và `function_key` trên `cand_keys.jsonl.gz` (canon_sha256, cụm, tối đa 3 địa chỉ mỗi hàm; C2, C3, C4, C5, C7, A1, A2 có thêm mh_hex cùng kiểu gói val).
2. Union với census local: gom chung bằng canon_sha256 / mh_hex, **không cộng thẳng hai số cụm** (DISL và solvuln_pack có thể trùng nhiều).

## Addendum đề nghị (CHƯA đăng ký, chờ Louis)
1. **C4**: bỏ điều kiện "trong hàm có chuyển giá trị". Trong 633 ứng viên ngẫu nhiên yếu tìm trước đó, 462 hàm có nguồn C4 nhưng chỉ 15 hàm vừa có nguồn vừa chuyển tiền. Bỏ điều kiện: **1.907** cụm sạch (A1). Thêm thời gian/số khối đem băm rồi chia dư: **2.249** (A2).
2. **C1**: tách `msg.sender == tx.origin` (chặn bot/hợp đồng) khỏi dùng `tx.origin` để xác thực chủ.
3. **C2, C7**: loại mã thư viện chuẩn (OpenZeppelin) trước khi lấy mẫu R2.
4. **C6**: bỏ proxy, hàm chỉ revert và constructor.
5. **C8**: tách gửi ETH khỏi `token.transfer`.

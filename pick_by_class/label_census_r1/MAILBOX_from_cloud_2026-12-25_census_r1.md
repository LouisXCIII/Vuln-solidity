# MAILBOX → local, 2026-12-25: kết quả census R1 (đếm, không mở)

Trả lời `MAILBOX_to_cloud_2026-12-25_census_r1.md`. Số là **ứng viên theo regex, không phải lỗi thật**. Không đọc, không chấm, không train.

| id | Ứng viên | File | Hàm | Họ | **Cụm sạch** | <0.5 / 0.5–0.7 / ≥0.8 / không rõ | ≥300 |
|---|---|---|---|---|---|---|---|
| C1 | TxOriginAuth | 26.485 | 27.940 | 5.516 | **3.300** | 201 / 432 / 2.635 / 32 | có |
| C2 | DelegatecallUntrusted | 58.095 | 21.918 | 1.157 | **710** | 65 / 265 / 373 / 7 | có |
| C3 | UnprotectedSelfdestruct | 4.147 | 2.974 | 973 | **743** | 321 / 204 / 167 / 51 | có |
| C4 | BadRandomness | 256 | 270 | 221 | **166** | 70 / 40 / 44 / 12 | **không** |
| C5 | UninitStoragePtr (cận trên, cần AST) | 343 | 674 | 401 | **297** | 297 / 0 / 0 / 0 | **không** |
| C6 | LockedEther (cận trên, cần AST) | 25.273 | 41.960 | 8.104 | **5.816** | 427 / 1.232 / 4.028 / 129 | có |
| C7 | SigReplay | 8.532 | 9.215 | 1.415 | **874** | 161 / 244 / 440 / 29 | có |
| C8 | ArbitrarySend | 95.276 | 42.798 | 8.225 | **5.754** | 1.129 / 1.879 / 2.585 / 161 | có |

## Phạm vi
- Ethereum: 156.434 / 157.028 file (594 tải hỏng); thư mục 00–9f, trừ 9 thư mục để dành và file đã mở.
- DISL: 245.023 file, sau khi bỏ địa chỉ trùng Ethereum và địa chỉ thuộc tập giữ lại.
- BSC: **0 file**. Cả 91.097 file của manifest PREREG_final nằm trong c0–ff, nên theo embargo.

## Screen
- Đã chạy: CGT holdout (địa chỉ + hash nguồn), sự cố giữ lại của PR 22, nạn nhân 2025–26 (397 địa chỉ từ DeFiHackLabs, có thể thiếu).
- **CHƯA chạy, không phải bằng 0**: val v2.3, eval-gold carves, sealed. Dữ liệu chỉ có ở local.
- `screen_keys.jsonl.gz` có hash hàm, hash trừu tượng, mã cụm và tối đa 3 địa chỉ cho mỗi hàm, không có mã nguồn. Hash tính bằng `one()`/`scan()` trong `code/census.py`; chạy hàm này trên file local để có hash cùng kiểu.
- Union-gate ở đây là cách hiểu của cloud (cùng hash trừu tượng hoặc 4-gram Jaccard ≥ 0,5, nối đơn). So với code dosgas_count_v1 trước khi cộng số.

## Addendum đề nghị (CHƯA đăng ký)
1. **C4**: bỏ điều kiện "trong hàm có chuyển giá trị". Trong 633 ứng viên ngẫu nhiên yếu tìm trước đó, 462 hàm có nguồn C4 nhưng chỉ 15 hàm vừa có nguồn vừa chuyển tiền; số ngẫu nhiên thường nằm ở hàm phụ. Bỏ điều kiện: **1.928** cụm sạch (A1). Thêm thời gian/số khối đem băm rồi chia dư: **2.274** (A2). Xem `addendum_C4_proposed.json`.
2. **C1**: cần tách `tx.origin` dùng để chặn bot/hợp đồng (`msg.sender == tx.origin`) khỏi dùng để xác thực chủ. Pattern hiện gộp cả hai.
3. **C2, C7**: loại mã thư viện chuẩn (OpenZeppelin) trước khi lấy mẫu R2.
4. **C6**: bỏ proxy, hàm chỉ revert và constructor; hiện đều bị tính.
5. **C8**: tách gửi ETH khỏi `token.transfer`; hiện gộp chung.

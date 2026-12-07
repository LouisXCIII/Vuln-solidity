# Gửi các agent: bộ dữ liệu theo loại lỗi, bản cố định release_v1 (2026-12-07)

Thư mục này là **bản đóng băng, không bị ghi đè**. Thư mục `pick_by_class/out/` thì bị ghi đè mỗi lần chạy lại. Kiểm md5 trong `MANIFEST.json` trước khi dùng.

## ⚠ CẢNH BÁO (00:30, sau phiên formal `pick_by_class/formal_check_v1/`)
1. **143 dòng PHẢI loại**: `formal_check_v1/trainset_MUST_EXCLUDE_v1.tsv`. Đây là các dòng trùng sealed_test_v2, pairs_v3 sealed/val/test, dhl_sealed_2025 hoặc gate98_t2. Không bao giờ được train trên chúng.
2. **1.313 dòng trùng benchmark chấm**: `release_v1_2026-12-07/HOLD_reserved_overlap_v1.tsv`. Hàm của chúng trùng hash (exact hoặc abstract) với benchmark dành cho chấm điểm: independent_slices, salzano2025, handlabel_slices, scrubd, smartbugs_curated, indep86 hoặc sealed_test_v1.
   - 1.248 dòng trong số này đến từ CGT. Nhiều contract trên Etherscan nằm ở cả CGT lẫn các benchmark đó.
   - **Người dùng đã quyết định (00:35): chọn cách (B).** GIỮ 1.313 dòng này trong train. Khi chấm trên benchmark nào trong số independent_slices, salzano2025, handlabel_slices, scrubd, smartbugs_curated, indep86, sealed_test_v1, thì **loại khỏi benchmark đó các hàm trùng hash (exact hoặc abstract) với dòng train**, và báo cáo là "benchmark đã khử trùng với train v1".
   - Phiên formal tạo danh sách hàm cần loại cho từng benchmark từ `hashes_v1.tsv` cùng cột `reserved_sets_hit` của file HOLD, rồi ghi số hàm đã loại vào báo cáo.
   - Run nào **không** khử trùng phía test thì không được chấm trên các benchmark đó.

| Lớp | Dương hiện có | − MUST | − HOLD | Dương còn lại nếu loại cả hai | Âm còn lại |
|---|---|---|---|---|---|
| IntegerOU | 378 | 0 | 302 | 76 | 21 |
| Timestamp | 291 | 0 | 283 | 8 | 6 |
| TOD | 273 | 18 | 7 | 248 | 26 |
| UnusedReturn | 196 | 0 | 120 | 76 | 32 |
| DoS | 175 | 7 | 28 | 140 | 60 |
| AccessControl | 121 | 17 | 17 | 87 | 21 |
| Reentrancy | 60 | 1 | 10 | 49 | 12 |
| DoSGas | 18 | 0 | 14 | 4 | 3 |
| CallToUnknown | 10 | 0 | 7 | 3 | 11 |

Bảng trên chỉ để tham khảo: nó cho biết số mẫu còn lại nếu chọn cách (A), tức loại khỏi train. Người dùng đã chọn (B), nên bộ train giữ nguyên, chỉ trừ 143 dòng MUST. Sau khi trừ MUST, số mẫu dương còn: TOD 255, AccessControl 104, DoS 168, Reentrancy 59; các lớp khác không đổi.

**Dùng để train:** `trainset_v1.jsonl.gz`, gồm 5.122 dòng cấp hàm.

| Lớp | Dương | Âm cặp sửa | Âm do người kiểm xác nhận | Train được? |
|---|---|---|---|---|
| IntegerOU | 378 | 21 | 54 | có |
| Timestamp | 291 | 0 | 269 | có |
| TOD | 273 | 26 | 0 | có (73% là nhãn yếu) |
| UnusedReturn (+UncheckedCall) | 196 | 32 | 47 | có |
| DoS | 175 | 58 | 68 | có |
| AccessControl | 121 | 19 | 11 | có |
| Reentrancy | 60 | 12 | 5 | có |
| DoSGas | 18 | 3 | 70 | **không**: dùng anchor |
| CallToUnknown | 10 | 11 | 0 | **không**: dùng anchor |

Ngoài ra có 2.179 dòng `hardneg_otherlogic` (cls = OtherLogic): lỗi logic ngoài CL10, dùng làm âm cho mọi đầu ra CL10.

**Cách dùng đúng:**
- Đầu vào là trường `code` (hàm) và `callee_code` (hàm được gọi trong cùng file), đi qua đúng pipeline của project: làm sạch → solc AST → anchor → PDG liên hàm → slicer → tokenizer vocab_v10. Không dùng LLM để gán nhãn hay phát hiện lỗi.
- Nhãn và trọng số dùng `label`, `weight` và `role` (`pos`, `neg_after_fix`, `neg_verified`, `hardneg_otherlogic`).
- **Chia train/val theo `group`**, không chia theo dòng.
- Báo kết quả tách riêng theo `ge08` (pragma ≥ 0.8 hoặc cũ hơn). Lý do: dương IntegerOU chỉ 4% là code mới, âm là 28%, nên mô hình có thể học lối tắt theo thời kỳ code.

**Cấm:**
- Không đem `picks_v1_gated3.jsonl.gz` có `status = check/gate_fail` vào train. Mẫu `check` chờ phiên formal đối chiếu `hashes_v1.tsv` với val/test/sealed và SmartBugs-curated.
- Không dùng DAppSCAN làm mẫu dương.
- Không train trên SCRUBD, Salzano 2025, SmartBugs-curated, `handlabel_slices*`, `independent_test`, `sealed_test*`, DeFiHackLabs từ 2025 trở đi.
- Không sửa `role_infer.py` (f823196e) hay `tokenizer_v10.py` (50614600).

**Chưa có:** người kiểm tay 60 mẫu/lớp. Độ chính xác ≥ 95% chưa được chứng minh, nên số đo trên bộ này phải ghi rõ là "nhãn T2/T3 chưa kiểm tay".

Chi tiết: `pick_by_class/HANDOFF.md` và `pick_by_class/PLAN_DATASET.md` (mục 1–11).

# pick_by_class: nhặt mẫu theo từng loại lỗi từ mọi bộ dữ liệu trên máy (bước 1: kiểm kê, 2026-12-06)

Mục tiêu (theo yêu cầu người dùng): không dùng nguyên một bộ nào. Với mỗi loại lỗi, nhặt từ tất cả các bộ những mẫu đúng loại đó và có nhãn đáng tin, quy về một hệ nhãn (10 lớp CL10), bỏ trùng, gom thành bộ dữ liệu cho từng loại.

**Không nhặt (giữ cho chấm điểm):** val/test/sealed của pairs_v3, SCRUBD, Salzano 2025 và SmartBugs-curated (chuẩn chấm theo `external_benchmarks/HANDLABEL_TESTSET.txt`), `handlabel_slices*`, `independent_test`, `sealed_test*`, `sealed_dhl2025` (DHL từ 2025). Các bộ cấy lỗi nhân tạo cũng không nhặt: SolidiFI, HuangGai, injected12, mẫu D228.

**Gán lớp:** finding của các cuộc thi audit đi qua đúng bộ luật tiêu đề của project (`_runs/taxonomy_v2/rules_v2.py` + V2MAP + TIGHT, chép từ `expanded_gold_build.map_classes`), nên khớp với `contest_gold_pool`. SWC → CL10: 101 IntegerOU, 104 UncheckedCall, 107 Reentrancy, 114 TOD, 116/120 Timestamp, 113 DoS, 128 DoSGas, 105/106/115 AccessControl, 112 CallToUnknown. DHL: theo từ khoá trong tiêu đề vụ hack.

## Số mẫu dương theo loại (chưa bỏ trùng giữa các nguồn)
| Loại | Cặp sửa (pairs_v3 train) | Vụ hack thật | CVE | Audit, họ train (an toàn) | CGT (người kiểm, cấp contract) | **Dùng được ngay** | Audit, họ khác (chờ phiên formal) |
|---|---|---|---|---|---|---|---|
| Reentrancy | 26 | 35 (DHL) | 1 | 99 | 258 | **419** | 224 |
| UncheckedCall | – | – | – | – | 301 | **301** | – |
| UnusedReturn | 31 | – | – | 98 | – | **129** | 268 |
| IntegerOU | 22 | – | 437 | 72 | 731 | **1.262** | 407 |
| Timestamp | – | – | 10 | 12 | 406 | **428** | 48 |
| TOD | 38 | 328 (erebus) | – | 201 | 474 | **1.041** | 530 |
| AccessControl | 26 | 8 (DHL) | 2 | 71 | 32 | **139** | 198 |
| CallToUnknown | 6 | 5 (DHL) | 1 | 7 | 26 | **45** | 23 |
| DoS | 80 | – | 1 | 182 | 324 | **587** | 584 |
| DoSGas | 8 | – | 1 | 86 | 18 | **113** | 233 |

Mẫu âm:
- **Bản sau sửa** của các cặp trên: 237. Đây là loại âm mạnh nhất, vì cùng code mà lỗi đã được vá.
- **CGT, người kiểm xác nhận không có lỗi:** Reentrancy 1.603, AccessControl 1.594, Timestamp 1.373, UncheckedCall 1.361, DoS 1.316, TOD 702, DoSGas 529, IntegerOU 322, CallToUnknown 6.
- **Hàm không bị nêu trong contest đã audit:** 7.311 (họ train) và 21.173 (chờ). Đây chỉ là âm yếu.

## Lưu ý trung thực
- Chưa bỏ trùng giữa các nguồn. pairs_v3 và audit dùng chung contest; CVE và CGT có thể chung contract; CVE có nhiều token clone (437 bản ghi IntegerOU chỉ có 416 cặp contract+hàm khác nhau). Số thật sẽ giảm sau bước 2.
- 1.312/1.549 cặp pairs_v3 train là lỗi logic, không thuộc 10 lớp. Phần lớn vụ hack DHL cũng vậy (thao túng giá, mất độ chính xác…).
- IntegerOU của CVE/CGT chủ yếu là code thời trước 0.8 (SafeMath). Với pragma ≥ 0.8 cần tách riêng.
- UncheckedCall chỉ có từ CGT, vì quy ước của project gom finding "unchecked return" của contest vào UnusedReturn.
- Chưa đếm: DAppSCAN (khoảng 600 dự án audit, nhãn SWC) và FORGE-Curated (306 file finding). Hai bộ này cần đọc khoảng 1.000 file nhãn.

## Bước tiếp
2. Lấy mã nguồn từng mẫu, bỏ trùng bằng hash sau chuẩn hoá (và gần trùng), gán nhóm dự án/clone.
3. Phiên formal đối chiếu cột "chờ" và danh sách hash với val/test/sealed.
4. Đếm thêm DAppSCAN và FORGE.
5. Ghi manifest cho từng loại, kèm mức tin cậy: FIX > EXPLOIT > CVE > AUDIT > CGT.

## Bước 3 (tối 06/12): bộ dựng dữ liệu cấp hàm. Xem `PLAN_DATASET.md`
- `build_pick_v1.py`: gom 8 nguồn, trích mã cấp hàm, gán lớp + tier, bỏ trùng exact + MinHash, giữ âm cặp, gom họ. Ra `out/picks_v1.jsonl.gz`, `out/stats_v1.json`, `out/hashes_v1.tsv`.
- `review_sample.py` / `review_score.py`: kiểm tay 60 mẫu/lớp, chấm độ chính xác kèm Wilson CI.
- `solodit_fetch.py` / `solodit_locate.py`: Solodit (cần API key miễn phí). Dữ liệu thô chỉ lưu trên máy, không phân phối lại.
- Chạy trên máy: `python3 -I pick_by_class/build_pick_v1.py && python3 -I pick_by_class/review_sample.py`

## Bước 4 (khuya 06/12): mở rộng bằng CGT + ASE'25. Xem `PLAN_DATASET.md` mục 10
- `build_pick_v1.py` có thêm 10 nguồn. CGT được khoanh về hàm bằng cơ chế của lớp; contract mà người kiểm xác nhận không có lỗi cho mẫu âm `neg_verified`. ASE'25 là benchmark access-control gồm DeFiHackLabs/CVE trước 2025 và Code4rena.
- Bảng số ở đầu file này là số ở **cấp contract, trước bỏ trùng**. Số cấp hàm thật nằm ở `out/trainset_v1_stats.json`.

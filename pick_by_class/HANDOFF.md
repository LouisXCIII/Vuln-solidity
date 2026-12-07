# HANDOFF: bộ dữ liệu nhặt theo từng loại lỗi (`pick_by_class/`), cập nhật 2026-12-06 23:58

Agent hoặc phiên mới: đọc file này trước, rồi đọc `PLAN_DATASET.md` (mục 1–11) để biết chi tiết. Mọi đường dẫn dưới đây tính từ `buildVocab/trainning/dataset/`.

**Nghiên cứu pipeline (anchor, PDG liên hàm, FDG/DFG, slicer, tokenizer), 2026-12-07:** `pick_by_class/research_pipeline_2026-12-07/HANDOFF_PIPELINE_RESEARCH.md`. Agent nào làm anchor, slicer hay tokenizer thì đọc file đó trước.

**Chạy thử một contract qua toàn mạch, kèm 4 lỗi slicer/PDG/role tìm ra (2026-12-07 00:40):** `pick_by_class/demo/README_AGENTS.md`.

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

## 1. Đây là gì
Bộ dữ liệu cấp hàm cho 10 loại lỗi (CL10). Người dùng yêu cầu: **không lấy nguyên một bộ nào**. Với mỗi loại lỗi, nhặt từ mọi bộ trên máy những mẫu đúng loại đó và có nhãn đáng tin, rồi bỏ trùng, gom họ dự án và gán mức tin cậy (tier). Đầu ra dùng để train **các mô hình của project** (BiLSTM, MHSA, Bilinear+FFT+RoPE, QAQᵀ GraphBilinear).

Mạch pipeline cố định, không đổi hướng: **sol → làm sạch → compiler (solc AST) → anchor (rule) → PDG liên hàm → slicer → tokenizer (vocab_v10) → train**. Không dùng LLM để phát hiện lỗi hay gán nhãn. Nhãn chỉ đến từ quy tắc cố định cộng với nhãn có sẵn do người kiểm.

## 2. Dữ liệu nằm ở đâu
**Bản cố định để các agent dùng:** `pick_by_class/release_v1_2026-12-07/` (không bị ghi đè; md5 trong `MANIFEST.json`; hướng dẫn trong `README_AGENTS.md`). Thư mục `out/` bên dưới là bản làm việc, bị ghi đè mỗi lần chạy.

| Đường dẫn | Nội dung |
|---|---|
| `pick_by_class/out/trainset_v1.jsonl.gz` | **Bộ train dùng được ngay** (5.122 dòng, lần chạy 23:58). Mỗi dòng có: `id, cls, role, label, weight, tier, source, family, group, cluster, pair, file, func, ls, le, ge08, ref, code, callee_code, gate_note`. `role` ∈ `pos`, `neg_after_fix` (bản sau khi sửa của một cặp), `neg_verified` (CGT: người kiểm xác nhận không có lỗi), `hardneg_otherlogic` (âm cho mọi đầu CL10). **Chia train/val bằng `group`** (họ dự án ∪ cụm gần trùng), không chia ngẫu nhiên theo dòng. |
| `pick_by_class/out/trainset_v1_stats.json` | Số theo lớp: pos, T1/T2/T3, âm, số họ, `ge08` của dương so với âm, có đủ để train không. |
| `pick_by_class/out/picks_v1.jsonl.gz` | Toàn bộ mẫu đã nhặt sau khi bỏ trùng, **chưa** qua cổng. Gồm cả `status` = `safe`/`check`. |
| `pick_by_class/out/picks_v1_gated3.jsonl.gz` | Như trên nhưng đã qua cổng bằng chứng v3. Có thêm `status = gate_fail` và `gate_note`. |
| `pick_by_class/out/hashes_v1.tsv` | Mỗi dòng: `id, exact_hash, abstract_hash, source, family`. **Phiên formal dùng file này** để đối chiếu với val/test/sealed và các benchmark giữ lại. |
| `pick_by_class/out/stats_v1.json`, `gate_v3_stats.json` | Bộ đếm của bước build và bước cổng: số mẫu bị loại, lý do, số theo nguồn. |
| `pick_by_class/out/review_v1..v3.md/.tsv` | Mẫu ngẫu nhiên để kiểm tay (60/lớp). Chấm điểm bằng `review_score.py` (Wilson CI). |
| `pick_by_class/PLAN_DATASET.md` | Mạch ý tưởng, tier, tiêu chí chấp nhận, kết quả từng bước, các quyết định đã chốt. |

Script, chạy theo thứ tự:
- `build_pick_v1.py`: gom 10 nguồn, khoanh mẫu về hàm, gán lớp và tier, bỏ trùng exact và MinHash, gom họ.
- `gate_v3.py`: cổng bằng chứng. Gọi lại `gate_v1/v2`; v3 xét thêm hàm được gọi trong cùng file.
- `make_trainset_v1.py`: chọn mẫu, đặt trọng số, gộp UncheckedCall vào UnusedReturn.
- Phụ trợ: `review_sample.py`, `review_score.py`, `solodit_fetch.py`, `solodit_locate.py` (cần API key Solodit, **không commit key, không phân phối lại dữ liệu thô**), `pick_inventory.py`.

## 3. Chạy lại (khoảng vài phút; máy không có numpy nên MinHash chạy bằng Python thuần, ra kết quả giống hệt bản numpy)
```
cd ~/Desktop/projectAI/buildVocab/trainning/dataset
python3 -I pick_by_class/build_pick_v1.py
python3 -I pick_by_class/gate_v3.py
python3 -I pick_by_class/make_trainset_v1.py pick_by_class/out/picks_v1_gated3.jsonl.gz
```
Mỗi lần chạy ghi đè `out/`. Nếu cần so sánh, chép `out/trainset_v1_stats.json` ra chỗ khác trước.

Lần chạy 23:58 đã gồm phần siết IntegerOU/Timestamp của CGT và phần khoanh finding audit theo dòng (PLAN mục 11). `out/` hiện là số mới nhất.

## 4. Số hiện có (lần chạy 23:58, đã siết)
| Lớp | Dương | Âm cặp sửa | Âm do người kiểm xác nhận | Số họ | Ghi chú |
|---|---|---|---|---|---|
| IntegerOU | 378 | 21 | 54 | 242 | 277 mẫu từ CGT (gần hết là Zeus), tất cả đều qua `IntegerOUStrict`; dương gần như toàn pragma < 0.8 |
| Timestamp | 291 | 0 | 269 | 187 | toàn T2 (CGT/CVE) |
| TOD | 273 | 26 | 0 | 167 | 199/273 là nhãn yếu (erebus-aux, FORGE) |
| UnusedReturn (+UncheckedCall) | 196 | 32 | 47 | 115 | |
| DoS | 175 | 58 | 68 | 78 | |
| AccessControl | 121 | 19 | 11 | 97 | 71 mẫu từ ASE'25 (hàm bị hack thật) |
| Reentrancy | 60 | 12 | 5 | 36 | chưa đạt 40 họ |
| DoSGas | 18 | 3 | 70 | 14 | **quá ít, không train**: dựa vào anchor |
| CallToUnknown | 10 | 11 | 0 | 10 | **quá ít, không train**: dựa vào anchor |

Hard negative `OtherLogic`: 2.179. Tổng: 5.122 dòng. Mẫu `check` đang chờ: 4.620. Mẫu `gate_fail`: 748.

So với trước khi mở rộng (3.771 dòng): IntegerOU 101 → 378, Timestamp 8 → 291, UnusedReturn 73 → 196, AccessControl 41 → 121, DoS 140 → 175, Reentrancy 52 → 60, DoSGas 4 → 18, CallToUnknown 4 → 10.

## 5. Luật bắt buộc (đừng phá)
- **Không đọc hoặc train trên:** val/test/sealed của pairs_v3 (lọc ngay trên dòng thô, trước khi parse JSON), SCRUBD, Salzano 2025, SmartBugs-curated, `handlabel_slices*`, `independent_test`, `sealed_test*`, DeFiHackLabs từ 2025 trở đi. Cũng không dùng bộ cấy lỗi nhân tạo: SolidiFI, HuangGai, injected12.
- **Chỉ mẫu `status = safe` được vào bộ train.** `check` là mẫu từ contest ngoài họ train, hoặc contract CGT có thể là bản sao của SmartBugs-curated (SWC-registry, not-so-smart-contracts, trùng tên). Chỉ phiên formal mới được duyệt `check`, bằng cách đối chiếu `hashes_v1.tsv`. Mẫu `safe` cũng phải qua bước đối chiếu này trước khi công bố kết quả.
- **DAppSCAN bị loại khỏi mẫu dương.** Kiểm thử cho thấy Reentrancy đúng 0/8, và SWC-104/128/105 bị gán sai rất nhiều.
- Trọng số: T1 1,0; T2 0,8 (gồm cả T2-CGT); T3 và erebus-aux 0,4; âm 1,0; `OtherLogic` 0,5. Một lớp cần ít nhất 40 mẫu dương mới được train (`MIN_POS`).
- Giữ nguyên từng byte của `role_infer.py` (f823196e) và `tokenizer_v10.py` (50614600), vì đã được ghim trong PREREG_V10. Bản v10.1 nằm ở file riêng. Xem `NOTE_FOR_SESSIONS_vocab_v10_2026-12-06.md` và `vocab_v10/README_v10.md`.
- Không sửa file của phiên khác, GĐ4/PREREG, test/sealed hay hàng đợi GPU. File mới chỉ ghi vào `pick_by_class/` hoặc `vocab_v10/`, không ghi ra thư mục gốc `dataset/`. Tải model hay cài tool phải được người dùng đồng ý.

## 6. Nguồn và cách khoanh về hàm (tóm tắt; chi tiết ở PLAN mục 3, 5, 10, 11)
1. pairs_v3 train: T1-FIX. Bản trước khi sửa là dương, bản sau khi sửa là âm cặp.
2. Sherlock/C4: T2-AUDIT. Lớp lấy theo luật tiêu đề `rules_v2` + V2MAP + TIGHT. Finding không ghi tên hàm thì lấy hàm chứa dòng được trích.
3. DAppSCAN: chỉ giữ để tham khảo.
4. FORGE: T3.
5. CVE: T2-CVE.
6. erebus TOD: T1 cho phần lõi, aux cho phần còn lại.
7. DeFiHackLabs trước 2025: T1-EXPLOIT.
8. Solodit: chưa chạy, cần API key.
9. **CGT** (`external_benchmarks/cgt`): nhãn contract do người kiểm, khoanh về 1–3 hàm có cơ chế của lớp, tier T2-CGT. Contract được xác nhận không có lỗi cho `neg_verified`.
10. **ASE'25** (`external_benchmarks/accesscontrol_ase25`): AccessControl từ DeFiHackLabs/CVE (2017–2024) và Code4rena.

Bỏ trùng: exact hash trên token đã xoá comment, cộng MinHash 5-gram trừu tượng với Jaccard 0,8. `group` = họ ∪ cụm gần trùng.

## 7. Rủi ro đã biết
- **Lối tắt theo thời kỳ code.** IntegerOU: dương chỉ 3,8% có pragma ≥ 0.8, âm là 27%. DoS thì lệch theo chiều ngược lại. Khi đánh giá phải tách theo pragma. Cách giảm: thêm âm cùng thời kỳ, như hàm dùng SafeMath trong contract CGT được xác nhận không tràn số.
- TOD chủ yếu là nhãn yếu. Reentrancy mới có 36 họ (cần ít nhất 40).
- **Chưa có người kiểm tay đủ 60 mẫu/lớp**, mới có kiểm thử của phiên Claude. Tiêu chí "precision ≥ 95%" vẫn chưa được chứng minh.
- DoSGas và CallToUnknown: trên máy hết nguồn có nhãn do người kiểm.

## 8. Việc tiếp theo, đúng thứ tự
1. Phiên formal: đối chiếu `hashes_v1.tsv` với val/test/sealed và SmartBugs-curated, rồi duyệt 4.620 mẫu `check`. Phần này sẽ thêm nhiều nhất cho DoS, TOD, AccessControl, UnusedReturn.
2. Người kiểm tay `review_sample.py` (60/lớp), chấm bằng `review_score.py`.
3. DoSGas và CallToUnknown: Solodit (cần key) và ca kiểm chứng bằng Foundry.
4. Thêm âm cùng thời kỳ cho IntegerOU, rồi đưa bộ train qua slicer + tokenizer v10.

## 9. Quyền file trên máy
- Ứng dụng Claude ghi file bằng user `lvnhuong` (uid 1000), quyền 600. Người dùng `deployer` chạy terminal.
- `pick_by_class/` và `vocab_v10/` đã có ACL (`u:lvnhuong:rwX`, `u:deployer:rwX` kèm default). Root có cron chạy mỗi phút `setfacl -R -m m::rwX` trên hai thư mục này.
- Gặp "Permission denied" thì chờ một phút rồi chạy lại. **Không chmod 777.**
- Ứng dụng Claude không đọc hay ghi được file ở thư mục gốc `dataset/`.

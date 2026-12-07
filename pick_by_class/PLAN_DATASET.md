# Bộ dữ liệu theo từng loại lỗi: mạch ý tưởng, kết quả đã có, kế hoạch (cập nhật tối 2026-12-06)

File này để mọi phiên (và người dùng) nắm cùng một bức tranh và không phải làm lại. Mọi số liệu đều có file nguồn đi kèm.

## 1. Mạch ý tưởng (giữ nguyên, không đổi hướng)

**sol → làm sạch → compiler (solc AST) → anchor (rule analyzer) → PDG liên hàm → slicer → tokenizer (vocab v10) → train các mô hình của project** (BiLSTM, MHSA, Bilinear+FFT+RoPE, QAQᵀ GraphBilinear).

- Không dùng LLM làm detector, cũng không dùng LLM để gắn nhãn huấn luyện.
- Mỗi mẫu dữ liệu là **một hàm** trong một file `.sol` thật, mang ba thông tin: loại lỗi (10 lớp CL10 cộng lớp `OtherLogic`), nhãn dương/âm, và mức bằng chứng (tier). Pipeline chạy anchor, PDG và slicer trên file gốc, nên dữ liệu phải giữ đường dẫn, commit và dòng.
- Anchor có hai vai:
  - (A) tìm ứng viên, cần độ phủ cao;
  - (B) gắn nhãn hẹp, chỉ cho các lớp có điều kiện chính xác.
- Rule DoS/DoSGas/TOD/AccessControl **không** dùng làm nhãn.

## 2. Kết quả đã đo

| Việc | Kết quả | File |
|---|---|---|
| Chấm val đúng cách (3 trạng thái: chỉ tính ô có nhãn) | Cùng checkpoint: macro-F1 0,463 theo cách cũ, 0,822 theo cách đúng | `metrics_3state.py`, `u1/val_v11dv_metrics3state_20261206.json` |
| Độ chính xác của nhãn rule/yếu (cận dưới, so với nhãn người) | DoS 0,04 · DoSGas 0,07 · IntegerOU 0,11 · AccessControl 0,19 · Timestamp 0,36 · Reentrancy 0,65 · UncheckedCall 0,71 | `u1/Q1_source_precision.json` |
| Đường tắt | Quy tắc "bản ngắn hơn là bản lỗi" đúng 0,73–0,76; túi token đoán đúng family 91% → bắt buộc chia theo family | báo cáo trước |
| Vocab | v10 = 646 token + 3.970 token chờ = 4.616 id, thêm kênh role (14) và nameclass (15). Probe so với v9: trung bình +0,035 (ALL) / +0,047 (cặp khó) qua 16 cách đo. Tên thô (kiểu v7) kém hơn ở cặp khó trong 16/16 cách đo. Keep-names ngang D | `vocab_v10/README_v10.md` mục 9–11, `verify_vocab_2026-12-06.json` |
| PREREG_V10 (phiên formal) | Ghim `role_infer.py` f823196e / `tokenizer_v10.py` 50614600. Bản role v10.1 nằm trong file riêng | `u1/PREREG_V10.md`, README_v10 mục 11 |
| Mục tiêu "98+" | Không đạt trung thực trên cả 10 lớp. Mục tiêu trung thực: **độ chính xác ≥ 98–99% ở một độ phủ ghi rõ, theo từng lớp, có cận tin cậy** | – |
| Kiểm kê theo loại (bước 1) | Số mẫu dương "dùng được ngay": Reentrancy 419 · UncheckedCall 301 · UnusedReturn 129 · IntegerOU 1.262 · Timestamp 428 · TOD 1.041 · AccessControl 139 · CallToUnknown 45 · DoS 587 · DoSGas 113 (chưa bỏ trùng) | `pick_by_class/README.md`, `pick_inventory.json` |
| Vì sao các lớp lệch nhau | 11.902/14.353 finding contest là lỗi logic ngoài 10 lớp; 432/596 vụ DHL trước 2025 là logic/giá/flash loan; code cũ (CVE, CGT) toàn IntegerOU/Timestamp | – |
| Nghiên cứu sâu (bước 2) | Nguồn bổ sung cho lớp yếu: Solodit (tag riêng từng lớp), DAppSCAN, FORGE, DHL < 2025, Immunefi, ACFIX/TRACE. Đặt tiêu chí "gần hoàn hảo" đo được (mục 4). Timestamp kiểu SWC-116 gần như không còn trên ≥ 0.8; sàn thực tế của CallToUnknown khoảng 120–200 mẫu | báo cáo nghiên cứu trong chat |

**Không bao giờ dùng để train** (giữ cho chấm điểm): val/test/sealed của pairs_v3, SCRUBD, Salzano 2025 và SmartBugs-curated (chuẩn chấm theo `HANDLABEL_TESTSET.txt`), `handlabel_slices*`, `independent_test`, `sealed_test*`, DeFiHackLabs từ 2025. Các bộ cấy lỗi nhân tạo (SolidiFI, HuangGai, injected12) cũng không dùng làm nguồn dương.

## 3. Tầng bằng chứng (tier) của một mẫu dương

| Tier | Nghĩa | Nguồn |
|---|---|---|
| T1-FIX | Hàm trước khi sửa trong một cặp sửa thật; hàm sau khi sửa là âm cặp | pairs_v3 train |
| T1-EXPLOIT | Hàm bị dùng trong vụ khai thác thật | DeFiHackLabs < 2025 (PoC), erebus (front-run thật) |
| T2-CVE | Claim CVE đã được định vị tới hàm | CVE Smart Contracts (di Angelo & Salzer) |
| T2-AUDIT | Finding H/M đã được phân xử, định vị tới hàm | Sherlock/Code4rena, Solodit (lớp lấy từ luật tiêu đề) |
| T2-DAPPSCAN | Weakness theo SWC do tác giả DAppSCAN gán từ báo cáo audit | DAppSCAN |
| T3-FORGE / T3-TAG | Finding trích bằng LLM (FORGE), hoặc lớp chỉ suy từ tag Solodit | FORGE-Curated, Solodit |

Lớp `OtherLogic` gồm các finding nằm ngoài 10 lớp. Nó là **âm cứng** cho mọi đầu ra CL10.

## 4. Tiêu chí chấp nhận cho mỗi lớp ("gần hoàn hảo" phải đo được)

1. Độ chính xác nhãn dương ≥ 95%, đo bằng kiểm tay ≥ 60 mẫu ngẫu nhiên, với cận dưới Wilson 95% ≥ 88% (`review_sample.py` → `review_score.py`).
2. T3 chiếm ≤ 25% số dương. Nhãn từ LLM hoặc chỉ từ công cụ không được là dương trong train.
3. 0 bản gần trùng (Jaccard ≥ 0,8 trên token đã trừu tượng hoá) giữa train và val/test, và với các bộ đang giữ. Phiên formal đối chiếu bằng `hashes_v1.tsv`.
4. ≥ 40 họ dự án mỗi lớp; không họ nào chiếm > 10% số dương.
5. ≥ 70% số dương có pragma ≥ 0.8 (trừ IntegerOU).
6. ≥ 50% số dương có âm cặp (bản sau sửa).
7. Mỗi mẫu ghi đủ nguồn, ref, commit/dòng, tier và trạng thái.

## 5. Bước 3 đã làm (tối 06/12): bộ dựng dữ liệu

- `build_pick_v1.py` gom 8 nguồn: pairs_v3 train, finding Sherlock/C4, DAppSCAN, FORGE, CVE, erebus, DHL < 2025, Solodit (nếu đã tải).
  - Trích mã cấp hàm, gán lớp bằng luật cố định (luật tiêu đề của project, SWC, từ khoá tiêu đề vụ hack). Không dùng LLM.
  - Bỏ trùng exact, rồi MinHash (5-gram trên token trừu tượng, ngưỡng Jaccard 0,8), giữ mẫu có tier mạnh nhất.
  - Giữ âm cặp của cặp sửa: đây là cặp tối thiểu, gần giống bản trước sửa là đúng thiết kế.
  - Gom nhóm chia tập theo họ dự án ∪ cụm gần trùng.
  - Xuất `out/picks_v1.jsonl.gz`, `out/stats_v1.json`, `out/hashes_v1.tsv`.
- `review_sample.py` / `review_score.py`: lấy mẫu kiểm tay 60 mẫu/lớp (chia đều theo tier), chấm độ chính xác kèm Wilson CI.
- `solodit_fetch.py` / `solodit_locate.py`: tải Solodit H/M (cần API key miễn phí) rồi định vị tới hàm qua link GitHub có số dòng.
- **Chạy thử trên tập con trong sandbox: OK.** Phát hiện chất lượng ngay khi chạy thử:
  - DAppSCAN gắn `TransferHelper.safeTransfer` là SWC-104 (UncheckedCall), trong khi hàm này có `require(success && ...)`. Đây là nhãn sai.
  - erebus gắn `getReserves` (hàm view) vào TOD. Đã loại hàm view/pure khỏi mẫu dương của các lớp thay đổi trạng thái; IntegerOU được giữ vì hàm toán học `pure` (unsafe cast) là vị trí lỗi thật.
  - FORGE định vị hàm qua tên trong backtick nên có thể chọn nhầm hàm; vì vậy xếp tier T3.

  → **Bước kiểm tay 60 mẫu/lớp là bắt buộc trước khi gọi bộ dữ liệu là "gần hoàn hảo".**

## 6. Việc tiếp theo, đúng thứ tự

1. Chạy trên máy, từ `buildVocab/trainning/dataset`:
   ```
   python3 -I pick_by_class/build_pick_v1.py
   python3 -I pick_by_class/review_sample.py
   ```
2. Kiểm tay `out/review_v1.md` (60 mẫu/lớp): ghi OK/WRONG/UNSURE vào `out/review_v1.tsv`, rồi chạy `review_score.py`. Nguồn hoặc tier nào dưới ngưỡng thì siết luật hoặc bỏ.
3. Phiên formal đối chiếu `hashes_v1.tsv` và các mẫu có `status=check` với val/test/sealed và các bộ đang giữ.
4. (Cần API key) Chạy Solodit để bổ sung lớp yếu: `export SOLODIT_API_KEY=...`, sau đó `solodit_fetch.py`, `solodit_locate.py`, rồi chạy lại `build_pick_v1.py`.
5. Xác minh động bằng template Foundry/Echidna cho CallToUnknown, AccessControl, DoSGas, UnusedReturn (bước sau, chạy trên máy).
6. Đưa vào pipeline: anchor/slicer trên file gốc → units → train một đầu ra riêng cho mỗi lớp (per-class head) → chấm độ chính xác @ độ phủ theo lớp trên test/sealed, mỗi tập chỉ chấm một lần, theo PREREG mới.

## 7. Kết quả chạy thật trên máy + cổng bằng chứng + kiểm thử (tối 06/12, 23:00)

Chạy `build_pick_v1.py` trên máy được 16.077 mẫu thô. Sau bỏ trùng còn 10.033 mẫu: 6.044 mẫu trùng y hệt và 571 mẫu gần trùng bị loại. Riêng CVE từ 437 bản ghi chỉ còn 90 mẫu dương, vì phần lớn là token clone.

**Cổng bằng chứng** (`gate_v1.py`, `gate_v2.py`) là luật cố định, không dùng LLM. Mẫu dương chỉ được giữ khi thân hàm có đúng cơ chế mà loại lỗi đó đòi hỏi; cổng chỉ loại hoặc chuyển loại, không bao giờ tạo mẫu dương mới. v2 thêm các điều kiện sau:
- Finding nêu tên hàm thì phải khớp với hàm đã định vị.
- CallToUnknown: lời gọi phải có đích hoặc dữ liệu do người gọi truyền vào.
- DoSGas: loại hàm có quyền đặc biệt và vòng lặp có giới hạn do người gọi tự truyền vào.
- AccessControl: loại hàm đã có kiểm quyền, trừ khi claim nói chính kiểm quyền đó sai.
- tx.origin: phải được dùng để cấp quyền.

| Loại | Dương "an toàn" v1 | Sau cổng v2 | Chờ phiên formal |
|---|---|---|---|
| Reentrancy | 171 | 144 | 37 |
| UncheckedCall | 87 | **1** | 0 |
| UnusedReturn | 88 | 114 (nhận thêm SWC-104 được chuyển sang) | 94 |
| IntegerOU | 299 | 217 | 37 |
| Timestamp | 60 | 57 | 3 |
| TOD | 373 | 338 | 229 |
| AccessControl | 104 | 65 | 53 |
| CallToUnknown | 29 | **5** | 1 |
| DoS | 221 | 169 | 293 |
| DoSGas | 72 | **27** | 8 |

**Kiểm thử đọc tay (phiên Claude đọc, không phải người; chỉ để đánh giá dữ liệu, không tạo nhãn):**
- Mẫu qua cổng v1:
  - CallToUnknown: 4/10 hợp lý;
  - DoSGas: 2/12 hợp lý (3 không chắc);
  - AccessControl: 3/10 hợp lý (3 không chắc).
- Mẫu qua cổng v2:
  - DoSGas: khoảng 2–4/8 hợp lý, vẫn thấp.
- Lỗi điển hình:
  - DAppSCAN gắn SWC-128 cho vòng lặp thông thường, kể cả mảng do owner hoặc người gọi truyền vào. Đây là ghi chú "informational" của auditor, không phải lỗi.
  - DAppSCAN gắn SWC-105/106 cho hàm đã có `onlyOwner`.
  - SWC-104 của DAppSCAN thực chất là ERC20 `transfer` bỏ qua giá trị trả về, nên đã chuyển sang UnusedReturn.
  - Luật tiêu đề "arbitrary" bắt nhầm các tiêu đề kiểu "Arbitrary user can burn".
  - Finding nói về hàm A nhưng bị định vị sang hàm B.
- Khả năng thật: Reentrancy và TOD có nguồn mạnh (vụ hack, erebus, cặp sửa). CallToUnknown, UncheckedCall và DoSGas chủ yếu dựa vào DAppSCAN, nên chất lượng thấp.

**Kết luận trung thực:** với nguồn trên máy, **CallToUnknown (5), UncheckedCall (1) và DoSGas (27) chưa thể thành bộ "gần hoàn hảo"**. AccessControl (65) và Timestamp (57) đủ dùng để thử nhưng chưa đạt tiêu chí. Đề xuất (khớp báo cáo nghiên cứu):
1. Gộp UncheckedCall vào UnusedReturn thành "UncheckedReturn".
2. Coi DAppSCAN là T3 cho AccessControl, DoSGas, UncheckedCall và CallToUnknown.
3. Cổng v3 nhìn thêm hàm được gọi trong cùng file, để cứu các mẫu liên hàm: 39 Reentrancy và 40 DoSGas trượt vì "không có call/loop trong thân hàm".
4. Solodit chỉ lấy H/M, khi trang hoạt động lại.
5. Phiên formal xử lý các mẫu "chờ".
6. Dùng template Foundry xác minh CallToUnknown, DoSGas và AccessControl.
7. Người kiểm `out/review_v2.md` (450 mẫu) rồi chạy `review_score.py out/review_v2.tsv`.

## 8. Cổng v3: xét cả hàm được gọi trong cùng file (23:20)
- `build_pick_v1.py` nay lưu thêm `callee_code` cho mỗi mẫu: mã của các hàm và modifier trong cùng file mà hàm đó gọi, đi sâu 2 tầng, tối đa 6 hàm.
- `gate_v3.py` = v2, cộng thêm một điều: các kiểm tra **cơ chế** được phép thoả trong hàm con. Cơ chế gồm lời gọi ngoài, vòng lặp, low-level call không kiểm kết quả, bỏ qua giá trị trả về, dùng thời gian block, và `unchecked`/ép kiểu xuống.
- Các kiểm tra ở **hàm vào** vẫn giữ nguyên: hàm có quyền đặc biệt, kiểm quyền có sẵn, khớp tên hàm với claim, cách diễn đạt claim, hàm view/pure.
- Mẫu được cứu ghi `gate_note='via callee'`.
- Với CallToUnknown qua hàm con: hàm vào phải truyền tham số của nó (hoặc `msg.data`) vào lời gọi tới hàm con, và hàm con phải gọi `call`/`delegatecall` trên tham số của chính nó.
- Chạy trên máy:
  1. `python3 -I pick_by_class/build_pick_v1.py`
  2. `python3 -I pick_by_class/gate_v3.py`
  3. `python3 -I pick_by_class/review_sample.py --picks pick_by_class/out/picks_v1_gated3.jsonl.gz` (ra `out/review_v3.md` và `review_v3.tsv`)
- Quyền file: ứng dụng Claude ghi bằng `lvnhuong` (uid 1000) với quyền 600. Người dùng đã đặt ACL cho `pick_by_class/` và `vocab_v10/`, cộng một cron của root chạy mỗi phút `setfacl -m m::rwX` để `deployer` đọc được. Không ghi file mới ra `dataset/` gốc.

## 9. Kết quả cổng v3 trên máy + kiểm thử lần 2 + bộ train v1 (23:25)

Cổng v3 cứu được thêm: Reentrancy 21, IntegerOU 13, UnusedReturn 9, DoSGas 4, Timestamp 1.

**Kiểm thử lần 2 (phiên Claude đọc, chỉ để đánh giá dữ liệu):**
- **Reentrancy từ DAppSCAN: 0/8 hợp lý.** Các hàm đã có `nonReentrant`, đã theo đúng checks-effects-interactions, hoặc không có lời gọi nào có thể gọi ngược lại.
- **Reentrancy từ vụ hack và cặp sửa: 5/6 hợp lý.**
- **erebus "aux":** là các hàm thường thấy trong vết front-run (`claim`, `swap`, `mint`…). Đúng là chúng bị front-run, nhưng quá chung chung, nên xếp vào nhãn yếu.

**Quyết định cho bộ train v1** (`make_trainset_v1.py`):
- Loại DAppSCAN khỏi mẫu dương.
- Chưa dùng mẫu "check" (chờ phiên formal).
- Gộp UncheckedCall vào UnusedReturn.
- Trọng số: T1 = 1,0; T2 = 0,8; T3 và erebus-aux = 0,4.
- Mẫu âm gồm bản sau sửa (trọng số 1,0) và `OtherLogic` (2.178 mẫu, trọng số 0,5).

| Lớp | Dương (T1 / T2 / T3-aux) | Âm cặp | Số họ | Tỉ lệ ≥ 0.8 | Kết luận |
|---|---|---|---|---|---|
| TOD | 273 (15 / 59 / 199) | 26 | 167 | 0,69 | train (phần lớn là nhãn yếu) |
| DoS | 140 (49 / 71 / 20) | 58 | 52 | 0,99 | train |
| IntegerOU | 101 (3 / 95 / 3) | 21 | 88 | 0,15 | train, nhưng gần như toàn code cũ (CVE) |
| UnusedReturn (+UncheckedCall) | 73 (26 / 41 / 6) | 32 | 29 | 0,95 | train |
| Reentrancy | 52 (33 / 14 / 5) | 12 | 29 | 0,83 | train |
| AccessControl | 41 (24 / 8 / 9) | 19 | 29 | 0,85 | train (vừa đủ) |
| Timestamp | 8 | 0 | 7 | 0 | **quá ít** |
| DoSGas | 4 | 3 | 3 | 1,0 | **quá ít** |
| CallToUnknown | 4 | 11 | 4 | 0,75 | **quá ít** |

**Kết luận:**
- Có thể train 6 đầu ra: TOD, DoS, IntegerOU, UnusedReturn, Reentrancy, AccessControl. Chưa đạt tiêu chí ≥ 40 họ ở Reentrancy, UnusedReturn và AccessControl; chưa có kiểm tay của người.
- Ba lớp Timestamp, DoSGas và CallToUnknown **chưa có dữ liệu đã xác minh đủ để học**. Khi chạy thật, phần này dựa vào anchor (rule) và ghi rõ trong báo cáo.
- Cách mở rộng ba lớp này:
  1. phiên formal xử lý 4.495 mẫu "check";
  2. lấy H/M từ Solodit;
  3. xác minh bằng Foundry.

## 10. Mở rộng dữ liệu: CGT và ASE'25 (06/12, khuya)

Người dùng yêu cầu **mở rộng**, không thu hẹp. Hai nguồn trên máy có nhãn do người kiểm nhưng chưa dùng ở mức hàm nay được đưa vào `build_pick_v1.py` (nguồn 9 và 10). Mạch pipeline giữ nguyên; chỉ thêm mẫu vào đầu vào của bước nhặt.

**Nguồn 9, CGT** (`external_benchmarks/cgt/consolidated.csv`, Consolidated Ground Truth của di Angelo & Salzer): nhãn cấp contract đã được người kiểm, có cả "có lỗi" và "không có lỗi".
- Bỏ SBcurated (test của project) và SolidiFI (cấy lỗi nhân tạo), kể cả file `fp_sol` của chúng xuất hiện dưới bộ khác.
- **Khoanh về hàm bằng cơ chế (quy tắc cố định, không dùng LLM):** chỉ giữ hàm thật (không lấy modifier hay constructor) có cơ chế của lớp đó.
  - UncheckedCall: `.call/.send/.delegatecall` đứng thành câu lệnh, kết quả không được kiểm tra.
  - DoSGas: vòng lặp có cận không phải tham số, hàm không có quyền riêng.
  - CallToUnknown: đích hoặc dữ liệu của call/delegatecall do người gọi truyền vào.
  - Timestamp (cả SWC-116 và 120, vì CGT gán "block info dependency" vào 120): `now/block.timestamp/block.number` trong điều kiện, hoặc giá trị block nằm trong đối số của hàm băm, phép `%` hay `blockhash`.
  - Reentrancy: `.call` có kèm giá trị, theo sau là lệnh ghi state.
  - DoS: lệnh trả tiền, nếu thất bại thì revert cả giao dịch, gửi tới địa chỉ người ngoài điều khiển được. Không tính `msg.sender`, owner/ví/treasury hay tham số.
  - IntegerOU: phép số học thô, không qua SafeMath.
  - AccessControl SWC-115: `tx.origin` dùng để so sánh quyền.
  - AccessControl SWC-105/106: `selfdestruct` hoặc trả tiền cho người ngoài mà hàm không có kiểm tra quyền.
- **Mẫu dương:** contract "có lỗi" mà 1–3 hàm khớp cơ chế. Nếu hơn 3 hàm khớp thì coi là mơ hồ và bỏ. Tier là `T2-CGT`, trọng số 0,8.
- **Mẫu âm `neg_verified`:** contract mà người kiểm xác nhận KHÔNG có lỗi đó, lấy tối đa 6 hàm có cùng cơ chế. Đây là âm cứng: có cơ chế nhưng an toàn. Trọng số 1,0.
- **Có thể là bản sao của test:** SmartBugs-curated được dựng từ ví dụ SWC-registry và not-so-smart-contracts. Vì vậy mọi dòng của hai bộ đó, cùng mọi contract trùng tên với một contract SBcurated, được để ở trạng thái `check`, chờ phiên formal đối chiếu hash.
- Họ (family): `cgt:<tên contract>`. Tên quá chung (token, erc20…) thì dùng mã file.

**Nguồn 10, ASE'25 access-control** (`accesscontrol_ase25/repo/datasets/datasets.xlsx`, đọc bằng thư viện chuẩn vì máy không có openpyxl):
- Sheet DeFiHackLabs&CVEs có 94 dòng, năm 2017–2024, không có dòng nào từ 2025. Mã lấy từ `DeFiHackLabsCVEs/<chain>@<address>/`. Tier là T2-CVE nếu nguồn có CVE, ngược lại là T1-EXPLOIT.
- Sheet Code4rena có 86 dòng: tìm contest qua Repo/Link/File, lấy hàm theo tên. Tier là T2-AUDIT; trạng thái `safe` nếu là họ train, ngược lại là `check`.

**Sửa kèm:**
- `gate_v2.py`: CallToUnknown từ CGT không cần tiêu đề mô tả "arbitrary call", giống DAppSCAN và CVE, vì nhãn đến từ người kiểm chứ không từ tiêu đề.
- `make_trainset_v1.py`: thêm `T2-CGT` 0,8 và vai trò `neg_verified`. Có in thêm tỉ lệ pragma ≥ 0.8 của mẫu dương so với mẫu âm cho từng lớp, để phát hiện lối tắt "code cũ = có lỗi".

**Đo trên mẫu 118 contract CGT** (chọn ngẫu nhiên khoảng 18 contract mỗi lớp và đưa vào sandbox; tỉ lệ khoanh được hàm, trước bỏ trùng):

| Lớp | Contract dương (an toàn / tổng) | Khoanh được | Ước tính dòng dương | Ước tính âm `neg_verified` |
|---|---|---|---|---|
| IntegerOU | 625 / 647 | 30/43 | khoảng 700 | khoảng 95 |
| Timestamp | 359 / 380 | 8/17 | khoảng 400 | khoảng 570 |
| UncheckedCall (gộp vào UnusedReturn) | 244 / 260 | 9/15 | khoảng 240 | khoảng 400 |
| DoS | 309 / 320 | 5/33 | khoảng 65 | khoảng 150 |
| AccessControl | 26 / 31 | 12/20 | khoảng 18 | khoảng 130 |
| DoSGas | 17 / 18 | 12/18 | khoảng 14 | khoảng 310 |
| CallToUnknown | 24 / 26 | 7/20 | khoảng 8 | 0 |
| Reentrancy | 213 / 230 | 0/26 | khoảng 0 | khoảng 24 |

Sau bỏ trùng, số dòng có thể giảm khoảng một nửa, vì Zeus và CodeSmells có nhiều contract lặp lại (Presale, Remittances, WithdrawDAO…). Số thật lấy từ lần chạy trên máy.

**Ghi chú trung thực:**
- **Reentrancy từ CGT gần như bằng 0.** Phần lớn nhãn "có reentrancy" của CGT nằm trên `.send/.transfer` (chỉ 2300 gas, không gọi ngược lại được), hoặc trên `call` không có lệnh ghi state phía sau. Ta không nhận các mẫu đó.
- **DoS bị lọc nhiều.** Phần lớn nhãn "Failed_send" của Zeus là `if(!msg.sender.send(x)) throw`. Ở đó người gọi chỉ tự chặn chính mình, nên không phải DoS.
- **Lối tắt theo thời kỳ code:** mẫu dương CGT gần như toàn pragma < 0.8, trong khi âm cặp phần lớn là code mới. `neg_verified` cùng thời kỳ giúp cân lại. Với IntegerOU và CallToUnknown, độ lệch còn lớn, nên phải xem cột `ge08 pos / neg` sau khi chạy.
- Mẫu "an toàn" của CGT vẫn phải qua bước đối chiếu hash với val/test/sealed của phiên formal (`hashes_v1.tsv`), như mọi nguồn khác.

**Chạy trên máy** (từ `buildVocab/trainning/dataset`):
```
python3 -I pick_by_class/build_pick_v1.py
python3 -I pick_by_class/gate_v3.py
python3 -I pick_by_class/make_trainset_v1.py pick_by_class/out/picks_v1_gated3.jsonl.gz
```
Bản trước (mục 9) bị ghi đè trong `out/`. Nếu cần so sánh, chép `out/trainset_v1_stats.json` ra chỗ khác trước khi chạy.

## 11. Kết quả chạy thật sau khi mở rộng + kiểm thử mẫu mới + siết lại (06/12, 23:50)

**Bộ train v1 sau khi mở rộng** (số dòng mẫu dương cấp hàm, đã bỏ trùng và qua cổng v3):

| Lớp | Trước (mục 9) | Sau CGT + ASE'25 | Âm cặp sửa | Âm do người kiểm xác nhận | Số họ | Trạng thái |
|---|---|---|---|---|---|---|
| IntegerOU | 101 | 395 | 21 | 56 | 252 | train |
| Timestamp | 8 | 295 | 0 | 270 | 187 | train (trước đây quá ít) |
| TOD | 273 | 273 | 26 | 0 | 167 | train |
| UnusedReturn (+UncheckedCall) | 73 | 196 | 32 | 47 | 115 | train |
| DoS | 140 | 172 | 58 | 68 | 77 | train |
| AccessControl | 41 | 121 | 19 | 11 | 97 | train |
| Reentrancy | 52 | 60 | 12 | 5 | 36 | train |
| DoSGas | 4 | 18 | 3 | 70 | 14 | quá ít |
| CallToUnknown | 4 | 10 | 11 | 0 | 10 | quá ít |

Hard negative `OtherLogic`: 2.178. Tổng số dòng: 3.771 → 5.142. Còn chờ phiên formal: 4.602 dòng `check`.

**Kiểm thử mẫu mới (phiên Claude đọc):**
- **ASE'25 AccessControl (71):** các hàm đúng là chỗ bị hack: `init` không khoá, `burn(from, amount)` public không kiểm quyền, constructor đặt sai tên, `swapAndLiquify` public… → hợp lý.
- **CGT DoS (32):** lệnh trả tiền tới người ngoài như `oldOwner`, `winner` hay phần tử của mảng người chơi → hợp lý.
- **CGT UncheckedCall (123):** `.send` không kiểm tra → đúng định nghĩa SWC-104.
- **CGT Timestamp (287):** hạn chót hoặc khoá theo `now`/`block.number`. Có 5 ca bắt nhầm điều kiện của câu lệnh liền sau, ví dụ `if (x == 0) x = block.number`.
- **CGT IntegerOU (294, gần hết từ Zeus): lẫn nhiều mẫu yếu**, như hàm `constant`, phép băm nhân bit, hay `msg.value * 9 / 10`.

**Siết lại trong `build_pick_v1.py`** (bỏ mẫu sai, không bỏ mẫu đúng):
- IntegerOU của CGT dùng `IntegerOUStrict`: hàm không phải view, không SafeMath, và có phép số học ghi vào storage hoặc nhận toán hạng do người gọi kiểm soát (tham số hoặc `msg.value`). Kết quả: giữ 210/294 mẫu dương cũ.
- Mẫu âm IntegerOU vẫn dùng cơ chế rộng, vì contract đã được xác nhận không tràn số nên mọi hàm có số học trong đó đều là âm đúng.
- Timestamp chỉ nhận `now/block.*` nằm ngay trong ngoặc của điều kiện. Kết quả: giữ 282/287.

**Mở rộng thêm:**
- Finding audit không ghi tên hàm nhưng có file: lấy hàm chứa dòng được trích. Nếu không có dòng thì lấy hàm có tên trong dấu `` ` `` ở tiêu đề. Chỉ nhận khi ra đúng một hàm.
- Nhóm này có 1.633 finding (khoảng 200 thuộc CL10). Phần lớn sẽ ở trạng thái `check`, vì nằm ngoài họ train.

**Hai lớp còn thiếu là DoSGas và CallToUnknown.** Trên máy không còn nguồn có nhãn người kiểm nào cho hai lớp này mà chưa dùng. CGT chỉ có 18 và 26 contract cho chúng; finding audit không ghi hàm chỉ có 21 và 5. Đường mở rộng còn lại:
1. Phiên formal xử lý 52 dòng `check` của hai lớp này.
2. Solodit (cần API key).
3. Viết ca đối chứng bằng Foundry, xem như T1.

**Số sau khi siết (lần chạy 23:58).** Bảng đầy đủ ở `HANDOFF.md` mục 4.
- Mẫu dương: IntegerOU 378, Timestamp 291, TOD 273, UnusedReturn 196, DoS 175, AccessControl 121, Reentrancy 60, DoSGas 18, CallToUnknown 10.
- Tổng 5.122 dòng; 4.620 dòng `check`.
- IntegerOU chỉ giảm 395 → 378, ít hơn mức ước tính khoảng 310. Lý do: luật chặt hơn vừa loại hàm sai, vừa giải được những contract trước đây bị bỏ vì hơn 3 hàm khớp (loại vì mơ hồ giảm từ 213 xuống 139).
- Đã kiểm: 277/277 mẫu IntegerOU và 283/283 mẫu Timestamp của CGT đều qua luật mới.
- Khoanh finding audit theo dòng hoặc theo tiêu đề thêm được 76 finding, phần lớn ở trạng thái `check`.

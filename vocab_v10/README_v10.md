# vocab_v10: mở rộng append-only của vocab_v9 (2026-12-06)

Thư mục này chỉ chứa file mới. Không file nào của các phiên khác bị sửa. GĐ4 không bị đụng.
Mọi phép đo dưới đây chỉ dùng **dòng TRAIN** của `u1/pairs_v3/pair_contract_v3.jsonl.gz`. Các dòng val/test/sealed bị bỏ qua ngay từ chuỗi thô, không được parse.

## 1. Hiện trạng các bộ vocab

| Bộ | Token thật | Hàng embedding | Ghi chú |
|---|---|---|---|
| v7 (`buildVocab/vocab_v7_final.json`, 2.8 MB) | — | — | Bản cũ trước khi chuẩn hoá định danh. Lần này không tải được file lên để đọc (lỗi upload). |
| v8 canonical | 549 | 4426 | Nền của dòng hiện tại. VAR_1..64, FUNC_1..32. |
| v8_952k_run | 488 | 4426 | Biến thể của lần chạy 952k. |
| **v9** (đóng băng 2026-11-13) | 596 | 4566 | Dùng trong công thức v11/GĐ4. MANIFEST ghi rõ "bản sau phải là v10 append-only". |

Nhận xét về v9:
- 3.970 id (456..4425) là ô WAITING không bao giờ được sinh ra. Như vậy **87% số hàng embedding không được dùng**. Không gây hại nhưng lãng phí.
- Có các bản trùng khác hoa/thường của cùng một tên, ví dụ `transfer`, `Transfer`, `transferfrom`, `transferFrom`, `TransferFrom`, `Transferfrom`. Thống kê của một khái niệm bị chia cho 3–5 id.
- Các id `<NUM_0>`, `<NUM_1>`, `<NUM_2300>`, … (4533–4540) đã có sẵn nhưng **bị tắt** trong công thức v11 (`TOKENIZER_V9_NUM_BUCKETS=0`). Vì vậy mọi số đều thành `<NUM>`: 2300 (gas stipend), 1e18, 10000 (bps) và 255 bị gộp làm một.
- `<SEM_*>` bị tắt sau lần chấm mù 0.57, vì nó **thay thế** tên định danh.

## 2. Tokenizer v9 xoá gì giữa bản lỗi và bản sửa (TRAIN, 1.648 cặp)

`audit_v9_loss.py` → `audit_v9_loss_train.json`
- 332/4.141 vùng thay đổi (8%) có token thô khác nhau nhưng token mô hình nhìn thấy lại giống hệt.
- **105/1.648 cặp (6,4%) bị xoá hoàn toàn**: mô hình không thể phân biệt bản lỗi với bản sửa.
- Toàn bộ phần bị xoá đến từ việc chuẩn hoá định danh thành VAR_n/FUNC_n.

Ví dụ thật, từ train:

| Họ dự án | Thay đổi bị xoá |
|---|---|
| surge | `lastDepositBlock` → `lastDepositTimestamp` (block number đổi thành thời gian: khác nghĩa hoàn toàn) |
| ajna | `lup` → `debtPreAction` |
| symm-io | `InvalidAmount` → `AlreadyClaimedMoreThanThis` (đổi custom error) |
| ubiquity | `LibStaking` → `LibTWAPOracle` |

## 3. v10 thay đổi gì

v10 có ba phần, mỗi phần có cờ riêng. Id 0..4565 giữ nguyên nghĩa, nên checkpoint v11 dùng tiếp được.

| Cờ | Kênh | Nội dung | Id mới |
|---|---|---|---|
| `V10_LITERALS` | ids | `<NUM>` được chia theo bucket giá trị v9 (đã có sẵn). Riêng các hằng có nghĩa EVM/DeFi dùng token giá trị chính xác `<NUMV_x>` (4, 18, 32, 36, 68, 100, 255, 256, 365, 1000, 3600, 10000, 86400, 1e6, 1e8, 1e9, 1e12, 1e18, 1e27, 1e36, 2^96, 2^112, 2^128, 2^255, …). `<HEX>` được tách thành `<HEX_SMALL_0x24/0x44/0x40/…>`, `<HEX_SEL>`, `<HEX_B32>`, `<HEX_MAX>`, `<HEX_OTHER>`. | 4566..4615 (50 id) |
| `V10_ROLES` | role (cùng độ dài với ids) | Vai trò của mỗi định danh, suy ra từ khai báo trong **cả file** (`role_infer.py`, có xét phạm vi): STATE, STATE_CONST, PARAM, LOCAL, RETURN_VAR, FUNC_PUBLIC, FUNC_INTERNAL, MODIFIER (kể cả modifier kế thừa như `onlyOwner`/`nonReentrant`), EVENT, ERROR, TYPE, MEMBER, UNKNOWN_IDENT. Cách đánh số VAR_n **không đổi**. | 14 role |
| `V10_NAMECLASS` | nameclass | Lớp nghĩa của danh từ chính trong tên định danh, lấy từ **từ điển viết tay theo miền** (không học từ split nào): AUTH, BALANCE, FEE, PRICE, DEBT, REWARD, TIME, BLOCK, NONCE, FLAG, LIMIT, ACCOUNT, ASSETREF, INDEX. Kênh này được **cộng thêm**; định danh vẫn là VAR_n. Đây là chỗ khác `<SEM_*>`. | 15 lớp |

Phía mô hình chỉ cần thêm hai embedding và khởi tạo bằng 0. Ở bước 0, mô hình giống hệt v11, nên warm-start được từ checkpoint v11:
```python
self.role_emb = nn.Embedding(14, D); nn.init.zeros_(self.role_emb.weight)
self.name_emb = nn.Embedding(15, D); nn.init.zeros_(self.name_emb.weight)
self.token_embedding = nn.Embedding(4616, D)   # copy 4566 hàng cũ từ checkpoint v11, 50 hàng mới khởi tạo nhỏ
x = self.token_embedding(ids) + self.role_emb(roles) + self.name_emb(names)
```

## 4. Kết quả trên TRAIN (`eval_v10_train.py`, `probe_v10.py`)

A = v9 ids · B = v10 ids · C = B + role · D = C + nameclass

| Chỉ số | A (v9) | B | C | D (v10 đầy đủ) |
|---|---|---|---|---|
| Vùng thay đổi bị xoá | 11,7% | 10,9% | 10,3% | **8,0%** |
| Cặp bị xoá hoàn toàn | 105 | 84 | 84 | **47** (giảm 55%) |
| Probe tuyến tính, pair-acc trên primary ≤10% (CV theo family, n=345) | 0,630 | 0,629 | 0,641 | **0,696** |
| Như trên, chỉ tính các cặp bản sửa KHÔNG dài hơn (n=111, luật độ dài chỉ đạt 0,19 ở đây) | 0,473 | 0,468 | 0,495 | **0,550** |
| Đoán family từ túi token (30 family, đoán bừa 0,257) | 0,910 | 0,912 | 0,913 | 0,916 |

- Độ phủ role: 85,4% vị trí VAR_n/FUNC_n nhận được role xác định. Phần còn lại là định danh kế thừa từ import.
- Luật "bên ngắn hơn là bên lỗi" đạt 0,739 trên cùng tập.

Đọc số cho đúng:
- Probe chỉ là mô hình tuyến tính trên túi token, dùng để đo **tín hiệu có sẵn trong biểu diễn**. Đây không phải kết quả của mô hình.
- v10 thêm tín hiệu thật: trên tập con mà độ dài đánh lừa, D đạt 0,55 so với 0,47 của A. Nhưng n=111 nên CI rộng, khoảng ±0,09.
- Kênh nameclass đóng góp nhiều nhất.
- v10 **không** làm tăng rò rỉ danh tính dự án. Tuy vậy, **ngay cả v9 cũng đã đoán đúng family 91%** chỉ từ túi token. Vì vậy chia theo family là bắt buộc với mọi thí nghiệm.

## 5. Kiểm tra (`test_v10.py`)

Đã chạy trên 120 file train:
- Id 0..4565 trùng v9.
- Id mới liên tục từ 4566.
- Khi `V10_LITERALS=0`, ids **trùng byte với v9**.
- Khi bật, ids chỉ khác ở vị trí literal.
- Các kênh dài bằng ids.

## 6. Dùng trên máy

```bash
cd buildVocab/trainning/dataset/vocab_v10
python3 test_v10.py ../u1/pairs_v3/pair_contract_v3.jsonl.gz
python3 eval_v10_train.py ../u1/pairs_v3/pair_contract_v3.jsonl.gz my_eval.json   # chỉ đọc train
```
`load_tok.py` tự dùng `../tokenizer.py` và `../external_benchmarks/vocab_v9/vocab_v9.json`, không sửa gì.
`windows_copy.py` là bản sao của `u1/gd4/windows.py` (chỉ dùng hàm `functions`).

## 7. Việc tiếp theo (cần PREREG trước khi chạm test)

1. Train lại mô hình QAQᵀ với ba kênh (warm-start v11), so A/C/D trên val theo family. Ablation tắt từng cờ.
2. Thay suy luận role bằng AST của solc ở những file parse được, rồi so độ phủ (hiện 85%).
3. Gộp các bản trùng hoa/thường vào một id (chỉ đổi ánh xạ, không đổi id), đo xem có ảnh hưởng gì không.

## 8. Bổ sung: vocab v7 (dựng từ BCCC), đọc được sau khi sửa quyền file (18:35)

- `buildVocab/vocab_v7_final.json`: **TOKEN 90.315, WAITING 9.874**, khoảng 100 nghìn hàng embedding. Dựng với min_freq 20, mục tiêu phủ 95%.
  - 77.016 token là tên định danh thô mà v9 không có.
  - **95,2% số tên đó không xuất hiện ở bất kỳ file train contest nào.**
  - Chỉ 512 tên (0,7%) xuất hiện ở ≥5 họ dự án contest.
  - Như vậy gần như toàn bộ v7 là tên đặc thù của BCCC. Đây là nguyên liệu để học thuộc, và nó không khớp với code thật.
- v7 thiếu các tên phổ biến của code hiện đại (≥10 họ train), ví dụ: `_mint`, `_burn`, `DEFAULT_ADMIN_ROLE`, `latestRoundData`, `convertToAssets`, `OwnableUpgradeable`, `_disableInitializers`, `token0`, `amountIn`/`amountOut`, `_authorizeUpgrade`, `SafeTransferLib`.
- **`buildVocab/trainning/dataset/vocab_v7_final.json` bị hỏng**: file bắt đầu bằng 8 ký tự rác `llllllld` trước dấu `{`, nên `json.load` báo lỗi. Bỏ prefix đi thì đọc được: TOKEN 100.171, WAITING 18. File này không được sửa ở đây, vì là file của người dùng.
- Kết luận: không nên quay lại v7. Từ 512 tên dùng chung, có thể lấy ra một danh sách giữ tên hệ sinh thái nhỏ cho v10 (chỉ giữ tên dùng ở ≥5 họ train, loại họ của val/test/sealed). Danh sách này cần một arm ablation riêng, vì lần thử T3 trước đây (giữ toàn bộ định danh) không cải thiện.

- *Cập nhật tối 06/12:* người dùng đã sửa `dataset/vocab_v7_final.json` (bỏ prefix, giữ bản `vocab_v7_final.json.bak_corrupt`). Bản hiện tại đọc được.

## 9. Chọn vocab cho lần train tới (nghiên cứu 2026-12-06, chỉ TRAIN)

**Kết luận: dùng biến thể D, tức ids của `vocab_v10.json` cộng kênh role (role_infer v10.1) và kênh nameclass.**
Kênh giữ tên (keep-names, 147 tên) chỉ là arm phụ, mặc định TẮT. Không quay lại v7 hay tên thô.

Dữ liệu và cách đo:
- Split TRAIN của pair_contract_v3: 1.530 cặp file duy nhất (1.648 dòng, gộp trùng `file_pair_id`), 105 họ.
- Không đọc val/test/sealed. Không dùng SCRUBD, vì nó nằm trong test đóng băng.
- Mọi CV chia theo family: 5 lần lặp × 5 fold. Danh sách giữ tên được tính lại trong từng fold, chỉ từ các họ train của fold đó.
- Khoảng tin cậy: bootstrap theo cụm family, 2.000 lần.
- Script: `vocab_cache.py` → `vocab_study2.py` (probe cặp, probe hàm, xoá) và `leak_quick.py` (rò rỉ family). Số liệu đầy đủ: `vocab_study_results_2026-12-06.json`.

| Biến thể | Nội dung | Hàng embedding thêm | Cặp bị xoá hết (/1.530) | Probe cặp ALL (counts) | Probe cặp ADV (norm) | Rò rỉ family |
|---|---|---|---|---|---|---|
| A | v9 (công thức v11) | 0 | 100 | 0,633 | 0,436 | 0,903 |
| B | + literal | 50 | 79 | 0,634 | 0,454 | 0,906 |
| C | B + role | 64 | 79 | 0,662 | 0,443 | 0,908 |
| H | B + nameclass | 65 | 46 | 0,674 | **0,543** | 0,904 |
| **D** | **B + role + nameclass** | **79** | **46** | **0,695** | 0,463 | 0,913 |
| E10 | D + 147 tên giữ lại | 227 | 40 | 0,712 | 0,490 | 0,923 |
| RAW | tên thô (kiểu v7/T3) | ~21.100 | 16 | 0,719 | 0,450 | 0,935 |

ALL: 341 cặp primary có |dlen| ≤ 10%; quy tắc "bản ngắn hơn là bản lỗi" đạt 0,739. ADV: 110 cặp mà bản sửa không dài hơn; quy tắc độ dài chỉ đạt 0,191.

Chênh lệch, bootstrap theo family (ALL counts trừ khi ghi khác):
- D − A: +0,061 [+0,013; +0,104], có ý nghĩa. *Lưu ý (mục 10): đây là cách đo thuận lợi; trung bình qua 16 cách đo chỉ còn +0,035 (ALL) và +0,047 (ADV).*
- E10 − A: +0,078 [+0,030; +0,122]. Nhưng E10 − D chỉ +0,017 [−0,007; +0,043], không có ý nghĩa.
- RAW − D trên ADV: −0,074 [−0,148; −0,004]. Tên thô kém hơn có ý nghĩa ở tập con mà độ dài không giúp được.
- H − A trên ADV (norm): +0,106 [+0,024; +0,195].

Đọc kết quả:
1. **nameclass là kênh có bằng chứng rõ nhất.** Nó giảm số cặp bị xoá hết từ 79 xuống 46, và là kênh duy nhất cải thiện có ý nghĩa trên ADV.
2. **role: probe túi token không thấy lợi ích riêng** (C − A không có ý nghĩa). Probe tuyến tính không theo dõi được trên chuỗi biến nào là storage, biến nào là local; mô hình chuỗi thì làm được. Vẫn giữ role vì ba lý do: khởi tạo bằng 0 nên không hại khi warm-start, phủ 97,8% vị trí VAR/FUNC, và chỉ tốn 14 hàng. Lợi ích thật phải đo bằng arm H khi train.
3. **keep-names: tăng nhỏ, không có ý nghĩa, và làm tăng rò rỉ family** (0,913 → 0,923). Chỉ chạy như arm phụ.
4. **Tên thô (RAW, giống v7/T3):** điểm ALL cao nhất nhưng kém nhất trên ADV và rò rỉ cao nhất. Tức là tên thô giúp chủ yếu qua đường tắt chứ không qua hiểu lỗi. Điều này khớp với lần thử T3 trước và với tài liệu: LineVul tụt mạnh khi tên bị chuẩn hoá (SANER 2025), và việc bỏ tên đặc thù dự án làm PR-AUC khi chuyển sang dự án khác tăng nhẹ (arXiv 2605.04260).
5. **Probe định vị hàm** (hàm đã sửa so với các hàm khác trong cùng file, 786 file): không biến thể nào hơn quy tắc "chọn hàm dài nhất" (top-1: dài nhất 0,442; A 0,431; D 0,425; E10 0,423). Probe túi token không phân biệt được vocab ở mức hàm, nên không dùng để chọn.

Sửa `role_infer.py` (v10.1). Id và `vocab_v10.json` không đổi: md5 vẫn là 924ee43125846ba9d464f7f65c8941b5.
- Biến vòng lặp `for`, biến Yul `let`, biến trong `try … returns (…)` và `catch …(…)` giờ là LOCAL. Trước đó `i`, `j` bị gắn UNKNOWN.
- Trong header hàm, chỉ tên ở độ sâu ngoặc 0 mới được coi là modifier. Trước đó, `onlyRole(DEFAULT_ADMIN_ROLE)` làm DEFAULT_ADMIN_ROLE bị gắn nhầm là MODIFIER.
- Lời gọi CapWords trong header constructor là TYPE, vì đó là gọi constructor của lớp cha.
- Tên không khai báo trong file lấy role theo cú pháp và quy ước Solidity: `emit X` → EVENT, `revert X` → ERROR, ALL_CAPS → STATE_CONST, CapWords → TYPE, `f(` → FUNC_*.
- Tham số của event/error là PARAM.
- Kết quả: tỉ lệ vị trí VAR/FUNC có role tăng từ 86,9% lên 97,8%. Probe cặp gần như không đổi so với role cũ (D ALL 0,691 → 0,695).

Kênh keep-names (tuỳ chọn, mặc định TẮT):
- `keepnames_k10.json` chứa 147 tên, mỗi tên xuất hiện ≥ 20 lần trong thân hàm và ở ≥ 10 họ TRAIN khác nhau. Danh sách chỉ tính từ TRAIN.
- Bật bằng `V10_KEEPNAMES=1`. Token vẫn là VAR_n/FUNC_n, nên quan hệ "cùng một biến" được giữ nguyên. Tên đi qua kênh thứ tư `keep` (0 nghĩa là không giữ).
- API: `enc.encode(lines)` trả về dict gồm `ids`, `roles`, `names`, `keep`, `toks`.
- Phía mô hình: thêm `x += keep_emb(keep)` với `nn.Embedding(148, D)`, khởi tạo bằng 0.

Đề xuất arm cho PREREG lần train tới. Phiên ML quyết định; không áp vào GĐ4.
1. A: v11, làm đối chứng (đã có).
2. **D: v10 + role + nameclass, warm-start từ v11. Đây là arm chính.**
3. H: D bỏ role, để đo riêng giá trị của role.
4. E10 (tuỳ chọn): D + keep-names.

Chấm bằng `metrics_3state.py` (chỉ tính ô có nhãn), chia theo family, với đủ seed để phân biệt chênh lệch cỡ 0,02–0,05.

`test_v10.py` đã chạy lại: OK với literal bật và tắt, keep-names bật và tắt, trên 120 file train.

## 10. Kiểm tra lại độc lập (tối 2026-12-06)

Code mới (`verify_data.py`, `verify_neardup.py`, `verify_erasure.py`, `verify_probe.py`), không dùng lại code của mục 9. Tokenize lại từ đầu, dùng cách chia family khác (3 seed), và 16 cách đo khác nhau (unigram/bigram × đếm/có-mặt × 4 bộ phân loại). Số liệu đầy đủ: `verify_vocab_2026-12-06.json`.

Giữ nguyên:
- **Số cặp bị xoá hết giảm khoảng một nửa** theo cả ba định nghĩa vùng: theo hàm (mục 9) 100 → 46; chỉ dòng đổi 91 → 50; cả file 69 → 34. Không cặp nào bị D xoá mà A không xoá, đúng như logic (D mịn hơn A).
- **Tên thô kém D trên tập cặp khó ở 16/16 cách đo** (trung bình −0,053).
- **Keep-names ngang D**: hơn D ở 11/16 (ALL) và 9/16 (ADV), trung bình +0,006. Đúng là không đáng thêm.
- **Phép thử null** (đảo chiều ngẫu nhiên cặp train) cho 0,51–0,55, tức là quy trình probe không rò rỉ.
- Cache token khớp với tokenize lại từ đầu (40/40 file mẫu).

Phải sửa lại:
- **Mức tăng của D so với v9 nhỏ hơn số đã báo.** +0,061 là cách đo thuận lợi. Trung bình qua 16 cách đo là +0,035 (ALL) và +0,047 (ADV). D hơn A ở 12/16 cách đo (ALL) và 14/16 (ADV). Cả 4 lần D thua trên ALL đều là đặc trưng unigram có-mặt (không đếm, không bigram); với bigram hoặc đếm, D luôn hơn.
- **Lỗi gộp trùng của tôi**: 22 `file_pair_id` có 2 phiên bản khác nhau (commit khác, cùng family), mục 9 chỉ giữ bản đầu. Không gây rò rỉ, chỉ bỏ sót 22 dòng.
- **Lỗi role**: khai báo `error X();` / `event X(...)` ở cấp file bị gắn TYPE. Đã sửa trong `role_infer.py`; 7.615 lần khai báo event/error trong TRAIN, nay 0 lần sai. Soi ngẫu nhiên 60 nhãn role: 59 đúng, 1 sai, và cái sai là đúng lỗi này. Id không đổi; `test_v10.py` vẫn OK.

Lưu ý cho phiên ML (về split, không phải về vocab):
- 22 cặp ở các family khác nhau có vùng đổi giống hệt nhau, nhưng đều là vùng 3–6 token kiểu dòng pragma và không cặp nào nằm trong tập chấm.
- 8 file BEFORE có bản gần trùng (Jaccard theo dòng ≥ 0,9) ở family khác. Danh sách nằm trong `verify_vocab_2026-12-06.json`.

Kết luận sau kiểm tra: **vẫn chọn D (v10 + role + nameclass), không thêm token.** Lợi ích thật nhỏ hơn đã báo, cỡ +0,03 đến +0,05 trên probe, nên lần train cần đủ seed để thấy được chênh lệch cỡ này.

## 11. Giữ đúng file mà PREREG_V10 đã ghim (tối 2026-12-06)

`u1/PREREG_V10.md` (bản nháp của phiên formal, 18:27) ghim `role_infer.py` sha **f823196e** và `tokenizer_v10.py` sha **50614600**. Ở mục 9–10 tôi đã sửa thẳng vào hai file đó, làm lệch sha đã ghim. Builder `units_v10` chưa chạy, nên chưa có gì bị ảnh hưởng. Đã khôi phục như sau:
- `role_infer.py` và `tokenizer_v10.py` đã trả về **đúng byte** bản v10.0 (sha f823196e / 50614600), khớp PREREG_V10.
- Bản v10.1 nằm trong file riêng:
  - `role_infer_v101.py`: sửa role cho biến vòng lặp, modifier có đối số, tên kế thừa, và khai báo error/event ở cấp file. Phủ role 86,9% → 97,8%.
  - `tokenizer_v10_1.py`: dùng `role_infer_v101` và có thêm kênh keep-names tuỳ chọn cùng API `encode()`.
  - Ids và `vocab_v10.json` (sha 9b6e9d3d) **giống hệt** giữa hai bản; chỉ giá trị role khác.
- Số liệu mục 9–10 được đo bằng bản v10.1. `vocab_cache.py`, `verify_data.py` và `verify_erasure.py` nay import `tokenizer_v10_1`.
- `test_v10.py` chạy cho cả hai bản (`TOK_MODULE=tokenizer_v10` mặc định, hoặc `TOK_MODULE=tokenizer_v10_1`); cả hai đều OK trên 120 file train.
- **Dùng role v10.1 cho lần train v10 hay không là việc của phiên formal/ML.** Nếu dùng thì cần một amendment cho PREREG_V10 trước khi đóng băng. Nếu không, mọi thứ vẫn chạy đúng như PREREG hiện tại.

Về mục E3 của PREREG_V10 (HEX_SMALL chứa 0x24 và 0x44): danh sách HEX_SMALL là dãy offset calldata của ABI EVM (0x04 selector; 0x20, 0x40, … = 32·k; 0x24, 0x44, 0x64 = 4 + 32·k; 0xff). Tuy vậy, phiên này đã đọc PREREG_GD4 trước khi dựng v10, nên không thể loại trừ ảnh hưởng. Phép kiểm tra độ nhạy mà phiên formal đặt ra (gộp HEX_SMALL_* lúc chấm) là cách kiểm soát đúng.

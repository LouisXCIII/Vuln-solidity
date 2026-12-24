# Gói dữ liệu bổ sung v2.4

Dựng ngày 2026-12-23 trên máy ảo. Bản 2, cùng ngày. **Chưa được louis duyệt để train.** Mọi dòng rời gói này với trọng số 0.
Nhãn do AI chấm và do chạy hàm trong máy ảo EVM, không có người chấm.

## Có gì trong gói
7.918 hàm từ 5.260 hợp đồng thật (Ethereum, Polygon, BSC, Arbitrum, Avalanche, Fantom, Celo, Optimism). Không có hàm bị sửa.

| Lớp | Lỗi, có thể train | An toàn, có thể train | Để dành để thử model |
|---|---|---|---|
| UnusedReturn | 1.885 | 1.142 | 0 |
| UncheckedCall | 270 | 396 | 0 |
| Timestamp | 275 | 154 | 241 |
| AccessControl | 245 | 328 | 340 |
| Reentrancy | 115 | 151 | 192 |
| TOD | 36 | 12 | 151 |
| IntegerOU | 38 | 57 | 15 |
| CallToUnknown | 29 | 28 | 125 |
| DoS | 13 | 20 | 105 |
| DoSGas | 0 | 0 | 0 |

Các dòng còn lại (`out_of_balance`) dư so với phía đối diện trong cùng chuỗi và cùng đời Solidity, nên không dùng.
DoS và TOD còn mỏng. DoSGas không có luật nào đã chấm nên không có dòng nào.

Bản 2 khác bản 1: bỏ 28 dòng TOD của máy gắn nhãn PR 18, vì phần TOD của máy đó không đạt khi chấm mù (72/79); thêm dòng Reentrancy an toàn từ phần đã đạt (100/100). Mã dòng `v24_*` đã đánh số lại, nên không trộn hai bản.

## Các nhóm nhãn (`tier`)
| Nhóm | Nghĩa |
|---|---|
| `V24-P1` | Lỗi: hai AI chấm mù cùng nói có lỗi, và khi chạy hàm thì thấy đúng hiệu ứng đó |
| `V24-P2` | Lỗi: AI nói có lỗi nhưng chạy không thấy, hoặc chỉ một AI đọc. Chỉ để dành, không train |
| `V24-N1` | An toàn: luật báo động nhưng hai AI chấm mù cùng nói báo sai |
| `V24-N1C` | Như trên nhưng chỉ một AI đọc. Chỉ để dành |
| `V24-N2` | An toàn theo cách dựng: người lạ gọi thì bị chặn còn chủ gọi thì chạy (AccessControl, CallToUnknown); có khoá, bỏ khoá thì luật báo (Reentrancy); z3 chứng minh không tràn (IntegerOU); chỉ trả tiền cho người gọi (DoS); chỉ so thời gian với mốc đã lưu (Timestamp); người gọi tự đặt mức tối thiểu và hạn chót (TOD) |
| `V24-R1`, `V24-R0` | UnusedReturn, UncheckedCall: chạy hàm hai lần, lời gọi thành công và thất bại. R1 = không khác gì và luật v13 (4ae8fc8) báo. R0 = lỗi được xử lý **và** máy gắn nhãn PR 18 (2c0a625) nói SAFE |
| `V24-S1` | Reentrancy an toàn: máy gắn nhãn PR 18 (61afc0b) chứng minh được mọi lời gọi ra ngoài. Chỉ lấy hàm có cùng kiểu chỗ với mẫu lỗi (gọi `_safeMint` hoặc gửi ETH bằng `call`) và ai cũng gọi được. Hàm chỉ chủ gọi được bị bỏ, vì sẽ dạy model rằng `onlyOwner` là an toàn. 100/100 đo trên mọi hàm của BSC, còn ở đây là phần khó hơn, nên đề nghị trọng số thấp hơn. Claude đã đọc 14 hàm trước bước lọc này và không thấy hàm nào sai |

"Luật im lặng" không bao giờ được coi là an toàn.

## Kiểm tra đã làm
**Chấm mù (`RESULT_blind_check_2026-12-23.jsonl`)**: 174 hàm, Opus và Sonnet, 8 lượt. Theo điều kiện đặt sẵn của bộ chấm, **lần chấm này KHÔNG hợp lệ**: trên 20 mẫu an toàn cũ, Opus nói có lỗi 3 lần và Sonnet 4 lần (mức cho phép 10 %). 20 mẫu đó là các báo động mà hai AI trước đây chấm là sai, tức là các ca khó, và nhãn của chúng cũng chỉ do AI. Số liệu dưới đây vì thế chỉ để tham khảo:

| Mẫu âm mới | Cả hai nói an toàn |
|---|---|
| Timestamp | 29/30 |
| Reentrancy | 17/17 |
| TOD | 6/7 |
| IntegerOU | 27/30 |
| DoS | 27/30 |

36/40 mẫu lỗi cũ được cả hai xác nhận lại. Hai lỗi thật ở cách dựng IntegerOU nằm ở vòng lặp và số nguyên hẹp, nên mọi hàm có hai thứ này đã bị bỏ (sau khi xem kết quả). Mọi dòng bị ít nhất một AI chấm trái nhãn cũng đã bị bỏ, ở cả hai phía. AccessControl và CallToUnknown không chấm lại: các bộ chấm cũ cho 298/300 và 86/86 với cùng cách dựng.

**Đường tắt (`SHORTCUTS.json`)**, AUC khi chỉ nhìn chuỗi và đời Solidity: từ 0,24 đến 0,60. Khi thêm độ dài hàm và độ dài file: từ 0,59 đến 0,69. TOD và DoS quá ít để đo. Nhãn IntegerOU của máy PR 18 đã thử rồi bỏ: đó là các hàm đặt tham số ngắn, làm AUC của riêng độ dài lên 0,81. Số dưới 0,5 đến từ việc cân từng ô rồi chia nhóm, không phải tín hiệu dùng được. Chưa đo mẫu neo và cách cắt lát, vì hai thứ này chỉ có sau khi máy của louis cắt lát: `leak_check.py` (2a7ed8b) là bước bắt buộc sau khi ghép.

**Bản sao và phần giữ kín**: mỗi cụm gần giống (Jaccard từ 0,8) giữ một hàm cho mỗi nhãn. Đã bỏ mọi địa chỉ sự cố của PR 22 và mọi bản sao của các hàm lỗi trong sự cố nhóm phát triển. 182 sự cố giữ kín chỉ được lọc theo địa chỉ và mã băm, **chưa lọc bản sao**, vì không được mở nguồn. 122 dòng AccessControl có lỗi nằm trong modifier dùng `tx.origin` bị bỏ: hàm chỉ còn chữ `onlyOwner`, sẽ dạy model rằng `onlyOwner` là lỗi.

## Cách ghép (chạy trên máy của louis, trong thư mục dataset)
Tải `addon/` từ thư mục project `v2.4/addon/` (repo không chứa file dữ liệu); `ADDON_SHA256.txt` là mã băm để đối chiếu.

```
python3 -I pick_by_class/release_v24_addon/test_addon.py
python3 -I pick_by_class/release_v24_addon/merge_addon.py --addon v2.4/addon \
  --registry pick_by_class/signature_v1/protected_registry.json \
  --train pick_by_class/release_v2_2026-12-16/trainset_v2.jsonl.gz \
  --eval <các file eval, v7/v8 và val có trường code> \
  --sealed-src external_benchmarks/zellic_d3/files <các thư mục giữ kín khác có nguồn> \
  --exclude <danh sách loại trừ của phiên local> --out out_v24
```

Thiếu một đầu vào thì script dừng. Không có `--approval` thì mọi trọng số là 0. `REPORT.json` chỉ có số đếm và mã dòng của gói này.
`APPROVAL_PROPOSAL.json` là trọng số Claude đề nghị; script từ chối file đó cho tới khi louis điền tên, ngày và trả lời câu T1 (trượt giá có tính là TOD không).
Sau đó: cắt lát `files_addon` + `addon_train` bằng đúng `slices_v2/build_trainset_slices.py` như các dòng cũ, chạy `leak_check.py` cho riêng gói và cho bản đã ghép, rồi mới train theo `PREREG_v24_test.md`.

## Ghép phần của phiên local
- **Danh sách loại trừ**: `--exclude`, mỗi dòng một mã dòng, địa chỉ, nhóm hoặc mã băm. Script bỏ dòng của gói; dòng của tập train cũ chỉ được đếm.
- **Nhãn SAFE của oracle IntegerOU**: 48/50 cho cận dưới một phía 95 % là **0,879**, không phải 0,886. Dùng 0,87. Chỉ áp cho hàm đã chấm. Solidity 0.8 tự kiểm tra tràn số, nên thêm các dòng này nguyên trọng số có thể dạy "0.8 là an toàn". `cap_extra.py` giới hạn theo từng đời và in AUC của đời trước và sau.
- **Cân theo pid**: để hai bản, có và không. Cách chọn đề nghị: đo AUC của pid ở mức hàm, chỉ trên các hàm có nhãn chấm tay hoặc AI chấm, tách từng đời. Nếu ở đó pid cũng đoán được nhãn thì nó là tín hiệu thật và cân nó đi là vứt thông tin; nếu ở đó nó gần 0,5 mà trên nhãn yếu lại cao thì nó là đường tắt. Đạt mức 0,75 không trả lời được câu này.

## Tuỳ chọn: hạ hoặc tắt nhãn yếu bị nhiễu (Reentrancy, IntegerOU, DoS)
`weak_option.py` đọc file train cuối (dòng token), `WEAK_OPTION.json` là cấu hình, `WEAK_OPTION_PID.json` là bản y hệt có thêm cân pid cho IntegerOU. **Chưa được duyệt**: không có tên và ngày duyệt thì script chỉ đo, không ghi file train. Nhãn không bao giờ bị đổi.

- `off` đặt cả `w = 0` và `w_weak = 0`. Chỉ đặt `w = 0` thì trainer quay về `y_weak` với trọng số 0,3 x `w_weak`, tức vẫn dạy nhãn sai.
- `scale` hạ `w_weak` xuống tỷ lệ đúng `right`. Bảng kiểm nhãn của phiên local lấy mẫu từ **train** v2.3 (không phải val) nên dùng được: đúng theo cụm IntegerOU 13/100, DoS 19/100, Reentrancy 26/100; theo dòng, tức phần model thật sự học, chỉ còn 0,06, 0,14 và 0,25. Đã điền số theo dòng. IntegerOU theo dòng chỉ có khoảng 5 cụm hiệu dụng nên rất rộng.
- Đề nghị `off` khi tỷ lệ đúng dưới một nửa: hạ trọng số làm nhãn sai nhỏ đi nhưng không làm nó đúng hơn, phần lớn điều nó dạy vẫn sai.
- Nhãn yếu mang tên tier khác trong ô `w` (nhãn luật có `w > 0`) không bị đụng, trừ khi ghi tên vào `also_tiers`. Báo cáo liệt kê trọng số theo từng tier để chọn. Tier có chữ gold, judge, auditor không bao giờ bị đổi.
- `negatives: match`: ô nào (nguồn, đời, ast_mode) mất mẫu lỗi thì mẫu âm yếu của ô đó giảm cùng tỷ lệ, để ô đó không biến thành "nguồn này là an toàn". Mẫu âm đã chấm giữ nguyên.

Phần biết được từ máy ảo nếu tắt hết nhãn yếu (đếm hàm; một hàm có thể thành nhiều dòng token):

| Lớp | Hàm lỗi đã chấm trong trainset_v2, phần train (tối đa) | Hàm lỗi của gói này | Tổng trọng số lỗi của gói, theo trọng số đề nghị |
|---|---|---|---|
| Reentrancy | 20 | 115 | 89,7 |
| IntegerOU | 53 | 38 | 29,6 |
| DoS | 79 | 13 | 10,1 |

Cột đầu là mức tối đa vì một phần các hàm đó đã chuyển sang làm ô eval. Trọng số còn lại của file train thật chỉ tính được trên máy của louis; script in ra và cảnh báo khi còn dưới 30 nhóm mẫu lỗi. Vì vậy không tắt nhãn yếu của Reentrancy nếu chưa ghép gói này.

**Tắt theo từng luật (`WEAK_OPTION_RULES.json`, bản được đề nghị)**: `rules` đặt chế độ riêng cho một `pattern_id`, ví dụ tắt `FN_ENTRY` mà giữ `DOS_003`. Bản này tắt hết nhãn yếu của IntegerOU và Reentrancy, còn DoS chỉ giữ `DOS_003` và `DOS_D1`. Hai luật đó được chọn **sau khi** thấy kết quả (nhiễu 0,10 và 0,00) và chưa biết số mẫu, nên script chỉ ghi file train khi có `k`, `n` từ một mẫu mới lấy sau khi chọn (`fresh_sample: true`). Trọng số là cận dưới một phía 95 % của `k/n`. Mẫu âm được cân theo cả luật, để `FN_ENTRY` không biến thành dấu hiệu an toàn.

**Sau lần đo ngày 2026-12-24 (train v2.3)**: tắt nhãn yếu và ghép oracle làm AUC của nguồn ở IntegerOU lên 0,972, chỉ còn 22 nhóm lỗi. Vì vậy cấu hình đề nghị không còn dùng oracle, và cần chấm thêm chỗ luật bắn: `--graded FILE` nhận kết luận của hai AI chấm mù cho từng dòng (`row_id`, `cls`, `label`), thay nhãn yếu của đúng dòng đó ở cả hai phía. Hai AI khác ý thì không đưa vào. `--drop-rows FILE` bỏ hẳn các dòng gần giống ô eval (J từ 0,8), bất kể nhãn.

**Nhãn SAFE của oracle IntegerOU** (nhánh `data/iou-safe-manifest-v1`, 3666523): `--safe-manifest`, trọng số 0,87 trong file cấu hình thay cho 0,88 trong manifest. Cả 9.966 dòng đều là Solidity từ 0.8, nên vẫn có nguy cơ dạy "0.8 là an toàn": mỗi đời chỉ được nâng tỷ lệ an toàn : lỗi lên bằng đời thấp nhất, tính sau khi tắt nhãn yếu. trainset_v2 chỉ có 2 hàm lỗi IntegerOU đã chấm ở đời mới (phần train), nên có thể rất ít dòng SAFE vào được; báo cáo in tỷ lệ này. 6.112 hàm chỉ có 2.748 cặp (hợp đồng, hàm) khác nhau, riêng `_mint`, `_transfer`, `_burn` của ERC721 mỗi hàm hơn 800 bản, nên các bản cùng tên chia nhau một trọng số.

**Pid của IntegerOU**: nhãn yếu do luật sinh ra nên chính chúng nối pid với nhãn. Làm bước nhãn yếu trước rồi đo lại pid. Báo cáo có mục `rule_fired_in_function`: AUC của "luật có bắn trong hàm" trên hàm đã chấm so với nhãn yếu, từng đời, chỉ trong train. Hàm chấm thường được chọn từ báo động của luật, nên số này có thể thấp giả; dưới 20 hàm mỗi phía thì ghi `too few`. AUC trong báo cáo tính ngay trên mẫu, nên trường nhiều giá trị như pid đọc cao hơn thật.

```
python3 -I pick_by_class/release_v24_addon/test_weak_option.py
python3 -I pick_by_class/release_v24_addon/weak_option.py --train <final_v2.3>/train.jsonl.gz --option pick_by_class/release_v24_addon/WEAK_OPTION_RULES.json --report WEAK_REPORT_RULES.json
```
Với 674.000 dòng: khoảng 1 phút và 3 GB RAM trên dòng giả ngắn; dòng thật dài hơn nên lâu hơn.

## Tái lập
`build_addon.py` dựng lại gói từ `v2.4/build_inputs/candidates.jsonl.gz` và nguồn sanctuary. `measure/` là các script đã chạy một lần để tạo ứng viên; chúng giữ nguyên đường dẫn của máy ảo. `files_read.txt.gz` liệt kê 26.927 file đã dùng: các lần đo sau không được coi chúng là chưa mở.

## 2026-12-24: 32 SAFE rows to leave out

`DROP_ROWS_2026-12-24.txt` (reasons in the `.json`): 17 IntegerOU and 15 DoS rows, 9 of them train candidates (6 IntegerOU, 3 DoS). Pass it to `merge_addon.py --exclude`.

- Cause: `measure/neg_id.py` used the path walker of PR 26, which stops after 24 paths without saying so. `LpSwap.BuyTime` has 34 paths and wraps on one that was never walked, so "z3: none can wrap" was wrong. Alerts are not affected: a missed path can only lose an alert.
- Found by the dataset-factory thread, which ran 146 of the 150 IntegerOU SAFE rows with random transactions: 11 wrapped, 1 on a first call, 10 only after another call (often an open mint).
- Recheck with every path (`measure/recheck_neg.py`): 278 rows made by `neg_id.py`, 1 wrong (the same one). 7 more could not be finished or proved and are dropped too. `neg_id.py` now walks every path (`measure/full_walk.py`) and gives no label when paths are left over.
- Limit that stays: 69 of the 132 IntegerOU rows that finished are proved only if a stored balance is below 2^128. An open mint breaks that.
- DoS, second fault: `neg_id.py` looks only at who gets paid, not at whether a stranger can write a variable that a condition of the function reads. The dataset-factory thread found two such rows (`v24_DoS_0255`, `v24_DoS_0140`). `measure/recheck_setter.py` lists, for each of the 142 DoS rows, the functions without a sender check that write a variable the row reads: 95 rows had one. Claude read these lists (the 14 train candidates in full, the others where the writer looked like a setter) and drops 11 rows as open to a stranger and 2 as doubtful. Nothing was run. The generator still has this fault: do not make new DoS SAFE rows with it.

## 2026-12-24: Timestamp at weight 0, DoS families split by hash

- Of the 275 trainable Timestamp positives only 87 read `now` / `block.timestamp` in the function the row holds. 171 read it in a helper or modifier, 17 could not be read (`measure/ts_callees.py`; 492 of 537 rows, reserved ones included, could be read and every one of them reaches the block time). `callee_code` was left empty, so whoever sees only the row cannot see the defect. The local session reports that about 89 % of graded Timestamp positives turned SAFE; it is not known yet whether those are these rows. Until then all add-on Timestamp rows have weight 0 in `APPROVAL_PROPOSAL.json`. Afterwards a positive may count only if its final slice shows the block time.
- `split_eval_train.py` splits graded DoS families, 51 for evaluation and the rest for training, by hash inside each (label, source, era) cell.

## 2026-12-24: what a grader must see

- The local session found that its own grading kits showed only the bare function. Rows graded that way (REEN_024, INT_011, DOS_D1, the 151 DoS families, FN_ENTRY, and 21 IntegerOU rows made by writing 2^256-1 into storage) have weight 0 until two graders agree on a complete page. `WEAK_OPTION_RULES.json` now has DOS_D1 off as well.
- `grading_context/NGU_CANH_CHAM.md` is the specification, with a class-by-class account of the kits behind this package. `grading_context/context_page.py` builds such pages from whole source files and marks incomplete ones.
- 42 train rows of this package had been graded on pages that lacked a helper or a modifier body (34 Reentrancy, 6 DoS, 2 IntegerOU). Graded again blind with 62 decoys (both graders right on all 62): 41 keep their label, `v24_DoS_0118` is dropped. Verdicts in `RESULT_regrade_context_2026-12-24.json`.
- `measure/recheck_setter.py` skipped modifier bodies in newer Solidity; fixed. The rerun flags 83 rows instead of 95 and finds no further row to drop.
- `grading_context/decoys.py` mixes samples with known answers into a run and checks the graders class by class; `kit.py` still decides on the whole run. The 657 samples (7 classes) are in the project files, `v2.4/goi_cham_lai.zip`, not in git. Test: `test_decoys.py [path to kit.py]`.

# rules_v11 — đo lại trước khi sửa rule (2026-12-08)

Thư mục này **không thêm rule nào**. Nó thêm ba phép đo mà toàn bộ số trong `rules_v10/RULES_*.md` đang thiếu, và nếu
thiếu thì không thể quyết định được rule nào nên nâng thành nhãn, rule nào nên bỏ, và câu "99%" nghĩa là gì.

## 1. Vì sao precision của lớp yếu đứng ở ~0,1 và sửa rule không làm nó lên

`rules_v10/measure_rules.py` tính FP = rule bắn vào một dòng có `cls == OtherLogic`. Theo `PLAN_DATASET.md:43`,
OtherLogic là "finding ngoài 10 lớp" và được **mặc định** coi là âm cứng cho cả 9 đầu ra. Không ai kiểm điều đó.
Một hàm bị audit ghi "reward accounting sai" hoàn toàn có thể đồng thời đẩy payment revert-on-fail tới địa chỉ người
khác đặt — tức là có đúng cơ chế DoS, chỉ là không ai báo.

Hệ quả số học: với rule có tần suất xuất hiện `q` trong code DeFi thường, FP ≈ `q × |OtherLogic|`. Pool OtherLogic là
2.179 dòng, dev ≈ 1.300. Quan sát trong `RULES_DoS.md`: `PUSH_OTHER` TP/FP = 23/182 → bắn trên **14%** code không nhãn.
Đó là một tần suất hoàn toàn hợp lý cho "transfer revert-on-fail tới người không phải caller" trong code thật. Nói cách
khác cột precision của các rule rộng đang **đo tần suất của pattern, không đo lỗi của rule**.

Cùng lúc tử số bị bóp: `RULES_DoS.md` ghi 180/264 dòng DoS từ audit là `DoS_logic_revert` và 71 dòng `not_DoS_by_title`
— phần lớn nhãn dương không mang cơ chế mà rule tĩnh nên bắt. `RULES_TOD.md`: 155/399 dòng TOD là Erebus
(dính MEV, không phải khuyết điểm thấy được tĩnh), 99 title "other".

Tử số nhỏ vì nhãn lệch cơ chế + mẫu số phồng vì âm chưa kiểm ⇒ precision ~0,1 là **tính chất của phép đo**, không phải
của rule. Viết thêm rule không chạm vào cả hai nguyên nhân.

## 2. Ba phép đo

| Script | Trả lời | Chi phí |
|---|---|---|
| `rule_lift.py <tag>` | tỉ số hợp lý (likelihood ratio) từng rule: `lift = P(bắn\|dương) / P(bắn\|OtherLogic)`, kèm coverage và `prec_lcb95` (Clopper–Pearson một phía) | chấm lại `findings.jsonl.gz` có sẵn, vài phút, **không chạy lại analyzer** |
| `anchor_recall.py <tag>` | recall của anchor và của unit slice trên mẫu dương, 4 mức L1–L4 | như trên |
| `neg_audit.py sample\|score` | `u` = tỉ lệ dòng OtherLogic **thật sự** có cơ chế, đo bằng review mù có nhóm đối chứng | ~60 ca/người × 2 người |

Dùng `DATASET_ROOT=<đường dẫn dataset>` nếu không chạy trên máy gốc. Thuần Python, không numpy/scipy.

### `rule_lift.py` — thay precision bằng lift
`lift` đọc là "rule này bắn trên mẫu dương nhiều gấp mấy lần so với code không nhãn". Khác biệt mà cột precision che mất:

```
TP/FP = 23/182 trên ~1.300 âm  → fpr 0,14  → lift ~4    : máy đo tần suất
TP/FP =   8/0  trên ~1.300 âm  → fpr 0,00  → lift = inf : máy phân biệt thật
```
Trong `RULES_AccessControl.md`, `ACC_OWN` là 6/0 (dev) và 2/0 (hold) — **không FP nào trên hơn nghìn âm**. Đó là rule
duy nhất trong bốn lớp yếu có hình dạng của một nhãn. `REEN` bucket "low-level call hoặc hook, target untrusted, direct"
là 4/4 và 6/2 — hình dạng tốt, nhưng n = 8 mỗi split.

Quan trọng: nhiễm bẩn âm **làm lift thấp hơn sự thật**, ngược chiều với precision. Nên lift là cận dưới dùng được ngay,
còn precision thì không.

`prec_lcb95` cho thấy ngay giới hạn cứng: 8/8 → LCB 0,688. Muốn LCB ≥ 0,99 phải có **299/299 đúng**. Không rule nào
trong repo đang gần mức mẫu đó.

### `anchor_recall.py` — phép đo mà kiến trúc pipeline dựa vào
Bốn mức lồng nhau trên mỗi dòng dương:

- **L1** có anchor **đúng lớp** trong span → đúng con số mà `RULES_*.md` gọi là recall.
- **L2** có anchor **lớp nào cũng được** trong span → vùng đã tìm đúng, lớp sai. Theo đúng thiết kế của project
  (anchor chọn vùng, model phân lớp) thì `L2 − L1` là phần dư mà một label model dùng được **không cần rule mới**.
- **L3** dòng là nhãn của một unit với `via ∈ {own_fn_entry, anchored_inside}` → tồn tại unit mà nhãn gắn vào hợp lệ.
  **Đây là con số phải ≥ 99%.** Dưới mức đó, mẫu dương không vào được train lẫn test; không model nào cứu lại.
- **L4** dòng chỉ xuất hiện trong context (`includes_lines`/`context_of`) của slice hàm khác → đúng loại lan nhãn mà
  `HANDOFF_PIPELINE_RESEARCH.md` cảnh báo; báo riêng, không cộng vào L3.

Có breakdown theo `--by source|tier|era`. `era` dùng để kiểm lối tắt pragma (`PLAN_DATASET.md` rủi ro 7.1: dương
IntegerOU chỉ 3,8% có pragma ≥ 0.8, âm 27%).

### `neg_audit.py` — gỡ nút chặn
Mẫu **mù và có đối chứng**: một nửa là dòng rule bắn, một nửa là dòng OtherLogic cùng pool mà rule **không** bắn, trộn
theo seed cố định. Người review chỉ thấy code và một câu hỏi viết theo định nghĩa lớp; không thấy rule id, không biết ca
nào thuộc nửa nào. Chấm xong ra hai số:

- `u_fired` = P(có cơ chế | rule bắn) → hệ số sửa precision của rule: `FP_hiệu_dụng = FP × (1 − u_fired)`.
- `u_notfired` = P(có cơ chế | rule không bắn) → **độ nhiễu nhãn của chính pool OtherLogic**, 2.179 dòng đang vào train
  với trọng số 0,5. Số này quan trọng hơn.

Ví dụ với `PUSH_OTHER` (TP 23, FP 182): `u_fired = 0,5` đưa precision 0,11 → 0,20; `u_fired = 0,9` đưa lên 0,56.
Không phép sửa rule nào phân biệt được ba thế giới đó. Chỉ đọc code mới phân biệt được.

Giao thức: 2 người review độc lập + người thứ ba phân xử, báo Cohen's κ, `UNSURE` **không** quy thành NO
(theo `RULES_WEAK_LABELS_99_PLAN.md` §6.3).

## 3. Thứ tự việc, và việc gì nên bỏ

1. `rule_lift.py` trên `baseline_v9` và các tag v10 đã có. Không cần dữ liệu mới. Ra bảng lift/coverage/LCB.
2. `anchor_recall.py`. Nếu L3 < 0,99 thì mọi tranh luận về rule là thứ yếu: đang mất mẫu ở tầng slicer.
3. `neg_audit.py` cho 3 rule family rộng nhất (`DOS_V10_PUSH_OTHER`, `TOD_NODEADLINE`/`NOBOUND`, `ACC_V10_OBJ`) và cho
   chính pool OtherLogic. 60 ca × 2 người. Sau bước này mọi số trong `RULES_*.md` mới đọc được.
4. Sửa **nhãn**, không sửa rule, ở hai chỗ đã có proposal sẵn: `relabel_dos_v1` (71 dòng `not_DoS_by_title`) và bỏ 155
   dòng Erebus khỏi TOD dương. Hai việc này dịch chuyển DoS/TOD mạnh hơn bất kỳ rule mới nào.
5. Bỏ **DoSGas (18 dương) và CallToUnknown (10 dương)** khỏi taxonomy headline. Với n = 10, khoảng tin cậy rộng hơn
   khoảng [0,1]; không đo được gì. Giữ hai lớp này ở dạng anchor-only và báo CL8 + 2 lớp anchor.
6. Chỉ sau đó mới tới rule: duy nhất các bucket hẹp có `fpr ≈ 0`, và đưa vào qua label model
   (`RULES_WEAK_LABELS_99_PLAN.md` §5), không phải OR-vote.

## 4. "99%" nên là con số nào

Không đạt được và không bảo vệ được: **99% accuracy hoặc macro-F1 trên CL10** với bộ nhãn hiện tại. Kết luận này đã có
trong `RULES_WEAK_LABELS_99_PLAN.md` và các phép đo ở đây chỉ làm nó cụ thể hơn: hai lớp không đủ mẫu để đo, bốn lớp có
nhãn lệch cơ chế, pool âm chưa kiểm.

Ba con số **đo được**, xếp theo độ vững:

| Phát biểu | Đo bằng | Khả thi |
|---|---|---|
| **L3 ≥ 99%**: slicer không làm mất mẫu dương nào | `anchor_recall.py` | Cao. Đây là claim cấp tầng, đúng với kiến trúc pipeline, và nên là headline 99 |
| **precision ≥ 99% (LCB95) tại coverage công bố**, cho 1–3 bucket hẹp | `rule_lift.py` + `neg_audit.py` | Cần 299 ca sạch mỗi bucket. Hiện `ACC_OWN` có 8 |
| **Model: per-class P/R/F1 + PR-AUC + MCC, có CI, tách theo era** | ablation §6 của research handoff | Đây là số phải báo; sẽ không phải 99 |

Còn một đường đạt 99 mà tôi khuyên **không** đi: nhị phân vulnerable/không trên tập curated cân bằng, chia ngẫu nhiên
theo dòng. Đó chính là nơi các con số 99 trong tài liệu sinh ra, và cũng chính là con số mà Chakraborty (TSE 2021,
precision VulDeePecker 86,9% → 11,12%) và Risse & Böhme (USENIX Sec 2024) đã chứng minh là sụp. Repo này đã chủ động
chống leakage ở mọi tầng; publish con số đó sẽ phá chỗ mạnh nhất của chính nó.

# Kết quả bước 1: đo anchor recall và lift của rule trên nhãn cấp dòng độc lập (2026-12-08)

Đo trên **SmartBugs-curated** (143 contract, 168 hàm có nhãn cấp dòng, `vulnerabilities.json`, commit `230e649`).
Bộ này được chính `rules_v10/RULES_Reentrancy.md §6.2` xếp là check set để lấy số, và `HANDOFF.md §5` cấm dùng để train.
Script chỉ đọc nó.

Chạy lại:
```
SOLC_BIN_DIR=<thư mục solc> ./pick_by_class/rules_v11/run_ext_smartbugs.sh --bench <smartbugs-curated> --out-tag sbcurated --map-variant spec
```
```
SOLC_BIN_DIR=<thư mục solc> RULES_V10=1 ./pick_by_class/rules_v11/run_ext_smartbugs.sh --bench <smartbugs-curated> --out-tag sbcurated_v10 --map-variant spec
```

**Fidelity đã kiểm:** cùng môi trường này chạy `DemoBank.sol` ra solc 0.4.24 và 13 anchor với đúng 9 lớp mà
`pick_by_class/demo/README_AGENTS.md` đã ghi lại. 143/143 contract compile thành công (142 full AST, 1 parse-only).

**Vì sao phép đo này không bị nhiễm train:** analyzer là rule, không học. Anchor recall vì vậy miễn nhiễm với chuyện
1.313 dòng `HOLD_reserved_overlap_v1` có trùng benchmark hay không. Đây là phép đo sạch nhất có thể lấy được ở tầng anchor.

---

## 1. Anchor recall (L1 = có anchor **đúng lớp** trong span hàm)

| Lớp | npos | map v9 | map spec | map spec + `RULES_V10=1` |
|---|---:|---:|---:|---:|
| UnusedReturn | 67 | 1,000 | 1,000 | **1,000** |
| Reentrancy | 31 | 0,968 | 0,968 | **0,968** |
| AccessControl | 21 | 0,714 | 0,714 | **0,762** |
| IntegerOU | 21 | 1,000 | 1,000 | **1,000** |
| Timestamp | 17 | 0,353 | 0,882 | **0,882** |
| DoS | 6 | 0,667 | 1,000 | **1,000** |
| TOD | 5 | 0,800 | 0,800 | **0,800** |
| **ALL L1** | **168** | **0,875** | **0,940** | **0,946**  (Wilson95 [0,90; 0,97]) |
| **ALL L2** | 168 | 0,958 | 0,958 | **0,970** |

Cổng trong `HANDOFF_PIPELINE_RESEARCH §10.2` là L1 ≥ 0,95. Đang ở **0,946** — coi như đạt ở mức điểm, chưa đạt ở cận dưới CI.

## 2. Phát hiện 1: +6,5 điểm L1 chỉ bằng sửa class map, không cần rule nào

`class_map_v9_proposal.py:8` đang là `BadRandomness → Timestamp_if_time_source_else_None`, tức chỉ nhận lớp
Timestamp khi dòng anchor có `now`/`block.timestamp`.

Đo được: `RAND_001` bắn **đúng dòng ở cả 10/10 ca `bad_randomness`**, nhưng vì các dòng đó dùng `blockhash` /
`block.number` / `block.difficulty`, lớp bị resolve thành `None` và anchor **bị loại bỏ**. Ví dụ đã kiểm:

```
bad_randomness/blackjack.sol      span 15-22   L21  BadRandomness -> cls=None  pid=RAND_001
bad_randomness/old_blockhash.sol  span 32-41   L35  BadRandomness -> cls=None  pid=RAND_001
bad_randomness/lottery.sol        span 34-51   L38  BadRandomness -> cls=None  pid=RAND_001
```

Đây **không phải** lỗi phát hiện, và cũng không phải quyết định có chủ ý: nó **lệch với spec của chính project**.
`RULES_WEAK_LABELS_99_PLAN §4.9` định nghĩa `TS_RANDOMNESS` = "block metadata → hash/modulo → winner/amount".
Class map hẹp hơn spec. Sửa map cho khớp spec (biến thể `--map-variant spec`): Timestamp **0,353 → 0,882**.

Tương tự DoS: 2 miss là `GAS_G1`/`GAS_006` → DoSGas, trong khi SmartBugs chỉ có một category `denial_of_service`
không tách DoS/DoSGas. Gộp lại khi chấm trên bộ không tách: DoS **0,667 → 1,000**.

Tổng cộng hai điều chỉnh ánh xạ: **L1 0,875 → 0,940**, không sửa một rule nào.

## 3. Phát hiện 2: rule mạnh nhất của hệ thống đang bị tắt

`RULES_V10=1` mặc định off. Bật lên, trên nhãn cấp dòng độc lập:

| Rule | TP | FP | recall | fpr | lift | prec | LCB95 |
|---|---:|---:|---:|---:|---:|---:|---:|
| **`REEN_V10_R1@call.user`** | **27** | **1** | 0,871 | 0,0010 | **898** | **0,964** | **0,841** |
| `EXC_006` | 16 | 1 | 0,239 | 0,0010 | 238 | 0,941 | 0,750 |
| `EXC_007` | 51 | 13 | 0,761 | 0,0131 | 58 | 0,797 | 0,697 |
| `RAND_001` | 12 | 15 | 0,706 | 0,0144 | 49 | 0,444 | 0,280 |
| `ACC_OWN` | 8 | 9 | 0,381 | 0,0086 | 44 | 0,471 | 0,260 |
| `ACC_V10_ACVAR` | 4 | 10 | 0,190 | 0,0096 | 20 | 0,286 | 0,104 |
| `INT_011` | 17 | 97 | 0,810 | 0,0932 | 9 | 0,149 | 0,097 |

fpr tính trên 1.031–1.057 hàm không có nhãn của lớp đó.

**Đối chiếu với số trên trainset riêng.** `RULES_Reentrancy.md §7` đo v10 trên trainset: recall 0,67/0,41 —
precision **0,10/0,06**. Cùng bộ rule, trên nhãn cấp dòng độc lập: precision **0,964**, lift **898**.

Đây là bằng chứng thực nghiệm cho chẩn đoán ở `README.md §1`: **bộ rule không yếu — nó đang bị đo bằng bộ nhãn
có cơ chế khác với cơ chế nó bắt.** SmartBugs là reentrancy cổ điển (`call.value` + ghi state sau call), đúng thứ
`REEN_V10_R1` nhắm vào. Reentrancy trong trainset là reentrancy protocol hiện đại, mà `RULES_Reentrancy.md` đã kết
luận là "cùng hình dạng tĩnh với code an toàn".

## 4. Phát hiện 3: 10 rule chỉ sinh FP, không TP nào

| Rule | FP | Rule | FP |
|---|---:|---|---:|
| `REEN_V10_CALLONLY` | 54 | `INT_003` | 15 |
| `DOS_V10_PUSH_ADMIN` | 34 | `DOS_V10_PUSH_USER` | 8 |
| `GAS_GFB` | 28 | `REEN_V10_BENIGN_ADM@typed.admin.via` | 7 |
| `GAS_002` | 16 | `GAS_005` | 6 |
| | | `ACC_015`, `RET_001` | 5, 5 |

`DOS_V10_PUSH_ADMIN` và `DOS_V10_PUSH_USER` ra 0 TP ở đây, khớp với kết luận của `RULES_DoS.md` rằng push rules là
anchor chứ không phải nhãn. Những rule này nên là anchor-only, không bao giờ sinh weak label.

## 5. 9 miss thật còn lại, đã khoanh vùng

| Lớp | n | Ca | Nguyên nhân |
|---|---:|---|---|
| AccessControl | 5 | `arbitrary_location_write_simple`, `mapping_write`, `parity_wallet_bug_2`, `wallet_02_refund_nosub`, `wallet_04_confused_sign` | khớp đúng 4 dạng mà `RULES_AccessControl.md` "Missed-case analysis" đã mô tả |
| Timestamp | 2 | `smart_billions` (2 span) | |
| Reentrancy | 1 | `modifier_reentrancy` | reentrancy qua modifier; `PIPELINE_CODE_STUDY §7.11`: modifier không inline vào PDG |
| TOD | 1 | `eth_tx_order_dependence_minimal` | cần cặp writer→reader liên hàm (`RULES_TOD.md` "Next": TOD-01) |

`FibonacciBalance.sol` (AccessControl) có `ACC_DLG`+`CallToUnknown` bắn trong span nhưng ở mức `--map-variant spec`
vẫn là L1 hit, nên không nằm trong 9 ca trên.

**Để L1 lên 0,99 thì toàn bộ việc nằm ở AccessControl.** 5 trong 9 miss là lớp này, và 3 trong 5 là wallet
(`parity_wallet_bug_2`, `wallet_02`, `wallet_04`) — tức authorization theo logic nghiệp vụ, không có guard nào để thiếu.

## 6. Giới hạn của kết quả này

1. 100% là Solidity 0.4.x (solc chọn: 0.4.24×47, 0.4.19×34, 0.4.25×15, 0.4.18×11, 0.4.23×10, còn lại 0.4.11–0.5.0).
   Không nói gì về generalization lên 0.8+, custom errors, proxy/hook/DeFi hiện đại.
2. n nhỏ theo lớp: DoS 6, TOD 5. CI của chúng rất rộng, đừng đọc như điểm.
3. Hàm không có nhãn **không phải** âm đã kiểm — cùng cảnh báo như pool OtherLogic. Vì vậy `fpr` là cận trên và
   `lift` là cận dưới. L1/L2 thì không phụ thuộc pool âm chút nào, nên đó là hai con số đáng tin nhất ở đây.
4. Một số ca là textbook/synthetic, không đại diện audit thật.

## 7. Việc tiếp theo, theo đúng thứ tự đã chốt

Bước 1 đã xong ở phần đo được mà không cần dữ liệu riêng. Phần còn lại của bước 1 — `rule_lift.py` và
`anchor_recall.py` trên trainset riêng — cần máy có dữ liệu. Ba việc rút ra từ kết quả này, xếp theo tỉ lệ
lợi ích/chi phí:

1. **Sửa `class_map_v9_proposal.ANCHOR` cho khớp `RULES_WEAK_LABELS_99_PLAN §4.9`.** Một dòng. +6,5 điểm L1 đã đo.
   Lưu ý: file này là "single mapping source" mà `label_unified_v9` import, nên sửa nó đổi cả nhãn lẫn eval —
   phải chạy lại trainset build và báo delta.
2. **Bật `RULES_V10=1` cho nhánh Reentrancy, nhưng chỉ bucket `R1@call.*`,** và demote `REEN_V10_CALLONLY` (0/54)
   xuống anchor-only. Rule này là ứng viên nhãn tốt nhất đang có: prec 0,964, LCB95 0,841 tại n=28.
   Muốn công bố "99% precision" thì cần ~299 ca sạch; LCB 0,841 ở n=28 chưa đủ, nhưng lift 898 đã đủ để dùng làm
   weak label có trọng số cao trong label model.
3. **Demote 10 rule TP=0** thành anchor-only trước khi chúng sinh thêm nhãn yếu.

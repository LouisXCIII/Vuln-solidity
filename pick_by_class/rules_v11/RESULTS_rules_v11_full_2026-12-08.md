# RULES_V11=1 — đo full ba benchmark, OFF so với ON

Ngày: 2026-12-08. Cờ gắn tại `vulnerability_analyzer.py` (`_detect_v11`), **mặc định tắt**.
Flags: `RULES_V10=1 RULES_V11=1` cộng bộ cờ production trong `run_ext_smartbugs.sh`.
Report lưu ở `pick_by_class/rules_v11/v11_on/ext_report_{sb,ds,sz}.json`.

## 0. Kiểm tra an toàn: cờ tắt là thật tắt

Chạy lại SmartBugs-curated với `RULES_V11` không đặt, so với report đã commit
(`sbcurated_v10/ext_report_spec.json`): **0 luật nào khác số, mọi per-class count trùng khớp.**
Các khoá chênh lệch chỉ là bookkeeping thêm vào sau (`ann_unplaceable`, dict rỗng cho
CallToUnknown/DoSGas — hai lớp có 0 positive ở đó), không phải đếm.

---

## 1. SmartBugs-curated (168 ca, 143 contract)

| lớp | npos | OFF L1 | **ON L1** | +ca |
|---|---:|---:|---:|---:|
| AccessControl | 21 | 0.762 | **0.857** | +2 |
| UnusedReturn | 67 | 1.000 | 1.000 | 0 |
| Reentrancy | 31 | 0.968 | 0.968 | 0 |
| IntegerOU | 21 | 1.000 | 1.000 | 0 |
| Timestamp | 17 | 0.882 | 0.882 | 0 |
| DoS | 6 | 1.000 | 1.000 | 0 |
| TOD | 5 | 0.800 | 0.800 | 0 |
| **ALL** | **168** | **0.946** | **0.958** | **+2** |

## 2. DAppSCAN (745 ca, input đã làm sạch)

| lớp | npos | OFF L1 | **ON L1** | +ca |
|---|---:|---:|---:|---:|
| **AccessControl** | 53 | 0.075 | **0.566** | **+26** |
| **Reentrancy** | 129 | 0.349 | **0.442** | **+12** |
| IntegerOU | 155 | 0.658 | 0.658 | 0 |
| DoSGas | 112 | 0.589 | 0.589 | 0 |
| UnusedReturn | 103 | 0.583 | 0.583 | 0 |
| TOD | 89 | 0.315 | 0.315 | 0 |
| Timestamp | 69 | 0.812 | 0.812 | 0 |
| DoS | 24 | 0.500 | 0.500 | 0 |
| CallToUnknown | 11 | 0.545 | 0.545 | 0 |
| **ALL** | **745** | **0.509** | **0.560** | **+38** |

AccessControl 0.566 = dev 0.606×33 + hold 0.500×20 = 30/53 — khớp đúng hai nửa split.
(Trùng với "ceiling 30/53" trong docstring `acc_v11` là **tình cờ số học**; chưa kiểm hai
tập 30 đó có trùng nhau hay không.)

## 3. Salzano (2,631 ca)

| lớp | npos | OFF L1 | **ON L1** | +ca |
|---|---:|---:|---:|---:|
| **AccessControl** | 86 | 0.500 | **0.698** | **+17** |
| **Reentrancy** | 87 | 0.791 | **0.805** | **+1** |
| IntegerOU | ~1110 | 0.968 | 0.967 | 0 |
| Timestamp | ~730 | 0.963 | 0.963 | 0 |
| UnusedReturn | ~358 | 0.949 | 0.950 | 0 |
| DoS | 242 | 0.942 | 0.942 | 0 |
| TOD | 14 | 0.357 | 0.357 | 0 |
| **ALL** | 2,631 | **0.937** | **0.944** | **+18** |

Run ON của Salzano **bị dừng khi hết giới hạn 2 giờ** ở 2080/2182 file (mức timeout nền
tối đa, nên không chạy lại). Cache findings được ghi dần nên khôi phục được: 2,096 bản ghi
nguyên vẹn, ghi lại sạch, rồi `ext_measure` tự đọc lại cache (`:459` "reusing") và chỉ chạy
phần scoring. Cache ON có 2,094 file so với 2,061 của OFF, **nhiều hơn**, nên không mất gì.

npos chênh nhẹ giữa hai cột (1114 vs 1110…) vì ON phân tích thêm 33 file. Để chứng minh
không hồi quy một cách chặt chẽ, `cmp_off_on.py` tính lại cả hai trên **đúng 2,061 file
chung**: **chênh lệch bằng 0 cho IntegerOU, Timestamp, UnusedReturn, DoS, TOD**; +17
AccessControl, +1 Reentrancy. Đó mới là bằng chứng không hồi quy, không phải bảng trên.

---

## 4. Giá phải trả

Tỉ lệ nổ trên negative pool, đo trên 2,061 file chung của Salzano:

| lớp | OFF | ON | lần |
|---|---:|---:|---:|
| AccessControl | 0.0093 (372/40,145) | 0.0425 (1,705/40,145) | ×4.6 |
| Reentrancy | 0.0333 (1,338/40,145) | 0.0360 (1,446/40,145) | ×1.08 |

Reentrancy gần như miễn phí. AccessControl đắt gấp 4.6 lần — đổi lấy +17 ca trên Salzano
và +26 trên DAppSCAN.

## 5. Tích hợp đúng: `_detect_v11` khớp số đo độc lập

`measure_acc_v11.py` chạy luật trực tiếp trên span đã cache dự đoán Salzano
0.500 → **0.698, +17**. Analyzer sau khi gắn cờ cho **đúng 0.698, +17**. Reentrancy cũng
khớp (0.791 → 0.802/0.805, +1). Nên phần gắn dây là trung thực với phép đo.

Nhưng **attribution theo từng pid thì đổi**: `ACC_V11_TXORIGIN` đo độc lập được 31 TP
(lift 326) còn qua analyzer chỉ 3 TP (lift 88.0). Nguyên nhân là pid trùng dòng với anchor
v10 sẵn có (28/31 TP của nó đã có anchor v10) và bị khử trùng theo dòng. Tổng hợp L1 không
đổi nên không ảnh hưởng quyết định nào, nhưng **không được đọc bảng per-rule sau tích hợp
như bảng per-rule độc lập**.

## 6. Hai luật cần xem lại

**`ACC_V11_PRIV_UPGRADE` — nên bỏ.** Gộp hai benchmark: 1 TP / 104 FP
(DAppSCAN 0 TP / 96 FP; Salzano 1 TP / 8 FP, lift 62.4). Gộp lại recall 0.0072,
fpr 0.0017, **lift ≈ 4.2**. Bỏ nó mất nhiều nhất 1 ca trong 139 và tiết kiệm 104 FP.
Bằng chứng ở §4 của `RESULTS_accesscontrol_v11` chỉ dựa vào Salzano, giờ DAppSCAN phủ định.

**`ACC_V11_PRIV_FUNDS` trên tập sách giáo khoa thì kém.** Trên SmartBugs-curated nó cho
lift **2.6** (4 TP / 76 FP, fpr 0.073) so với 10.0 trên cả DAppSCAN và Salzano — vì tập đó
gồm contract nhỏ kiểu withdraw nên "chuyển quỹ ra" nổ khắp nơi. Nó vẫn mua +2 ca ở đó,
nhưng nếu trainset nghiêng về mã kiểu sách giáo khoa thì luật này phải xét lại.

**`REE_V11_CEI_TOKEN` trên SmartBugs-curated: 0 TP / 13 FP** — Reentrancy ở đó đã 0.968,
không còn gì thêm, chỉ thêm nhiễu.

## 7. Cảnh báo về L2

L2 của **mọi** lớp đều tăng sau khi bật cờ (DAppSCAN: DoS 0.792→0.875, UnusedReturn
0.825→0.864, TOD 0.629→0.663, Reentrancy 0.713→0.822). Đó là vì L2 tính "có anchor **bất kỳ
lớp nào** trong span" — thêm anchor thì L2 tự tăng, **không** phải bắt đúng lớp hơn.
Sau v11, L2 là chỉ số yếu hơn trước; chỉ nên đọc L1.

## 8. Bước tiếp

1. Bỏ `ACC_V11_PRIV_UPGRADE` khỏi `KEEP`, đo lại (dự kiến −1 ca Salzano, −104 FP).
2. Quyết định có bật `RULES_V11` trong `expand_v1/build_trainset_slices.py` hay không —
   AccessControl được +26/+17 ca nhưng fpr ×4.6, tức nhiều slice AccessControl phải gán nhãn hơn.
3. Bỏ veto `lock` ở `reentrancy_v2.py:850` (đổi `return []` thành anchor tier C) — còn đáng
   thêm 12–16% miss Reentrancy mà v11 chưa với tới.

---

## 9. Vì sao chưa đạt trên mẫu thật — phân rã có số

Phân rã 328 miss của run `RULES_V11=1` trên DAppSCAN:

| | số | % |
|---|---:|---:|
| **sai lớp** (L2 bắt được vùng, L1 không) | **184** | **56%** |
| không có anchor nào | 144 | 44% |

Theo từng lớp, tỉ lệ sai-lớp: Reentrancy 68%, UnusedReturn 67%, DoSGas 61%,
Timestamp 54%, TOD 51%, AccessControl 48%, IntegerOU 38%, CallToUnknown 0%.

**Hỏng chính trên mã thật là gọi sai tên lỗ hổng trong một vùng mà pipeline ĐÃ tìm
thấy, không phải không tìm thấy.** L2 = 0.807 so với L1 = 0.560.

### Nguyên nhân, theo thứ tự đã đo được

1. **Sai lớp (56% miss).** Vùng đúng, nhãn sai.
2. **Từ vựng gắn với idiom 0.4.x (44% miss).** Đo cụ thể: `EXC_007` recall 0.761 trên
   SmartBugs-curated so với **0.010** trên DAppSCAN, vì nó chỉ khớp
   `.send/.call/.delegatecall/.callcode`, còn SWC-104 trong mã hiện đại là một boolean
   ERC-20 `transfer`/`approve` bị bỏ qua. `RET_001` thì ngược lại: 0 TP trên
   SmartBugs-curated, 49 TP trên DAppSCAN (lift 28.1).
3. **Định nghĩa nhãn khác nhau.** 23/53 annotation AccessControl nằm trên hàm **đã có
   guard** — auditor dùng SWC-105 cho cả phát hiện centralization. Luật "thiếu guard"
   không thể thắng ở đó theo chính định nghĩa của nó.
4. **Veto cứng trong code.** `reentrancy_v2.py:850` trả `[]` cho **cả hàm** khi có modifier
   khoá; `:846` trả `[]` cho mọi hàm `view`. Chiếm 16% miss dev / 12% miss hold của Reentrancy.
5. **Thuộc tính ngữ nghĩa, không phải hình chữ.** Miss TOD còn lại là admin setter đổi
   tham số mà tx pending phụ thuộc, đua vị trí proposal queue, đường exchange phụ thuộc
   giá — cần DFG, không thêm regex nào bắt được.
6. **83/948 file không sinh được AST**, mất 520 trong 6 268 dòng annotation (8%).

### Đã loại trừ, mỗi cái đều đo

| giả thuyết | bằng chứng loại trừ |
|---|---|
| phiên bản Solidity (era) | file `lt08` L1 0.462 vs `ge08` 0.524 |
| class map sai | `clsNone` = 0% ở **mọi** lớp |
| **chất lượng AST** | parse-only L1 **0.547** vs biên dịch đầy đủ **0.527** (n=129) — không phân biệt được, bản biên dịch còn hơi thấp hơn |
| comment SWC chèn trong input | làm sạch chỉ đổi 4 ca trong 745 |

### Gốc rễ, một câu

Bộ rule được dựng và chỉnh trên các corpus mẫu, nơi nhãn là **thực thể được tạo ra** của
một lỗ hổng; còn nhãn DAppSCAN là **phát hiện của auditor** về protocol thật — khác idiom,
khác định nghĩa, và thường là thuộc tính thứ tự/ngữ nghĩa chứ không phải hình chữ.

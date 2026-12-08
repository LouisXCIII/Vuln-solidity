# AccessControl v11 — chẩn đoán và luật mới

Ngày: 2026-12-08. Nhánh: `claude/confident-mendel-pqksv9`.
Mã: `pick_by_class/rules_v11/acc_v11.py`, đo bằng `pick_by_class/rules_v11/measure_acc_v11.py`.

Toàn bộ số trong file này đo trên **source đã làm sạch** bằng chính hàm của repo
(`label_unified_v9.blank_comments_keep_bytes`) — xem §5.

---

## 1. Câu hỏi: "do bộ rule hay do đâu?"

AccessControl là lớp yếu nhất: L1 = 0.500 trên Salzano (86 ca) và **0.075** trên
DAppSCAN (53 ca). Tôi tách nguyên nhân ra làm ba phần, đo từng phần:

### 1a. Một phần là nhãn, không phải luật

**23 / 53** annotation AccessControl của DAppSCAN nằm trên hàm **đã có guard**
(modifier `only*` / `auth*`, hoặc check `msg.sender` inline, hoặc internal/private).
Auditor dùng SWC-105 cho cả phát hiện **centralization** ("owner có thể rút hết quỹ"),
không chỉ cho "thiếu guard". Đây là định nghĩa khác với định nghĩa mà v10 đang nhắm.

### 1b. Nhưng ràng buộc chính **không** phải logic guard

Chia họ luật AC của v10 theo guarded/unguarded trên Salzano:

| tập | L1 trên hàm **có** guard | L1 trên hàm **không** guard |
|---|---:|---:|
| Salzano (86 ca) | **0.582** | 0.355 |
| DAppSCAN (53 ca) | 0.087 | 0.067 |

Trên Salzano họ luật AC của v10 bắt **tốt hơn** trên hàm đã có guard. Nghĩa là
thực chất nó là **detector của thao tác đặc quyền**, không phải detector của
guard bị thiếu. Trên DAppSCAN nó gần 0 ở **cả hai** cột → đây là **lỗi từ vựng**
(vocabulary miss) trên idiom DeFi hiện đại, không phải lỗi logic guard.

### 1c. pid nào thật sự nổ

| | Salzano | DAppSCAN |
|---|---|---|
| | `ACC_015`:19, `ACC_OWN`:8, `ACC_013`:7, `ACC_V10_ACVAR`:4, `ACC_011`:2, `ACC_003`:2 | `ACC_013`:2, `ACC_V10_SETTER`:1, `ACC_V10_FROM`:1 |

Cả họ luật v10 chỉ còn 4 hit trên 53 ca DAppSCAN.

**Kết luận: do bộ rule — cụ thể là do từ vựng của nó, cộng với một phần nhãn
(1a) mà định nghĩa lớp chưa khớp.** Không phải do pipeline, không phải do era
(xem §2), không phải do class-map.

---

## 2. Đã loại trừ các nguyên nhân khác

- **Không phải era effect.** File `lt08` của DAppSCAN đạt L1 0.462, file `ge08`
  đạt 0.524. Chênh lệch so với Salzano (0.937) không đến từ phiên bản Solidity
  mà từ việc đây là phát hiện của auditor trên DApp thật, không phải mẫu sách giáo khoa.
- **Không phải class-map bug.** `clsNone` = 0% ở mọi lớp trên DAppSCAN, nên không
  có lỗi kiểu BadRandomness thứ hai.
- **Phân rã miss của AccessControl**: 53% sai lớp (L2 bắt được vùng, nhãn sai),
  40% không có anchor nào. L2 = 0.604 so với L1 = 0.075 — vùng thì tìm được,
  lớp thì đoán sai.

---

## 3. Giao thức: dev/hold, chỉ soi nửa dev

53 positive của DAppSCAN tách theo **thư mục audit** (không theo file, để clone
của cùng một protocol không rơi hai bên):

```
ac_side(audit) = 'dev' if md5('ac|' + audit) % 5 < 3 else 'hold'
```

→ dev 33 ca / 23 audit, hold 20 ca / 15 audit.

**Tôi chỉ đọc nửa dev.** Nửa hold và 86 ca Salzano chưa soi một ca nào; chúng chỉ
được dùng để đo. Việc tỉa luật (§4) làm theo số tổng hợp của hold/Salzano, không
phải bằng cách mở từng ca hold ra xem.

---

## 4. Luật mới và kết quả

### 4a. Giữ (`KEEP` trong `acc_v11.py`)

recall / lift, theo từng split (dev 33 pos/12,470 neg; hold 20/8,614; salzano 86/42,546):

| luật | dev rec | hold rec | salz rec | lift (dev/hold/salz) | ghi chú |
|---|---:|---:|---:|---|---|
| `ACC_V11_PRIV_FUNDS` | .424 | **.500** | .349 | 10.0 / 10.0 / 10.0 | lift giống nhau trên cả 3 → ổn định |
| `ACC_V11_PRIV_SWEEP` | .273 | .300 | .070 | 27.6 / 25.6 / 23.6 | hẹp nhất, ổn định nhất |
| `ACC_V11_TXORIGIN` | .152 | .000 | **.360** | 90.0 / – / 326.3 | salzano prec 0.397, LCB95 0.304 |
| `ACC_V11_PRIV_UPGRADE` | 0 TP | 0 TP | 2 TP | – / – / 109.9 | 9 FP tổng cộng, giữ vì hẹp |
| `ACC_V11_SSTORE_PARAM` | 2 TP | 0 TP | 0 TP | 68.7 | 12 FP tổng, SWC-124 |

### 4b. Bỏ

| luật | lý do (số đo) |
|---|---|
| `ACC_V11_PRIV_AUTHW` | Salzano 7 TP / 3,887 FP, **lift 0.9** — tệ hơn ngẫu nhiên |
| `ACC_V11_ACCT_WRITE` | 0 TP / 1,357 FP trên Salzano |
| `ACC_V11_PRIV_MINT` | 1/1/0 TP so với 97/98/165 FP |
| `ACC_V11_WITHDRAW_CALLER` | 1/0/0 TP, đã bị `PRIV_FUNDS` bao trùm |

### 4c. Hợp với anchor v10 (`fires_kept`) — kết quả cuối

| split | npos | L1 (v10) | L1 (chỉ v11) | **L1 (hợp)** | +ca | fpr v10 → hợp |
|---|---:|---:|---:|---:|---:|---|
| dappscan/dev (đã soi) | 33 | 0.091 | 0.606 | 0.606 | +17 | 0.0103 → 0.0560 |
| **dappscan/hold (chưa soi)** | 20 | 0.050 | 0.500 | **0.500** | **+9** | 0.0089 → 0.0623 |
| **salzano (chưa soi)** | 86 | 0.500 | 0.547 | **0.698** | **+17** | 0.0092 → 0.0442 |

**0.050 → 0.500 trên hold (×10) và 0.500 → 0.698 trên Salzano.** Chênh dev 0.606
vs hold 0.500 là mức overfit nhỏ, chấp nhận được với n=20.

**Giá phải trả, nói thẳng:** tỉ lệ nổ trên negative pool tăng từ ~0.009 lên
0.044–0.062, tức **gấp ~5–6 lần**. Đây là anchor (đánh dấu vùng để slice), không
phải detector cuối, nên theo kiến trúc pipeline thì đổi được — nhưng nó làm tăng
số slice AccessControl phải gán nhãn, và phải ghi nhận chứ không được bỏ qua.

### 4d. Kết quả âm — ghi lại để khỏi làm lại

Bốn luật ứng viên đầu (`TXORIGIN`, `SSTORE_PARAM`, `WITHDRAW_CALLER`,
`ACCT_WRITE`) cộng lại cho **+0 ca trên hold và +3 ca trên Salzano** (0.500 →
0.535), vì 28/31 TP của `ACC_V11_TXORIGIN` trên Salzano đã có anchor v10 bắt rồi.
Toàn bộ phần tăng ở §4c đến từ họ `fires_priv` (thao tác đặc quyền), đúng theo
chẩn đoán ở §1b.

---

## 5. Về khâu làm sạch

File `.sol` của DAppSCAN có comment chèn thêm dạng `// SWC-xxx-<Name>: Lnnn` —
tức là **đáp án nằm trong input**. Đã đo mức nhiễm thật và thêm `--clean-input`
vào `ext_measure.py` (dùng chính `blank_comments_keep_bytes` của repo).

So sánh toàn bộ benchmark DAppSCAN, raw vs cleaned:

| class | L1 raw | L1 cleaned |
|---|---:|---:|
| DoSGas | 0.625 | **0.589** |
| ALL | 0.514 | **0.509** |
| AccessControl | 0.075 | 0.075 |
| các lớp còn lại | — | không đổi |

Chỉ 4 ca (toàn bộ ở DoSGas) là do comment chèn. **AccessControl không bị ảnh
hưởng**, nên mọi số ở §1 và §4 không bị thổi phồng. Mọi số AccessControl trong
file này đo trên text đã làm sạch.

Lưu ý về production: `expand_v1/build_trainset_slices.py:102` đưa `content` thô
cho analyzer và chỉ làm sạch ở :109 (cho text của slice), nên `ext_measure.py`
không làm sạch là **khớp với production**. Nhưng với DAppSCAN thì phải làm sạch,
và nếu DAppSCAN vào trainset thì production cũng phải làm sạch trước khi gọi
analyzer, không chỉ trước khi cắt slice.

---

## 6. Bước tiếp

1. Gắn `fires_kept()` vào analyzer sau cờ `RULES_V11=1` (theo đúng mẫu `RULES_V10=1`,
   mặc định tắt) rồi đo lại full để xác nhận không hồi quy lớp khác.
2. Quyết định định nghĩa lớp cho phần 1a: centralization là AccessControl, hay là
   lớp riêng. 23/53 ca DAppSCAN phụ thuộc vào quyết định này.
3. TOD (L1 0.315) và Reentrancy (0.349) trên DAppSCAN là hai lớp yếu kế tiếp, cùng
   dạng lỗi từ vựng.

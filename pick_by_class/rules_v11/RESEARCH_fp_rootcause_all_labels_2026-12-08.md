# Truy nguyên FP trên TẤT CẢ các nhãn — phương pháp, bản đồ, và ba kết quả

Ngày: 2026-12-08. Benchmark: DAppSCAN (sạch) + Salzano, `RULES_V10=1 RULES_V11=1`.

---

## 0. Trước khi "sửa FP": mỗi FP phải được phân loại, vì ba loại cần xử lý NGƯỢC nhau

"FP" trong mọi phép đo của repo = luật nổ trong hàm **không có annotation của lớp đó**. Đó **không**
đồng nghĩa FP thật: auditor không annotate mọi thứ. Ba loại:

| loại | nghĩa | xử lý đúng |
|---|---|---|
| **FP thật** | cơ chế không có mặt | veto → tăng precision |
| **TP chưa annotate** | cơ chế có mặt, auditor không ghi | **veto là phá recall** |
| **lệch định nghĩa** | cơ chế có, nhãn nghĩa khác | rule không chữa được; phải sửa taxonomy |

Loại thứ ba đã gặp **ba lần** trong phiên này: AccessControl centralization (23/53 annotation nằm trên
hàm đã có guard), `safeApprove` trả void nhưng bị auditor đánh dấu, và TOD (44% hàm có annotation
**không có external call nào**, nên định nghĩa Securify2 áp được ≤7%).

Bỏ qua bước phân loại này là lý do một "cải tiến" có thể làm hỏng recall mà bảng precision vẫn đẹp.

---

## 1. Bản đồ khối lượng FP — 12 pid chiếm 72%

Tổng **11,662 FP** trên DAppSCAN.

| # | class | pid | TP | FP | prec | % FP | cộng dồn |
|---|---|---|---:|---:|---:|---:|---:|
| 1 | IntegerOU | `SEM_INT` | 65 | 1,446 | 0.043 | 12.4% | 12.4% |
| 2 | CallToUnknown | `CTU_002` | 12 | 1,205 | **0.010** | 10.3% | 22.7% |
| 3 | AccessControl | `ACC_V11_PRIV_FUNDS` | 19 | 805 | 0.023 | 6.9% | 29.6% |
| 4 | Timestamp | `TIME_003` | 60 | 764 | 0.073 | 6.6% | 36.2% |
| 5 | DoS | `DOS_V10_PUSH_OTHER` | 2 | 587 | **0.003** | 5.0% | 41.2% |
| 6 | UnusedReturn | `RET_V12_NAMED` | 42 | 582 | 0.067 | 5.0% | 46.2% |
| 7 | UnusedReturn | `RET_002` | 14 | 522 | 0.026 | 4.5% | 50.7% |
| 8 | DoSGas | `GAS_002` | 40 | 521 | 0.071 | 4.5% | 55.2% |
| 9 | Timestamp | `TIME_001` | 31 | 482 | 0.060 | 4.1% | 59.3% |
| 10 | IntegerOU | `INT_011` | 88 | 459 | 0.161 | 3.9% | 63.2% |
| 11 | DoS | `DOS_V10_PUSH_ADMIN` | **0** | 424 | **0.000** | 3.6% | 66.9% |
| 12 | UnusedReturn | `RET_001` | 62 | 389 | 0.137 | 3.3% | 70.2% |

Nên việc tối ưu hoá FP là bài toán **tập trung**, không phân tán: chữa 12 pid là chạm 72% khối lượng.

---

## 2. Kết quả 1 — bốn pid cần BỎ, không phải veto

Đối chiếu hai benchmark cho thấy chúng thất bại trên **cả hai**:

| pid | DAppSCAN | Salzano | gộp |
|---|---|---|---|
| `DOS_V10_PUSH_ADMIN` | 0 TP / 424 FP | 1 / 525 | **1 TP đổi 949 FP** |
| `DOS_V10_PUSH_OTHER` | 2 / 587 | 0 / 144 | **2 TP đổi 731 FP** |
| `CTU_002` | 12 / 1,205 | 0 / 20 | **12 TP đổi 1,225 FP** |
| `DOS_V10_TOKEN_RCV` | 0 / 95 | 2 / 30 | 2 TP đổi 125 FP |

**17 TP đổi 2,998 FP.** Bỏ bốn pid này xoá **25.7% toàn bộ FP** và mất 17 trong 619 TP (2.7%).

### Và hai pid KHÔNG phải lỗi — chúng đặc thù corpus

| pid | DAppSCAN | Salzano |
|---|---|---|
| `DOS_005` | **0 / 107** | **77 / 95, prec 0.448** |
| `DOS_003` | 1 / 123 | 37 / 93, prec 0.285 |
| `GAS_002` | 40 / 521 | **0 / 438** |

`DOS_005`/`DOS_003` mạnh trên Salzano, vô dụng trên DAppSCAN; `GAS_002` ngược lại. Đây **không** phải
FP cần veto — đây là hai chế độ mã khác nhau (0.4.x vs DeFi hiện đại). Veto theo một benchmark sẽ phá
benchmark kia. Cách đúng là **điều kiện theo pragma/era**, không phải veto.

---

## 3. Kết quả 2 — nguyên nhân gốc của `CTU_002`, đọc từ mã thật

Đọc 6 FP ngẫu nhiên (seed 7):

| ca | mã | nguyên nhân |
|---|---|---|
| `getAmountsIn` | `external view` trả `getAmountsOut(...)` | call **chỉ đọc**, hàm **view** |
| `updateFee` | `require(_fee <= ISettings(s).maxCuratorFee())` | call view **trong `require`** |
| `optimalDepositAmount` | `public view`, `IMdexPair(lp).getReserves()` | call view, hàm view |
| `borrowBalance` | `external view` | hàm view |
| `_liquidate` | `redeemUnderlying(...)`, kết quả được `require` | **có thể là TP chưa annotate** |

**Nguyên nhân gốc: call là chỉ-đọc, hoặc hàm gọi là `view` — luật không kiểm điều nào.**
Đây đúng là cơ chế #1 của Wake (`reentrancy.py:245`: callee phải là function type, kind EXTERNAL/BARE_CALL,
và **không** PURE/VIEW). Xem `RESEARCH_wake_detectors_2026-12-08.md` §1.

---

## 4. Kết quả 3 — veto toàn cục "bỏ anchor trong hàm view" LÀM TỆ ĐI. Đo trên cả 9 nhãn.

Giả thuyết hiển nhiên sau §3 là: veto mọi anchor trong hàm `view`/`pure`. Đo trước khi cài:

| | số | |
|---|---:|---|
| FP trong hàm view | 1,832 | 15.7% tổng FP |
| **TP trong hàm view** | **146** | **23.6% tổng TP** |

**Veto toàn cục mất 23.6% TP để bỏ 15.7% FP → precision tệ đi.** Vì auditor **có** annotate hàm view:
overflow trong một getter vẫn là overflow, vòng lặp tốn gas trong `view` vẫn là DoS.

Tỉ giá phải xét **theo từng pid**:

| pid | FP view | TP view | tỉ giá FP:TP | kết luận |
|---|---:|---:|---:|---|
| `CTU_002` | 169 | **0** | ∞ | **veto miễn phí** |
| `SEM_INT` | 637 | 33 | 19 : 1 | có lợi |
| `TIME_003` | 220 | 23 | 9.6 : 1 | có lợi |
| `GAS_002` | 180 | 11 | 16 : 1 | có lợi |
| `GAS_006` | 106 | 14 | 7.6 : 1 | biên |
| `TIME_001` | 97 | 5 | 19 : 1 | có lợi |
| `INT_011` | 188 | 48 | **3.9 : 1** | **không nên** |
| `ACC_*`, `RET_*`, `DOS_V10_*`, `REEN_*`, `TOD_*` | 0 | 0 | — | không liên quan |

Đây là phương pháp đang làm đúng việc: một giả thuyết, đo một lần trên **tất cả** nhãn, và câu trả lời
không phải "có/không" mà là **"theo từng lớp, với tỉ giá này"**.

---

## 5. Giới hạn phải nói một lần

"Không bỏ sót, không bắt sai với **mọi** trường hợp" là không đạt được: xác định một trạng thái có khai
thác được hay không là bài toán không quyết định được, và các luật này đều là xấp xỉ. Bằng chứng ngoài:
trên bộ 60 contract nhãn người, Slither/Mythril/Remix đạt precision .19/.22/.19 cho unchecked-return-value
và .05/.07/.03 cho reentrancy — 92% flag là FP.

Cái đạt được, và file này đã chứng minh là đạt được: **giảm FP theo từng nguyên nhân cụ thể, đo từng bước,
và từ chối những "cải tiến" mà phép đo bác bỏ** (§4 là một ví dụ: ý tưởng nghe rất hợp lý, đo ra là sai).

---

## 6. Việc tiếp, theo thứ tự giá trị

| # | việc | tác dụng đo được | rủi ro |
|---|---|---|---|
| 1 | Bỏ 4 pid ở §2 | **−25.7% FP**, −2.7% TP | thấp; đã kiểm hai benchmark |
| 2 | Veto view **chỉ** cho `CTU_002`, `SEM_INT`, `TIME_001/003`, `GAS_002` | −1,403 FP, −72 TP | thấp; tỉ giá ≥ 9:1 |
| 3 | Điều kiện theo era cho `DOS_003/005` và `GAS_002` (§2) | giữ cả hai chế độ mã | trung bình |
| 4 | Đọc FP của `SEM_INT` (1,446) và `ACC_V11_PRIV_FUNDS` (805) | chưa biết | — |
| 5 | Neo ở hệ quả cho `ACC_V11_PRIV_FUNDS` (Wake §2) | precision 0.023 hiện tại | cao |

Mọi mục đều phải đo theo giao thức đã dùng: dev/hold tách theo thư mục audit, chỉ soi nửa dev,
báo **cả recall và fpr**, và đối chiếu **hai** benchmark trước khi kết luận.

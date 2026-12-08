# TOD và Reentrancy v11 — một thắng, một thua

Ngày: 2026-12-08. Nhánh: `claude/confident-mendel-pqksv9`.
Mã: `pick_by_class/rules_v11/{tod_v11.py, ree_v11.py}`, đo bằng `measure_cls_v11.py`.
Mọi số đo trên **source đã làm sạch** (`label_unified_v9.blank_comments_keep_bytes`).

Cùng giao thức như AccessControl: tách DAppSCAN theo **thư mục audit**
(`md5(salt+'|'+audit)%5<3` → dev), **chỉ đọc nửa dev**; nửa hold và Salzano
chưa soi ca nào.

| lớp | dev | hold | Salzano (chưa soi) |
|---|---|---|---|
| TOD | 41 ca, L1 0.390 | 48 ca, L1 0.250 | 14 ca, L1 0.357 |
| Reentrancy | 75 ca, L1 0.427 | 54 ca, L1 0.241 | 86 ca, L1 0.791 |

---

## 1. Reentrancy — có lợi ích thật

### 1a. Một veto cứng trong code, đã đo

`reentrancy_v2.py:850` trả `[]` cho **cả hàm** khi có modifier khớp `LOCK_NAME_RE`
(`nonReentrant`, `mutex`, `lock`…), và `:846` trả `[]` cho mọi hàm `view`/`pure`.
Tức hàm có lock hoặc hàm view **không phát anchor nào**.

Đo mức ảnh hưởng: **7/43 miss ở dev (16%)** và **5/41 ở hold (12%)**.
Có thật, nhưng **không phải nguyên nhân chính** — 84% miss là chuyện khác.

(Giả thuyết đầu tiên của tôi — `RULES_REEN_V2_BTIER=none` — là **sai**: cờ đó chỉ
hạ tier B→C, anchor vẫn được phát. Đã kiểm tra tại `reentrancy_v2.py:1248`.)

### 1b. Họ idiom chính

6/10 ca no-finding ở dev có cùng một hình: **external call qua interface có kiểu
với method mutating, rồi mới ghi state** — vi phạm CEI nhưng call là token/protocol
chứ không phải `.call`/`.transfer`:

```solidity
angel.deposit(info.pid, amount, user);        info.totalBalance = info.totalBalance.add(amount);
pool.lpToken.safeTransfer(msg.sender, amt);   user.amount = 0; user.rewardDebt = 0;
doTransferOut(payee, borrowAmount, false);    accountBorrows[borrower].principal = ...;
```

Phát hiện ghi state bằng **gán member hoặc index** (`x.y =` / `x[i] =`), vì trong
Solidity đó gần như luôn là ghi storage; `x =` trần thì bỏ qua vì thường là biến local.

### 1c. Kết quả

| luật | dev rec / lift | hold rec / lift | salzano rec / lift | quyết định |
|---|---|---|---|---|
| `REE_V11_CEI_TOKEN` | .213 / 20.0 | **.130 / 19.0** | .023 / 3.4 | **giữ** — lift gần như không đổi qua split |
| `REE_V11_CEI_PROTO` | .040 / 10.7 | .019 / 8.8 | 0 / (0 TP, 9 FP) | **giữ** — hẹp, lift nhất quán |
| `REE_V11_CEI_LOCKED` | .027 / 8.9 | 0 / (0/14) | 0 / (0/1) | bỏ — tổng 2 TP |
| `REE_V11_RO_VIEW` | .013 / **1.1** | 0 / (0/139) | 0 / (0/73) | **bỏ** — 1 TP đổi 167 FP |

**Hợp với anchor v10** (giữ `CEI_TOKEN` + `CEI_PROTO`):

| split | npos | L1 (v10) | **L1 (hợp)** | +ca | fpr |
|---|---:|---:|---:|---:|---|
| dev (đã soi) | 75 | 0.427 | 0.520 | +7 | 0.0307 → 0.0373 |
| **hold (chưa soi)** | 54 | 0.241 | **0.333** | **+5** | 0.0299 → 0.0349 |
| **salzano (chưa soi)** | 86 | 0.791 | **0.802** | +1 | 0.0342 → 0.0400 |

**+5 ca trên hold chưa soi, giá chỉ +0.005 fpr** — rẻ hơn nhiều so với AccessControl
(ở đó fpr tăng gấp 6). Salzano gần như không nhúc nhích vì Reentrancy của Salzano là
kiểu `.call` sách giáo khoa mà v10 đã bắt tốt (0.791); phần tăng nằm đúng ở vi phạm
CEI dạng token/protocol trong mã DApp đã audit.

### 1d. Thất bại đáng ghi: read-only reentrancy

Read-only reentrancy **hoàn toàn vô hình** với v10 (`:846` bỏ mọi hàm view), và dev
có đúng một ca như vậy. Nhưng "hàm view đọc balance bên ngoài" là mô tả của **phần
lớn** hàm view trong DeFi → luật text không mang tín hiệu nào (lift 1.1). Muốn bắt
được phải biết **ai gọi** hàm view đó — thuộc tính liên hàm, không phải textual.

---

## 2. TOD — kết quả âm, không tích hợp

### 2a. Cái tìm được ở dev

12/25 miss ở dev không có finding nào. Chia làm bốn hình, và hình lớn nhất là thứ
v10 **không hề tìm**:

1. **Đua `approve` của ERC-20 — chính là SWC-114 kinh điển.** 3/12 ca đúng nguyên văn
   `function approve(address spender, uint amount) public returns (bool) { _approve(msg.sender, spender, amount); }`,
   cộng 2 ca sai-lớp ghi thẳng mapping approval
   (`_allowedWithdrawals[msg.sender][spender] = amount`, `allowedValidators[signer][validator] = approval`).
   v10 **không có luật nào** cho nó: mọi pid `TOD_*` đều về hình giá/deadline của DeFi.
2. Slippage bound tính từ giá **cùng block**: `getAmountsOut(...)` → `amountOut` → dùng
   làm min-out của swap ngay sau. Guard dẫn xuất từ chính cái giá nó đang bảo vệ thì không phải guard.
3. Swap với min-out là literal `0`.
4. Đua khởi tạo: `function initialize(...) external { require(slot0.sqrtPriceX96 == 0); ... }`.

### 2b. Kết quả

| luật | dev rec / lift | hold rec / lift | salzano rec / lift | quyết định |
|---|---|---|---|---|
| `TOD_V11_APPROVE` | .220 / 24.1 | .042 / 5.7 | .071 / **2.2** | **bỏ** — 1,407 FP trên Salzano |
| `TOD_V11_SWAP_ZEROMIN` | .146 / 45.4 | **.104 / 50.0** | – | lift giữ, nhưng **+0 ca** |
| `TOD_V11_SLIP_SELF` | .073 / 908 | 0 / (0/2) | – | hẹp, **+0 ca** |
| `TOD_V11_FIRST_INIT` | .073 / 50.5 | 0 / (0/5) | 0 / (0/4) | bỏ — không tổng quát |

Hợp với v10, giữ hai luật có lift sống qua hold:

| split | npos | L1 (v10) | L1 (chỉ v11) | L1 (hợp) | **+ca** |
|---|---:|---:|---:|---:|---:|
| dev | 41 | 0.390 | 0.195 | 0.390 | **0** |
| hold | 48 | 0.250 | 0.104 | 0.250 | **0** |
| salzano | 14 | 0.357 | 0.000 | 0.357 | **0** |

**Mọi TP của `SWAP_ZEROMIN` và `SLIP_SELF` đều đã có anchor v10 TOD.** Nên không
luật nào làm L1 nhúc nhích. Luật duy nhất *có* thêm recall — đua `approve`, tức SWC-114
đúng nghĩa — lại nổ trên gần như **mọi ERC-20** trong corpus, nên làm **anchor** thì
là nhiễu (lift 2.2). Nó chỉ dùng được làm **feature trong label model**, nơi prior của
nó được cân, không dùng được làm region marker. `KEEP = frozenset()`.

### 2c. Tại sao luật text không làm được TOD

Các miss còn lại là: admin setter đổi tham số mà giao dịch user đang pending phụ thuộc
vào; đua vị trí trong proposal queue; đường exchange phụ thuộc giá. Đó là thuộc tính của
**thứ tự** và của **state mà một giao dịch pending đọc** — ngữ nghĩa, không phải hình
chữ. TOD cần **DFG mà pipeline đã dựng sẵn**, không cần thêm regex.

---

## 3. Tổng kết ba lớp yếu

| lớp | L1 trước | **L1 sau (hold chưa soi)** | giá (fpr) | trạng thái |
|---|---:|---:|---|---|
| AccessControl | 0.050 | **0.500** | 0.009 → 0.062 (×6.9) | luật mới, giữ 5 |
| Reentrancy | 0.241 | **0.333** | 0.030 → 0.035 (×1.2) | luật mới, giữ 2 |
| TOD | 0.250 | 0.250 | không đổi | **không tích hợp** |

## 4. Bước tiếp

1. Gắn `acc_v11.fires_kept` + `ree_v11.fires_kept` sau cờ `RULES_V11=1` (theo mẫu
   `RULES_V10=1`, mặc định tắt), đo full để xác nhận không hồi quy lớp khác.
2. Bỏ veto `lock` ở `reentrancy_v2.py:850` → đổi thành anchor tier C thay vì `return []`
   (đáng 12–16% miss của Reentrancy). Veto `view` ở `:846` thì **giữ** cho tới khi có
   phân tích liên hàm — xem §1d.
3. TOD: chuyển sang dùng DFG, không thêm luật text. Đồng thời xem lại có nên giữ TOD
   trong taxonomy headline hay không (bước 4 của kế hoạch 5 bước vẫn chưa thực hiện).
4. `TOD_V11_APPROVE` giữ lại làm **feature cho label model**, không làm anchor.

---

## 1e. Bỏ veto lock — đã làm và đã đo. Kết quả: yếu hơn tôi dự đoán.

`REEN_LOCK_ANCHOR=1` (`reentrancy_v2.py:859/861/1258`, mặc định tắt): hàm có modifier khoá
không còn bị `return []`, mà được phân tích bình thường và **mọi anchor bị ép xuống tier C**
(`demoted:lock`). Veto `view` ở `:846` **giữ nguyên** — xem §1d.

| benchmark | lớp | trước | sau | +ca |
|---|---|---:|---:|---:|
| SmartBugs-curated | Reentrancy | 0.968 | 0.968 | **0** |
| | ALL | 0.958 | 0.958 | 0 |
| DAppSCAN | Reentrancy | 0.442 | **0.465** | **+3** |
| | ALL | 0.560 | 0.564 | +3 |

Đo riêng trên 118 positive Reentrancy có span (cùng cách tính hai cột):

| | L1 | fpr trên negative pool |
|---|---:|---:|
| còn veto | 0.415 (49/118) | 0.0374 (786/21,019) |
| bỏ veto | **0.441** (52/118) | **0.0422** (887/21,019) |

**+3 TP đổi 101 FP. Lift biên = 0.0254 / 0.0048 ≈ 5.3** — trên 1 nên không phải vô ích,
nhưng kém hẳn so với các luật v11 khác (lift 19–20).

### Dự đoán của tôi đã sai, và sai ở đâu

Tôi nói veto này "đáng 12–16% miss của Reentrancy" và hàm ý bỏ nó sẽ lấy lại được chỗ đó.
Thực tế lấy lại **3 trong 72 miss = 4%**.

Con số 16%/12% đo đúng **vị trí**: tỉ lệ miss nằm trên hàm có khoá hoặc hàm view. Nhưng
nó **không** đo được "bỏ veto thì detector có bắt được hay không". Với phần lớn những hàm
đó, detector được phép nhìn rồi vẫn **không tìm ra gì** — nên 16% là chặn trên của lợi
ích, không phải lợi ích.

Và không phải do veto `view` còn lại: đếm lại ở §1a cho thấy nhóm đó là 6 lock + 1 view
(dev) và 5 lock + 0 view (hold), tức gần như toàn bộ là lock, đã được bỏ veto.

Vì sao detector vẫn không bắt được thì cần một lần điều tra riêng; tôi chưa đo nên chưa
kết luận.

### Khuyến nghị

Giữ cờ **mặc định tắt**. Lift biên 5.3 là dương nhưng mỏng, và nó làm fpr Reentrancy —
vốn đã cao nhất trong các lớp (0.037) — tăng thêm 13%. Chỉ nên bật nếu recall Reentrancy
là ưu tiên và chi phí gán nhãn thêm 101 slice/benchmark là chấp nhận được.

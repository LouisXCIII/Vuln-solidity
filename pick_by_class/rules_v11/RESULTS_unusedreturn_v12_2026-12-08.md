# UnusedReturn v12 + bỏ ACC_V11_PRIV_UPGRADE — đo full

Ngày: 2026-12-08. Mã: `pick_by_class/rules_v11/ret_v12.py`.
Cờ: `RULES_V10=1 RULES_V11=1` (cả hai mặc định tắt trong analyzer).

---

## 1. Việc 1 — `EXC_007`: giữ phân tích, mở rộng tập call

### 1a. Sửa một điều tôi viết sai

`RESEARCH_tool_sources` §2 của tôi nói `EXC_007` và `RET_001` không phân biệt được
"gán vào biến rồi không kiểm tra". **`EXC_007` phân biệt được.**
`vulnerability_analyzer.py:2638-2660` đã: cắt điều kiện `if/while`, bỏ
`return/require/assert/emit/revert/throw`, xử lý `(bool ok, ) = x.call(..)` và
`bool ok = x.send(v)`, rồi gọi `_return_value_checked`. **Cấu trúc của nó đã đúng
kiểu Wake `unchecked_return_value.py` từ trước.**

Gap là **đúng một dòng**, `vulnerability_analyzer.py:841`:

```python
_LOWLEVEL_CALL_RE = re.compile(r'\.\s*(?:send|call|delegatecall|callcode)\b\s*(?=[\.\(\{;])')
```

Bốn tên method. Đó là toàn bộ nguyên nhân `EXC_007` đạt recall 0.761 trên
SmartBugs-curated và **0.010** trên DAppSCAN.

### 1b. Từ vựng lấy từ nửa dev

Tách theo thư mục audit, `md5('ret|'+audit)%5<3` → dev (81 ca / 42 audit),
hold (22 ca / 12 audit). **Chỉ đọc dev.** 32 miss của dev có các call bị bỏ:

```
deposit 4, safeApprove 3, transferFrom 2, safeIncreaseAllowance 2, queueTransaction 2,
executeTransaction 1, safeTransferFrom 1, redeem 1, safeTransfer 1, collectRewardToken 1,
swapExactTokensForTokens 1, mint 1, depositToken 1, execute 1
```

tức: error code kiểu Compound (`mint`/`redeem`), method của vault (`deposit`/`withdraw`),
swap của router, `queueTransaction`/`executeTransaction` của timelock — một tập **mở**.

`safeApprove` / `safeTransfer` / `safeIncreaseAllowance` **trả void**, nên bắt chúng là
sai định nghĩa SWC-104 bất kể auditor ghi gì (auditor đánh dấu call deprecated, không
phải return bị bỏ). Cùng dạng lệch nhãn như 23/53 ca AccessControl có guard. Đưa vào deny list.

### 1c. Hai biến thể đối đầu, không đoán

| luật | dev rec / lift | hold rec / lift | salzano rec / lift / prec | |
|---|---|---|---|---|
| `RET_V12_NAMED` | .778 / **23.1** | .773 / **23.1** | .915 / 56.1 / 0.320 | **giữ** |
| `RET_V12_ANY` | .802 / 6.4 | .909 / 7.3 | .932 / 14.3 / 0.108 | **bỏ** |

`RET_V12_ANY` là dạng **đảo hoàn toàn** theo Wake (mọi call bị bỏ trên receiver không
phải `this`). Nó thêm 3 ca trên hold nhưng đẩy fpr 0.043 → 0.127: **lift biên
0.136/0.084 = 1.6**, sát ngẫu nhiên.

Đây là một kết quả đáng ghi vì nó **đi ngược luận điểm của Wake**: liệt kê tên *đáng lẽ*
là cái sẽ thất bại, và trên từ vựng mở thì cuối cùng nó sẽ thất bại — nhưng **đo trên
corpus này, dạng đảo mất 4 lần precision**. Wake làm được vì nó có **kiểu từ AST** để
biết call có giá trị trả về hay không; luật text không có nên phải trả giá đó.

### 1d. Kết quả đo full

| DAppSCAN | trước | **sau** | Δ |
|---|---:|---:|---|
| **UnusedReturn** | 0.583 | **0.680** | **+10/103** |
| ALL | 0.560 | **0.573** | +0.013 |
| 7 lớp còn lại | — | y nguyên | **0** |

SmartBugs-curated: **không đổi một chữ số** (UnusedReturn đã 1.000, ALL 0.958).

Đo riêng trên 101 positive UnusedReturn có span:

| | L1 | fpr |
|---|---:|---:|
| trước | 0.574 (58/101) | 0.0358 (754/21,036) |
| **sau** | **0.673** (68/101) | 0.0440 (926/21,036) |

**Lift biên = 0.099 / 0.0082 ≈ 12.1.** Trade-off tốt nhất trong các luật thêm vào vòng
này (AccessControl phải trả fpr ×4.6 cho phần tăng của nó; cái này ×1.23).

---

## 2. Việc 2 — bỏ `ACC_V11_PRIV_UPGRADE`

Dự đoán: mất nhiều nhất 1 ca trong 139, tiết kiệm 104 FP. **Đo thật:**

| | L1 AccessControl | fpr |
|---|---:|---:|
| trước | 0.521 (25/48) | 0.0588 (1,239/21,089) |
| **sau** | 0.521 (25/48) | **0.0542** (1,144/21,089) |

**Mất 0 ca, tiết kiệm 95 anchor sai.** Dự đoán đúng, và ở phía tốt của khoảng.

---

## 3. Một lỗi bắt được khi gắn dây

`ret_v12.anchors()` ban đầu trả **cả hai** pid, kể cả `RET_V12_ANY` vừa bị loại — tức
analyzer sẽ phát một thứ khác với thứ đã đo. `acc_v11.anchors()` và `ree_v11.anchors()`
đã lọc theo `KEEP` từ đầu; `ret_v12` thì không. Đã sửa để lọc, và mở rộng
`selftest_v11.py` phủ cả ba module (`{pid} == fires_kept(body)`), pass.

Bài học cho các luật sau: **`anchors()` phải lọc `KEEP`**, nếu không thì phép đo và
thứ chạy thật khác nhau.

---

## 4. Trạng thái bộ rule sau hai việc này

| benchmark | đầu phiên | **giờ** |
|---|---:|---:|
| SmartBugs-curated | 0.946 | **0.958** |
| Salzano | 0.937 | **0.944** |
| DAppSCAN | 0.509 | **0.573** |

Theo lớp trên DAppSCAN:

| lớp | đầu phiên | **giờ** | nguồn tăng |
|---|---:|---:|---|
| AccessControl | 0.075 | **0.566** | `acc_v11` (4 luật) |
| **UnusedReturn** | 0.583 | **0.680** | `ret_v12` |
| Reentrancy | 0.349 | **0.442** | `ree_v11` (2 luật) |
| Timestamp | 0.812 | 0.812 | — |
| IntegerOU | 0.658 | 0.658 | — |
| DoSGas | 0.589 | 0.589 | — |
| DoS | 0.500 | 0.500 | — |
| CallToUnknown | 0.545 | 0.545 | — |
| **TOD** | 0.315 | **0.315** | luật text bị loại; cần DFG |

Vẫn nhớ chặn trên thật: **56% miss là sai lớp**, và `label_model` trên DAppSCAN cho
không lớp nào đạt F1 0.19. Mọi thứ ở trên chỉ tấn công 44% "không có anchor".

## 5. Bước tiếp

1. **`TOD_V12_DFG`** theo định nghĩa Securify2 (Apache-2.0) — lớp duy nhất chưa nhúc nhích.
2. **`ACC_V12_UNRESTRICTED_WRITE`** theo `unrestricted-write.dl` — thay `is_guarded` bằng
   "phụ thuộc `msg.sender`", có thể hạ fpr 0.054 hiện tại.
3. Quyết định bật `RULES_V11` trong `expand_v1/build_trainset_slices.py` hay không.

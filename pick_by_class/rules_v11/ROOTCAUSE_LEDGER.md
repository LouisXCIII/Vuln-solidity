# Sổ nguyên nhân — mỗi lần chạy sai, ghi lại, truy nguyên, sửa, đo

Mục đích: để công việc **tích luỹ**. Mỗi dòng là một lần điều tra: triệu chứng → nguyên nhân **đo được** →
nguồn lý thuyết đã đọc → cách sửa → kết quả **đo được** → kết luận. Giả thuyết bị bác bỏ **cũng ghi**, vì
chúng là phần đắt nhất: không ghi thì lần sau lại thử lại.

Dữ liệu thô đi kèm, trong cùng thư mục:
- `fp_registry_{v12_ds,v11_on_sz}.tsv.gz` — **24,236** ca FP (class, pid, path, hàm, span, dòng, is_view, mã)
- `miss_registry_{v12_ds,v11_on_sz}.tsv.gz` — **590** ca bỏ sót, chia `wrong_class` / `no_anchor`
- `fp_samples_*.md`, `miss_samples_*.md` — mã nguồn đọc được của các nhóm nặng nhất
- sinh lại: `python3 -I pick_by_class/rules_v11/{fp,miss}_registry.py <out-tag> <bench> <kind>`

Quy tắc đã rút ra và phải giữ:
1. **Đo trên HAI benchmark trước khi kết luận.** Hai lần trong một phiên, một ý tưởng đúng trên DAppSCAN
   lại có hại trên Salzano (§R7, §R8).
2. **FP ≠ FP thật.** Phải phân ba loại: FP thật / TP chưa annotate / lệch định nghĩa (§0 của
   `RESEARCH_fp_rootcause_all_labels`). Veto một TP chưa annotate là phá recall.
3. **`anchors()` phải lọc `KEEP`**, nếu không thì đo một thứ, chạy một thứ khác (§B1).
4. Lệch định nghĩa **không chữa được bằng rule** — phải sửa taxonomy.

---

## A. Nguyên nhân đã xác nhận và ĐÃ SỬA, có số

| # | triệu chứng | nguyên nhân đo được | nguồn đã đọc | sửa | kết quả |
|---|---|---|---|---|---|
| A1 | AccessControl L1 **0.075** trên DAppSCAN | **không** phải logic guard: trên Salzano họ luật v10 đạt 0.582 trên hàm *có* guard vs 0.355 trên hàm *không* guard → nó là detector **thao tác đặc quyền**; trên DAppSCAN 0.087/0.067 → **lỗi từ vựng** DeFi hiện đại | Oss & Budde (veto layer); Securify2 `unrestricted-write.dl` | `acc_v11.py`, 4 luật, dẫn từ **chỉ nửa dev** | hold chưa soi **0.050 → 0.500**; Salzano **0.500 → 0.698**; fpr ×4.6 |
| A2 | `EXC_007` recall **0.761 → 0.010** (SBcurated → DAppSCAN) | **không** phải phân tích "giá trị bị bỏ" — cái đó đã đúng (`:2638-2660` có cả `_return_value_checked`). Nguyên nhân là **một dòng**, `:841`: danh sách **4 tên** `send/call/delegatecall/callcode`. SWC-104 hiện đại là boolean ERC-20 bị bỏ | Wake `unchecked_return_value.py` (ISC); Securify2 `unhandled-exception.dl` | `ret_v12.py`: giữ phân tích, mở rộng tập call, từ vựng lấy từ nửa dev | hold **0.500 → 0.773** (+6/22), fpr ×1.4, lift biên **12.1** |
| A3 | Reentrancy L1 0.349 trên DAppSCAN | họ idiom chính: external call qua interface có kiểu + ghi state sau đó (CEI với call token/protocol, không phải `.call`) | — (đọc 10 ca no-finding ở dev) | `ree_v11.py`, 2 luật | hold **0.241 → 0.333** (+5/54), fpr ×1.2 |
| A4 | `TOD_V12_ARG` 1 TP / 102 FP | `solidity_cfg_dfg_builder._looks_external_call` chỉ nhận 5 tên method **hoặc** base là cast → **không nhận** `router.swapExact...` (base là Identifier). Dataflow chưa từng nhận được call nào | docstring của chính module đó ("không resolve type qua typeDescriptions") | phép kiểm theo **kiểu callee** (Wake `reentrancy.py:245`): `function` + ` external` + **không** ` view `/` pure ` | predicate đúng (`balanceOf` bị loại, `swapExact*` được nhận); nhưng xem §C3 |
| A5 | 2,998 FP từ 4 pid, 17 TP | thất bại trên **cả hai** benchmark | — | `fp_suppress_v12.DROP_PIDS`, lọc lúc phát (không xoá mã) | đang đo |
| A6 | 1,108 FP trong hàm view của 3 pid | luật không kiểm `view`/`pure` của hàm gọi | Wake cơ chế #1; đọc 6 FP của `CTU_002` | `VIEW_VETO_PIDS = {SEM_INT, GAS_002, GAS_006}` | đang đo |

## B. Lỗi của chính tôi — ghi lại vì chúng sẽ lặp lại

| # | lỗi | phát hiện ra sao | bài học |
|---|---|---|---|
| B1 | `ret_v12.anchors()` rồi `tod_v12` **không lọc `KEEP`** → analyzer phát cả pid đã bị loại | kiểm thủ công khi gắn dây | **mọi** `anchors()` phải lọc `KEEP`; `selftest_v11.py` giờ khẳng định điều này cho cả 3 module |
| B2 | `tod_v12.walk()` duyệt mỗi node **hai lần** (dùng cả `get_children()` lẫn quét field keys) | kết quả in lặp 4 lần trên unit test | đúng lỗi mà docstring `solidity_cfg_dfg_builder.py` đã cảnh báo; `get_children()` đã chọn đúng một trong hai |
| B3 | `_contract_of` **O(n²)** mỗi file | đọc lại code sau khi sửa B2 | — |
| B4 | ghi "**604 của 1,646** dòng annotation ngoài span" | đếm lại ra 84, truy ra tôi bỏ qua 83 file không có AST | 604 là của **6,268** dòng (annotation nở ra), và **520/604 nằm trong file không có AST**; **90%** dòng có vào đúng span |
| B5 | patch `vulnerability_analyzer.py` làm hỏng **CRLF toàn file** (5,557 dòng diff) | `git diff --stat` | file là CRLF → phải đọc/ghi với `newline=''` |

## C. Giả thuyết đã BỊ BÁC BỎ — phần đắt nhất của sổ này

| # | giả thuyết | nghe có lý vì | **bác bỏ bằng** |
|---|---|---|---|
| C1 | DAppSCAN thấp vì **phiên bản Solidity** (era) | 83.72% corpus công khai là 0.4.x | file `lt08` L1 **0.462** vs `ge08` **0.524** — ngược chiều |
| C2 | DAppSCAN thấp vì **chất lượng AST** (673/948 file chỉ parse-only) | luật phụ thuộc AST | parse-only **0.547** vs biên dịch đầy đủ **0.527** — không phân biệt được, bản biên dịch còn thấp hơn |
| C3 | TOD chữa được bằng **định nghĩa dataflow của Securify2** | định nghĩa chuẩn, Apache-2.0, cài được trên DFG có sẵn | **lệch định nghĩa**: chỉ **7%** hàm có annotation TOD có call chuyển ETH, **44% không có external call nào**. Securify2 nói về thứ tự *chuyển ETH*; SWC-114 của DAppSCAN là thứ tự *bất kỳ* → ≥4 cơ chế khác nhau |
| C4 | `RULES_REEN_V2_BTIER=none` là nguyên nhân Reentrancy miss | cờ mặc định tắt tier B | cờ chỉ **hạ tier B→C**, anchor vẫn được phát (`reentrancy_v2.py:1248`) |
| C5 | Bỏ veto `lock` ở `:850` lấy lại **12–16%** miss Reentrancy | đó là `return []` cho cả hàm, và 16% miss nằm trên hàm có khoá | lấy lại **3/72 = 4%**, đổi 101 FP, lift biên 5.3. 16% là **chặn trên theo vị trí**, không phải lợi ích |
| C6 | Đảo cấu trúc (bắt **mọi** call có return bị bỏ) tốt hơn liệt kê tên — luận điểm của Wake | Wake làm vậy và đúng | `RET_V12_ANY` lift 7.3 vs `NAMED` 23.1 trên hold; lift biên của việc thêm ANY = **1.6**. Wake đảo được vì có **kiểu từ AST**; luật text không có |
| C7 | Veto **mọi** anchor trong hàm `view`/`pure` | 4/6 FP của `CTU_002` là hàm view | FP view = 1,832 (**15.7%** FP) nhưng TP view = 146 (**23.6%** TP) → precision **tệ đi**. Auditor *có* annotate hàm view |
| C8 | Veto view cho `{SEM_INT, TIME_001, TIME_003, GAS_002}` (chọn theo tỉ giá DAppSCAN) | tỉ giá 19.4:1, 9.6:1, 16.4:1 | trên Salzano `TIME_001` là **1.0:1** (mất 62 TP để bỏ 61 FP), `TIME_003` **3.9:1**. Và `GAS_006` tôi loại ở 7.6:1 thì **miễn phí** trên Salzano |
| C9 | `DOS_003/005`, `GAS_002` là luật hỏng (số DAppSCAN rất tệ) | 0 TP/107 FP, 40 TP/521 FP | **đặc thù corpus**: `DOS_005` đạt prec **0.448** trên Salzano; `GAS_002` 0 TP trên Salzano. Cần điều kiện theo era, không phải veto |
| C10 | Label model (Dawid-Skene) cứu được nhãn yếu | tiền đề của weak supervision | DS thắng BEST **0/7** lớp trên Salzano, **2/9** trên DAppSCAN, cả hai ở prec ≤0.10. a_j của DS lệch giá trị có giám sát **3–17 lần** |
| C11 | Read-only reentrancy bắt được bằng luật | v10 bỏ hoàn toàn hàm view (`:846`) nên có dư địa | `REE_V11_RO_VIEW` lift **1.1** (1 TP / 167 FP). Grep Slither, Wake, Aderyn, 4naly3er: **không công cụ nào** có detector này |

## D. Lệch định nghĩa — rule KHÔNG chữa được, phải sửa taxonomy

| # | nhãn | lệch chỗ nào | số |
|---|---|---|---|
| D1 | AccessControl | auditor dùng SWC-105 cho cả **centralization** ("owner rút được hết quỹ"), không chỉ "thiếu guard" | **23/53** annotation nằm trên hàm đã có guard → trần của luật "thiếu guard" là 30/53 = 0.566 |
| D2 | UnusedReturn | `safeApprove`/`safeTransfer`/`safeIncreaseAllowance` **trả void** nhưng bị auditor đánh dấu (họ đánh dấu call deprecated) | 6/32 miss ở dev |
| D3 | TOD | SWC-114 của DAppSCAN gộp ≥4 cơ chế: đua `approve`, admin setter, đua vị trí queue, đường phụ thuộc giá | **44%** không có external call nào; chỉ **7%** có call chuyển ETH |
| D4 | DoSGas, CallToUnknown | F1 nhãn yếu 0.094 và 0.021 (prec 0.011, n=11) | → bước 4 của kế hoạch: bỏ khỏi taxonomy headline |

## E. Nguồn lý thuyết đã đọc, và cái lấy được

| nguồn | giấy phép | lấy được gì |
|---|---|---|
| **Wake** (Ackee) `reentrancy.py`, `balance_relied_on.py`, `unchecked_return_value.py` | **ISC** → adapt code được | (1) phép kiểm external call theo **kiểu callee** (A4); (2) **neo ở hệ quả, không ở nguồn**; (3) phân hạng theo **loại** thay đổi state; (4) `references` + CFG reachability |
| **Securify2** (eth-sri) `abstract-tod-pattern.dl`, `unrestricted-write.dl`, `unhandled-exception.dl` | **Apache-2.0** | định nghĩa TOD bằng dataflow (C3); AccessControl = "ghi storage **không** phụ thuộc `msg.sender`"; "đã kiểm tra" = cờ thành công **chảy vào nhánh** |
| **Slither**, **Aderyn**, **4naly3er**, **trailofbits/semgrep-rules** | AGPL/GPL → **chỉ đọc predicate** | danh mục từ vựng 0.8.x còn thiếu; 4 detector chưa có |
| Oss & Budde, 60 contract nhãn người | — | lớp veto đưa precision urv **0.19 → 1.00**; 92% flag của Slither/Mythril/Remix là FP |
| arXiv 2412.01719 (133 benchmark) | — | 83.72% corpus công khai là 0.4.x, chỉ 12 contract 0.8.x |

## G. Truy nguyên hai nhóm FP nặng nhất (2026-12-08)

### G1. `SEM_INT` — 1,446 FP, precision 0.043

**Nguyên nhân, đọc từ mã trước khi đo:** `vulnerability_analyzer.py:3627` nổ khi `detect_arithmetic_context`
(`:910`) thấy **bất kỳ** `BinaryOperation` nào trong `+ - * / % **` thiếu `_has_overflow_protection`. Nó
**không kiểm phiên bản solc** — nhưng từ **Solidity 0.8.0 arithmetic tự revert khi overflow**, nên `a + b` trong
mã 0.8 là an toàn trừ khi nằm trong `unchecked { }`. `INT_011` đã áp phép kiểm đó (`_is_pre_08`); `SEM_INT`
không. Nó còn tính cả `/` và `%`, hai toán tử **không thể overflow**.

**Đọc 12 hàm mà veto thô sẽ làm mất — không ca nào là overflow theo nghĩa 0.8:**

| hàm | mã | cơ chế thật |
|---|---|---|
| `isValidCDP` | `debtValue / (10 ** cDecimals)` | precision / rounding |
| `sqrt` | `x / k` | chia cho 0 |
| `scaleToX64` | `PRECISION / factor` | chia cho 0 |
| `farmed` | `uint256(int256(balance*fpt) - c)` | **ép kiểu** — 0.8 không kiểm |
| `_find` | `length - 1` | underflow tự revert → DoS |
| `_replenish`, `unlock`, `isUsingAsCollateralOne` | `a + b - c` | như trên |

Tức auditor annotate IntegerOU ở đó cho **cơ chế khác**, và `SEM_INT` đúng chỉ vì ở cùng hàm.

**Tinh chỉnh, đo theo đơn vị HÀM:**

| biến thể | FP bỏ | TP mất | tỉ giá |
|---|---:|---:|---:|
| A: pragma ≥0.8 | 952 | 19 | 50:1 |
| B: + không `unchecked{}` | 835 | 12 | 70:1 |
| **C: + không `/` hoặc `%`** | **488** | **3** | **163:1** ← dùng |
| D: + không cast | 461 | 3 | 154:1 (mất FP mà không cứu TP) |

Việc **đọc 12 ca** đưa tỉ giá từ 70:1 lên **163:1** và giảm thiệt hại TP từ 12 xuống 3.

### G2. `ACC_V11_PRIV_FUNDS` — 805 FP, precision 0.023. Một bug của chính tôi.

Đọc 7 FP → hai nguyên nhân:

**(a) Bug: `OUTFLOW` gộp `transferFrom`/`safeTransferFrom` mà KHÔNG kiểm chiều.**
`token.transferFrom(X, address(this), amt)` là tiền chảy **VÀO**. 3/7 ca đọc đúng dạng đó
(`SmoothyMasterV1.deposit`, `Bollystake.distributeRewards`, `Moloch.submitProposal` — tribute trả **vào**).
→ Sửa: triệt inflow trước khi tìm outflow. **Bỏ 143 hàm FP, mất 0 hàm TP** — lợi thuần.

**(b) Lệch định nghĩa: hàm đã có guard** (`clearStuckBalance onlyOwner`, `transferOut auth`,
`harvest onlyBenevolent`). Luật nổ trên hàm có guard **theo thiết kế**, vì SWC-105 bao cả centralization.
Thêm điều kiện không-guard sẽ bỏ 327 FP nhưng **mất 11 TP** (11/17 TP riêng của luật này là hàm có guard),
tức AccessControl −0.208 L1. **Loại.** Đây là D1 trong §D, không chữa được bằng rule.

### G3. Ba cơ chế IntegerOU còn lại trong 0.8 — luật thật, nhưng là FEATURE, không phải ANCHOR

Từ G1: trong mã 0.8, overflow tự revert, nên IntegerOU còn lại ba cơ chế mà 0.8 **không** chặn — chia cho 0,
precision/rounding, ép kiểu. Đã viết `int_v12.py` với bốn luật, dẫn từ **nửa dev** (91 ca / 49 audit; hold 64 / 43).

Nửa dev xác nhận cả ba và thêm hình sign-flip:
`Issuer._issueSynths` → `updateCachedsUSDDebt(int(amount))`; `RICEToken.lockInvestor` →
`(amount / 8) * 10 ** decimals()` (đúng `divide-before-multiply` của Slither); `Keep3rV1Oracle.mul` →
`require(y == 0 || (z = uint(x)*y)/y == uint(x))`, tức guard, nên luật phải **không** nổ ở đó (đã test).

| luật | dev lift | hold lift | salzano lift | |
|---|---:|---:|---:|---|
| `INT_V12_SIGN_CAST` | 11.0 | **15.3** | 1.9 | lift giữ, nhưng +0 ca |
| `INT_V12_DIV_BEFORE_MUL` | 11.8 | **0.0** | 2.7 | thất bại hold (0 TP / 18 FP) |
| `INT_V12_DIV_ZERO` | 6.5 | 2.7 | **1.4** | 1,414 FP trên Salzano |
| `INT_V12_NARROW_CAST` | 6.6 | 2.9 | **0.4** | tệ hơn ngẫu nhiên |

Hợp với v10, **mọi** tập con đã thử: dev +9/+2/+4, nhưng **hold +0 và Salzano +0 mọi lần**, trong khi
fpr 0.083 → 0.104. `KEEP = frozenset()`.

**Vì sao, và đây là phần đáng giá:** ba cơ chế **có thật** — đọc ca xác nhận, và có detector tương ứng trong
Slither/Aderyn. Nhưng hàm mang chúng **đã có** anchor `INT_011` hoặc `SEM_INT`. Vấn đề của IntegerOU không phải
**tìm vùng** (L1 0.658) mà là **38% miss sai lớp**. Ba luật này nói **cơ chế nào** đang có — đó là **phân biệt**,
không phải định vị. Nên chúng là **feature cho model trên slice**, không phải anchor. Cùng kết luận mà `tod_v11`
đã rút về đua `approve`.

Đây là lần thứ ba trong phiên một luật đúng về mặt cơ chế lại vô dụng làm anchor: `TOD_V12_APPROVE` (lift 2.2),
`REE_V11_RO_VIEW` (lift 1.1), và nhóm này (+0 ca). Mẫu chung: **nếu v10 đã neo được vùng đó, luật mới chỉ thêm
pid chứ không thêm recall.** Phép kiểm cần làm TRƯỚC khi viết luật: trong các hàm mang cơ chế này, bao nhiêu
hàm hiện **chưa** có anchor nào của lớp?

### G4. Quy tắc 8 — phép kiểm TRẦN, chạy TRƯỚC khi viết luật. Và kết quả của nó đổi hướng ưu tiên.

`preflight_mech.py` trả lời: một anchor mới **chỉ** có thể thêm L1 trên hàm hiện **không có anchor nào** của
lớp đó — tức các dòng `no_anchor` của `miss_registry`. Nên

> **TRẦN của mọi luật mới cho lớp C = số hàm `no_anchor` của C.**

| benchmark | npos | miss | `no_anchor` → **trần cho LUẬT** | `wrong_class` → luật KHÔNG chạm được |
|---|---:|---:|---|---|
| DAppSCAN | 745 | 318 | 133 → **+0.179 L1** | 185 (**58%** miss) |
| Salzano | 2,631 | 272 | 82 → **+0.031 L1** | 190 (**70%** miss) |

Tức: **toàn bộ việc viết luật còn lại, nếu hoàn hảo, đưa DAppSCAN từ 0.573 lên nhiều nhất 0.752** và Salzano
từ 0.944 lên 0.975. Phần còn lại (58–70% miss) là bài toán **phân biệt lớp**, thuộc model trên slice.

Trần theo từng lớp, DAppSCAN:

| lớp | trần (hàm) | npos | L1 tăng tối đa |
|---|---:|---:|---:|
| IntegerOU | 33 | 155 | +0.213 |
| TOD | 30 | 89 | +0.337 |
| Reentrancy | 22 | 129 | +0.171 |
| DoSGas | 16 | 112 | +0.143 |
| AccessControl | 12 | 53 | +0.226 |
| UnusedReturn | 9 | 103 | +0.087 |
| CallToUnknown | 5 | 11 | +0.455 |
| Timestamp | 4 | 69 | +0.058 |
| DoS | 2 | 24 | +0.083 |

**Và cơ chế trong những hàm đó phần lớn là chung chung** — `ext_call_typed`, `state_write`, `guard_modifier` —
tức mã bình thường, không có hình đặc trưng để neo vào.

**Kiểm ngược lại `int_v12` (G3):** trong 33 hàm `no_anchor` của IntegerOU chỉ có `narrow_cast=2` và `sign_cast=2`.
Nên trần của `int_v12` là **4 hàm trên 155 npos = +0.026**. Nó đạt +0. **Hoàn toàn khớp — và tôi đã có thể biết
điều này trước khi viết một dòng regex nào.** Đó là toàn bộ lý do quy tắc 8 tồn tại.

### G5. Phân biệt lớp trong vùng đã tìm — anchor KHÔNG làm được, nội dung hàm LÀM ĐƯỢC

`preflight_mech.py` (G4) nói 58% miss của DAppSCAN là `wrong_class`: span có anchor, nhưng không anchor nào của
lớp đúng. **Lớp đúng không nằm trong tập ứng viên**, nên không chính sách phân xử nào tạo ra nó. Câu hỏi đo được
hẹp hơn: *tập lớp đã nổ có mang tín hiệu về lớp đúng không?*

**Thử 1 — `discriminate_v1.py`, chỉ dùng tập lớp đã nổ.** Fit `P(true | fired-set)` trên dev, chấm trên hold:

| split | n | model | baseline (prior) | tăng |
|---|---:|---:|---:|---:|
| dev (fit) | 123 | 0.675 | 0.293 | +0.382 |
| **hold** | 49 | **0.245** | 0.204 | **+0.041** |

+0.041 với n=49 (SE ≈ 0.06) là **nhiễu**. Và `P(true|fired)` loãng hoàn toàn: `AccessControl` nổ → TOD 46%,
DoS 15%, Reentrancy 15%; `IntegerOU` nổ → AccessControl 30%, Reentrancy 30%. 0.675 ở dev là **học thuộc**
(toàn bộ 123 dự đoán đến từ tra cứu `exact`). **Kết luận: anchor không phân biệt được lớp.**

**Thử 2 — `discriminate_v2.py`, naive Bayes trên token thô của hàm.** Cùng split, cùng baseline:

| tập (hold) | n | NB | prior | tăng |
|---|---:|---:|---:|---:|
| **wrong_class** | 49 | **0.408** | 0.163 | **+0.245** |
| `no_anchor` | 65 | **0.492** | 0.277 | +0.215 |
| tất cả span | 276 | 0.435 | 0.261 | +0.174 |
| dev (fit) | 420 | 0.938 | 0.198 | +0.740 (học thuộc) |

**Nội dung hàm có tín hiệu; tập anchor không có.** Trên 49 ca anchor gọi sai lớp, NB lấy lại 40.8% so với prior
16.3% — khoảng 3.5 sigma. Và nó cũng đạt 0.492 trên các ca `no_anchor`, thứ mà **không anchor nào với tới được**.

**Ý nghĩa định lượng.** Nếu phân biệt lớp hoàn hảo trong vùng đã tìm, DAppSCAN L1 ALL đi từ 0.573 lên
0.573 + 185/745 = **0.821**. NB thuần token đã hiện thực hoá 40.8% của phần đó → **+0.101 → 0.674**, tức
**lớn hơn toàn bộ phần tăng mà việc viết luật đạt được trong cả phiên (+0.064)**.

Phải nói kèm: **NB trên token thô là model yếu nhất có thể**, nên 0.408 là **sàn**, không phải trần. Model thật
trên slice (có AST/CFG/DFG, có tokenizer v10) phải vượt được. Và n=49 nên khoảng tin cậy rộng.

Ma trận nhầm lẫn trên hold có **cấu trúc hệ thống**, không loãng: UnusedReturn→Reentrancy 23, IntegerOU→DoSGas 11,
AccessControl→Reentrancy 11, Timestamp→IntegerOU 7. NB dự đoán Reentrancy quá nhiều — một prior lệch cần sửa.

**Kết luận cho hướng đi:** dư địa còn lại nằm ở **tầng model**, không ở tầng rule, và giờ đã có mục tiêu sạch
(không nhiễm, tách theo audit) cùng **baseline đã đo** để model phải vượt.

## F. Còn mở

1. Đọc FP của `SEM_INT` (1,446) và `ACC_V11_PRIV_FUNDS` (805) — hai nhóm nặng nhất chưa truy nguyên.
2. Neo ở **hệ quả** cho AccessControl (Wake cơ chế #2) — `PRIV_FUNDS` precision 0.023 là thấp nhất bộ.
3. Def→use index theo `referencedDeclaration` thay cho khớp theo tên trong `tod_v12`.
4. Điều kiện theo era cho `DOS_003/005`, `GAS_002` (C9).
5. `stateVariable: true` để lọc "ghi state" thật trong `ree_v11` (Wake cơ chế #3).

---

## G6 — the IntegerOU regression the SEM_INT veto costs (v13, DAppSCAN)

**Observed.** v13 vs v11, DAppSCAN L1: DoSGas 0.589 -> 0.679 (gas_v12), ALL 0.573 -> 0.583,
every other class unchanged, **IntegerOU 0.658 -> 0.639 (-3 functions)**. The regression is the
SEM_INT era veto, the same change that cut SEM_INT from 65 TP / 1565 FP to 61 TP / 1070 FP
(495 fewer false findings, lift 5.6 -> 7.7, precision 0.040 -> 0.054).

**Root cause, read case by case.** 7 annotated-IntegerOU functions lose their only anchor.
They are not one phenomenon:

| n | shape | is the veto wrong? |
|---|---|---|
| 3 | `>=0.8`, plain `+`/`-` on a guarded balance (`_balances[s] -= amount`; `benchmark + a - total + locked`; `data & (data-1)`) | **No.** In >=0.8 that underflow *reverts*. The annotation is real but it is an unexpected-revert/DoS finding, not integer overflow. Charter rule 4: taxonomy, not rule. |
| 1 | `>=0.8`, SafeMath `.sub()/.mod()` | **No.** SafeMath sub/mod still revert in >=0.8; they are redundant, not unsafe. |
| 1 | no arithmetic at all, body is one delegating call | **No.** Annotation-placement artifact. |
| 2 | `Units.percentage`: ABDKMath64x64 `denorm.divu(PERCENTAGE)` / `.mulu(...)` | **Yes.** The fixed-point libraries do the multiply in `assembly{}`/`unchecked{}` and carry their *own* require, so >=0.8 protects nothing here. |

**Fix attempted and MEASURED, then rejected.** Widen the "arithmetic the compiler cannot see"
probe past the `/` `%` operators:

- wide probe (every SafeMath-style method `.add/.sub/.mul/.div/.mod/...` + `assembly{`):
  recovers 3 annotated functions, un-vetoes **470** unannotated ones. Gives the 495 FP straight back.
- narrow probe (only assembly/unchecked-internal fixed-point: `divu mulu mulDiv mulWad* rayMul
  wmul rpow percentMul ...` + `assembly{`): recovers **2** annotated functions, un-vetoes **95**
  unannotated (4 already anchored elsewhere, so <=91 new false-anchor functions).
  Lift of the increment = (2/155)/(91/6487) = **0.92 — below 1, worse than random. Rejected.**

**Standing decision.** Keep the veto unchanged. -3 L1 functions on IntegerOU is the price of a
32% cut in the single largest FP source in the system, and 5 of the 7 silenced annotations are
not IntegerOU under >=0.8 semantics. Revisit only if the fixed-point cases are ever anchored by a
rule narrow enough to clear lift 1 on its own (an ABDK/PRBMath-specific anchor, not a veto hole).

**Charter note.** This iteration is what rule 7 is for: the fix was written, bounded on real data,
and killed by its own measurement before it could be shipped. Cost: one afternoon, zero regression.

---

## G7 — the interprocedural route measured, and why it does not pay

The largest single group of Reentrancy `no_anchor` misses (7 of the 21 on the dev half) is
interprocedural: the external call and the state write are in a callee, the annotation is on the caller.
`MiniDOGE.transfer -> _transfer`, `BsktEthLPPool.exit -> withdraw/getReward`,
`BorrowerOperations._moveTokensAndETHfromAdjustment -> _withdrawLUSD`, `_delegate -> _moveDelegates`.
Every rule in this project is intra-function, so none of them can see any of it. The obvious next move
is a call graph — `solidity_cfg_dfg_builder.py` builds per-function CFG and DFG but has no inter-function
edges, so this would be a real build, including a change to the per-function rule interface.

Charter rule 7 says measure first. `probe_rule.py` was extended to hand a candidate the whole file, so
summary-based interprocedural analysis — Slither's approach, `all_internal_calls` crossed with
`all_state_variables_written`, closed transitively — could be measured without building anything.

**Attempt A: external call = a fixed list of method names.** 0 TP on dev AND hold, fpr 0.0033.
Cause, found by running it on the motivating case: `MiniDOGE._transfer`'s external call is
`uniswapV2Router.swapExactTokensForETH(...)`, which is on no list. A name list cannot define
"external call" for real DeFi code.

**Attempt B: external call = structural.** Any member call `X.Y(` whose base is not a language namespace
(`msg block tx abi super this address type`) and whose member is not a pure helper. This is what an
external call *is* in Solidity, modulo library calls and array builtins.

| depth | dev rec / lift | hold rec / lift | NEW on hold |
|---|---|---|---:|
| 1 hop | .063 / **2.7** | .000 / 0.0 | 0 |
| 2 hops | .063 / **1.9** | .051 / **2.5** | 2 |

**Lift 1.9–2.7.** The predicate fires on 2–3% of every unannotated function in the corpus: roughly 200
false anchors for 2 true ones. It carries almost no information, and the reason is structural rather than
a tuning problem: *"calls something that eventually makes a member call and then writes state"* is true
of a large fraction of all functions in any real codebase. Reachability alone is not a signal.

**What the successful tools have that this does not.** Slither and Securify do not decide on reachability;
they decide on **variable identity** — the state variable written after the call is the same one read
before it — and on **callee trust**. Carrying variable identity across the call graph needs the DFG joined
to the call graph, and this project's DFG is per-function.

**Consequence for the ceiling claim, stated plainly.** The rule ceiling of +0.179 L1 on DAppSCAN (133
`no_anchor` misses) is an upper bound on *existence*, not on *achievability at useful lift*. Measured per
group: ~7 of 21 dev Reentrancy misses need cross-function dataflow on a named variable (lift ~2 without
it), another ~7 come from a single audit directory and are one observation rather than seven, and ~3 are
guard-present centralization findings that are a taxonomy question. The reachable remainder is what the
last three iterations actually delivered: 3, 2 and 1 functions.

**Standing decision.** Do not build an inter-function call graph for anchor rules on reachability alone.
If it is built, build it to carry variable identity, and re-measure against this lift-2 baseline before
believing it.

---

## G8. 12% of DAppSCAN's annotations never reach a rule, and the cause is in the compiler stage

**How this was found.** Not by looking for it. `ACC_V12_RECV_WRITES` fired 60 times on Salzano but was
absent from the DAppSCAN and SmartBugs per-rule tables altogether — neither a TP nor an FP. The single
DAppSCAN finding turned out to sit at `Token.sol:158`, and the span lookup returned `spans near: []`: the
finding was in no function span, so the per-function accounting counted it in neither column. That file is
`pragma ^0.4.4` with `throw` and `var`, and it produces no AST.

So I stopped and measured the thing itself instead of the rule.

### The measurement (`/tmp/.../span_loss.py`, DAppSCAN, v14 cache)

| fate of a locatable CL10 annotation | n |
|---|---:|
| inside some function span (a rule can see it) | 528 |
| in a file with **no AST** — contributes no spans at all | **57** |
| in a parsed file but outside every span | **15** |
| | **600** |

**12.0% of the benchmark's locatable CL10 annotations never reach a rule.** The headline
`L1 = 0.593` is therefore *recall conditional on the file compiling*. Against the annotation set it is
528/600 = 0.880 reachable, so end-to-end ≈ 0.593 × 0.880 = **0.522**.

Loss is spread across every class (frac lost: Timestamp 0.208, IntegerOU 0.155, DoS 0.143, DoSGas 0.140,
AccessControl 0.122, Reentrancy 0.104, UnusedReturn 0.069, TOD 0.053), and across audit directories — the
worst single one loses 3. It is not one project's fault.

**This matters more than it looks.** 57 annotations is roughly ten times what the last three rule
iterations recovered put together (3 + 2 + 1 = 6 functions, G6/G7).

### Why the files fail — a scissor, each blade solved by the other

The existing `_fixv3_parse_only_ast` fallback is well built and covers 668 DAppSCAN files, yet it returns
`None` for **all 81**. Measured per version (`po_why.py`, `stub_why.py`), every candidate fails with
`ParserError`, for two opposite reasons:

| versions | has `settings.stopAfter='parsing'` | parser accepts 0.4 grammar | why it fails here |
|---|---|---|---|
| 0.8.19, 0.7.6 | yes — imports are never resolved | **no** | `Expected a state variable declaration. If you intended this as a fallback function…` (37/54), `Expected '{' but got 'constant'`, `throw`, `var`, `finney` |
| 0.4.11, 0.4.12 | **no** — standard-json calls the import read callback | yes | `Source "CrowdsaleBase.sol" not found: Unknown exception in read callback` |

79 of the 81 files carry `import`. And the dependencies are mostly **not in the corpus**: 50 bare imports of
`zeppelin-solidity`, 42 `@openzeppelin`, 26 `@0x`, 19 `@aragon`, plus 61 relative imports whose target file
does not exist. DAppSCAN-source is a partial extraction. Real compilation was never going to work:
`solcx.compile_files` with the file's own directory as base path recovers only 20 of 81, and the other 61
die on `File outside of allowed directories`.

Note also that `compile_with_correct_solidity_version(source_code)` takes **text, not a path**, so
`import "./Sibling.sol"` has nothing to resolve against even when the sibling is right there on disk.

### The fix — `pick_by_class/rules_v11/era_downconv.py`

Two parts, both small:

1. **Stub the imports.** standard-json resolves an import from its own `sources` map, so one empty entry per
   import target means the read callback never fires. This alone took the 81 from 0 to 27.
2. **Down-convert the 0.4-era tokens the *parser* objects to**, so 0.8.19 accepts the file: nameless
   `function ()` → `fallback ()`, function-header `constant` → `view`, `throw;` → `{    }`, `var` → blank,
   `finney`/`szabo` → `ether`, bare Yul builtins → `0`, reserved words (`apply`, `supports`) → `appl_`,
   `support_`, extra pragmas blanked, and the version pragma widened to `*`.

**Every rewrite keeps the exact byte length** — the same contract `blank_comments_keep_bytes` already
honours — so solc `src` offsets and line numbers stay valid. `downconv` asserts it.

That byte-preserving contract is what makes the *semantics-destroying* rewrites safe. `gas` → `0` and
`var` → blank change what the code means. They are only ever used to obtain **function spans**: this AST is
already marked `parse_only=True` (no types, no `referencedDeclaration`), and the rules read the original
cleaned text, never the down-converted bytes. Nothing downstream of spans sees them.

### Measured result

| step | files of 81 with an AST |
|---|---:|
| as shipped | 0 |
| + import stubs | 27 |
| + fallback / constant / throw | 45 |
| + remaining rewrites | 75 |
| of which also needed the pragma widened | (4 → 75; see below) |

The pragma matters: without widening it, 0.8.19 refuses the file outright, and the first run of this module
read **4/81** instead of 75/81. Worth recording as a near-miss — the module was already correct and the
measurement was wrong.

**On cleaned source, 55 of the 57 stranded annotations now fall inside a function span.** Reachability
528/600 → **583/600 = 0.972**. Recovered by class: IntegerOU 15, DoSGas 10, Timestamp 8, Reentrancy 7,
AccessControl 6, UnusedReturn 4, DoS 3, TOD 2. Six files still have no AST; two annotations stay lost.

### What this does NOT do, stated plainly

**It will not move L1.** A file that starts producing spans adds its annotated functions to the
*denominator* at the same time as the numerator. If the rules fire on the recovered functions at the
current per-class rate, the L1 rate is unchanged by construction. What improves is end-to-end recall
against the annotation set, which is the only number that can honestly be compared with a "99+" target.

So the honest statement of the target changes shape: the ceiling on DAppSCAN is not one number but two —
reachability (now 0.972, was 0.880) times detection-given-reachability (0.593).

### Blast radius

The hook in `ext_measure.job()` runs **only** when every other compile path has already returned no AST,
so no file that compiles can be affected. That is why the v15 caches could be seeded from v14 with just the
`no_ast` records removed instead of re-analysing 3 273 files, and why the claim "no regression" is
structural here rather than something to be hoped for and checked.

### G8b. The residual 2.8% is a unit mismatch, not a bug — reachability is closed

After `era_downconv`, 583/600 locatable CL10 annotations reach a rule (was 528). The remaining 17 were
read individually (16 outside every span, 1 in a file that still will not parse):

| what the annotated line actually is | n |
|---|---:|
| a **comment** line — `/// @param _symbol Symbol.`, `// SWC-107-Reentrancy: L79`, `/**`, or `<eof>` | 8 |
| a contract-level **state variable declaration** — `uint256 public constant INITIAL_SUPPLY = 2623304 * (10 ** 18);`, `bool lockPresale;`, `uint16 public maxCurrencyId;` | 6 |
| `using SafeMath for uint;` — the auditor annotated the import as the IntegerOU evidence | 2 |
| file still unparseable | 1 |

None of these is a span-extraction fault. The 8 comment-line cases are ground-truth location artifacts. The
other 8 are **declaration scope**: an IntegerOU finding on `INITIAL_SUPPLY = 2623304 * (10 ** 18)` or a
Timestamp finding on `uint256 public fundingStartBlock;` sits outside every function body, so a
function-level anchor cannot represent it *by definition*. That is charter rule 4 — a definition mismatch is
a taxonomy problem, not something a rule or a parser fixes.

**Standing decision.** Treat DAppSCAN reachability as closed at 0.972 and stop spending iterations on it.
If declaration-scope findings are ever wanted, they need a second anchor unit (contract scope) and a
denominator change, decided before any rule is written for them — not a widening of function spans.

---

## G9. IntegerOU: arithmetic outside an assignment, and the best-attested rejection yet

**Target chosen by ceiling (charter rule 7).** On v15, IntegerOU has the largest `no_anchor` pool —
42 of 165 — and 8 of them are brand new, from the files `era_downconv` recovered, spread over **7**
audit directories. The dev/hold split was applied in the harness before a single case was read.

**The dev half is 18 cases over 11 audit directories, and 8 share one shape:** raw arithmetic
somewhere other than an assignment.

| case | code | position |
|---|---|---|
| `Meta.getMinter` | `require(_index <= getMinterLength() - 1, …)` | require condition |
| `vDSGToken.setMintLimitRatio` | `require((max - min)/10**16 > 0, …)` | require condition |
| `RCTreasury.balancedBooks` | `assert(address(this).balance >= totalDeposits + totalMarketPots)` | assert, in a **modifier** |
| `StakingModel.calculateVTHO` | `return ((vetAmount * 5) / (10**9)) * (t2 - t1);` | return expression |
| `Keep3rV1Oracle.{div,mul,fraction}` | `return uq112x112(self._x / uint224(x));` etc. | return expression |
| `RICEToken.lockInvestor` | `transferWithLock(…, (amount / 8) * 10 ** decimals(), …)` | call argument |

**INT_011 excludes all of it deliberately**, and its reasons are in the code:

```python
if re.match(r'(?:function|modifier|event|emit|pragma|import|using|require|assert|for)\b', text):
    continue
is_check = ... or bool(re.search(r'[<>]=?|[=!]=', re.sub(r'[\+\-\*]=', '', text)))
if not hit and not is_check:                  # the binary scan never runs on a comparison line
...
if left in ('return', 'throw', 'else', 'emit', 'delete', 'new'):
    continue                                  # treated as a unary sign
```

The stated reason — *"phep toan chi de KIEM TRA, khong luu ket qua"* — is right for the classic
overflow self-check `if (a + b < a) throw;` and **wrong** for `require(getMinterLength() - 1 >= _index)`,
where the subtraction underflows *before* the comparison runs. Two different things were conflated.

**A second, smaller conflation.** INT_011 also calls a literal operand benign (*"phep toan voi hang so
(x - 1)"*). That holds for `+` and `*` — a small constant cannot overflow a 256-bit word — and is
wrong for **subtraction**: `x - 1` underflows at `x == 0`, which is exactly the Meta.getMinter bug.

### Measured, both benchmarks, before anything shipped

The miss decomposition used a `sha1%2` split and `probe_rule` uses `md5(salt|audit)%5<3`. 4 of the 11
audit directories read fell on probe_rule's hold side, so `--force-dev` was added to move them to dev:
**the held-out set shrinks rather than an in-sample number being reported as held-out.**

| candidate | dappscan dev rec/lift NEW/aud | dappscan hold | salzano rec/lift NEW | verdict |
|---|---|---|---|---|
| `INT_V13_RET_ARITH` | .090 / 10.4 — 0/0 | .063 / 9.8 — 1/1 | .124 / **5.1** — 1 | **KEEP** |
| `INT_V13_CHECK_ARITH` | .054 / 9.8 — **5/5** | .016 / 3.5 — 0/0 | .013 / **0.6** — 1 | reject |
| `INT_V13_MIXED_SAFEMATH` | .009 / 7.0 — 1/1 | .000 / 0.0 — 0/0 | .003 / 0.9 — 0 | reject |

### The finding worth keeping is the rejection

`INT_V13_CHECK_ARITH` is **the best-attested candidate this project has produced, and it still fails.**
Its dev evidence is 5 new annotated functions from **5 distinct audit directories** — five independent
auditors on five unrelated projects agreeing, which is precisely the evidence shape every earlier
rejection (`REE_V12_BAL_DELTA`, `ACC_V12_OPEN_INIT`) lacked. On Salzano it scores **lift 0.6: worse than
random**, at fpr 0.0225 — about 980 false anchors for 15 true.

**So audit-directory diversity inside DAppSCAN does not predict generalisation across benchmarks.** This
is the same wall as RESULTS_discrimination_v3 (macro-recall 0.430 within DAppSCAN against a 0.125 floor,
0.180 on Salzano against a 0.143 floor) reached from a completely different direction. Stratifying the
dev/hold split by project — the strongest internal protocol available here — is still internal
validation. Nothing but a second corpus tests the thing that matters.

**Standing decision.** Dev-half agreement across N audit directories is not evidence of generalisation,
however large N is. No candidate ships on DAppSCAN evidence alone, whatever its lift or its spread.

`INT_V13_MIXED_SAFEMATH` was aimed at the Keep3rV1Oracle family, where SEM_INT's veto reads the SafeMath
call and goes quiet while the auditor points at the raw `/` beside it (`amountA.mul(reserveB) / reserveA`).
Salzano lift 0.9 — random. **The G6 veto trade stands unchallenged after a second attempt to undo it.**

`INT_V13_RET_ARITH` is kept on the criterion applied to every candidate so far: NEW > 0 on a benchmark it
was not fitted to, and lift well above 1 on all three measurements. Stated plainly: its L1 contribution is
about **2 functions**, its fpr (0.0065–0.0244) is higher than `REE_V12_TWO_XFER`'s (0.0031–0.0078), and
most of what it buys is redundant evidence on functions that already have an anchor — which L1 does not
score, but a label model can use.

Era-gated to pre-0.8 at the call site (`ERA_PRE08_ONLY`), because `anchors()` sees only a function body
and G6 settled that arithmetic the ≥0.8 compiler checks is not IntegerOU.

---

## G10. The rules already shipped had never been audited across all three benchmarks at once

Every *candidate* gets the lift test before shipping. The rules **already in the set** never did, on
all corpora simultaneously. Keyed by (class, pattern_id) — one pid can serve two classes, and
collapsing them hides exactly these cases — three rules are **below random somewhere**:

| class | rule | DAppSCAN | SmartBugs | Salzano | total |
|---|---|---|---|---|---|
| UnusedReturn | `RET_001` | lift **28.6** | 0 TP / 5 FP | lift **0.23** | 52 TP / 871 FP |
| DoS / DoSGas | `GAS_GFB` | **0 TP** / 497 FP | **0 TP** / 28 FP | lift **0.41** | **1 TP / 993 FP** |
| IntegerOU | `INT_003` | lift 2.4 | 0 TP / 15 FP | lift **0.87** | 7 TP / 286 FP |

### `RET_001`: the measurement stopped me from deleting a good rule

The obvious read of lift 0.23 is "era-specific, gate it to ≥0.5". Measured instead of assumed:

| | pre-0.5 | ≥0.5 |
|---|---|---|
| DAppSCAN | 7 TP / 13 FP — **precision 0.35** | 58 TP / 446 FP |
| Salzano | 1 TP / **505 FP** — precision 0.002 | 0 TP / 2 FP |

Same rule, **same compiler era**, precision differing **175×**. So the difference is not in the code
and not in the era: **Salzano's UnusedReturn label set does not cover this sub-kind.** Salzano annotates
unchecked `.send`/`.call` returns — which `EXC_007` catches at lift 392 — and not ignored ERC-20
`transfer`/`approve` return values, which is what `RET_001` is for.

**`RET_001` is kept.** An era gate would have cost 7 real DAppSCAN detections to remove a Salzano
labelling artifact. This is charter rule 4 (a definition mismatch is a taxonomy problem) and charter
rule 1 (measure on both before concluding) catching a prune that looked obvious.

### `GAS_GFB`: pruned, and its provenance says why

No corpus likes it: 0 TP on DAppSCAN, 0 TP on SmartBugs-curated, and on Salzano — the only corpus where
it has a single true positive — **lift 0.41, below random**. 1 TP against 993 false anchors.

Its own docstring in `dos_v2.py` names the source: *"HuangGai DosByComplexFallback"*. **HuangGai is a
synthetic bug-injection set that this project forbids training or measuring on** (`HANDOFF.md:85`). The
rule was fitted to injected bugs and does not transfer, for a reason that is visible once stated: a
payable fallback that writes state is ordinary in real contracts, and only becomes a denial of service
if someone pays in with a 2300-gas `transfer`/`send`. The injection set made that the common case.

Pruned behind `RULES_PRUNE_V1=1`, default **off** so no other session's measurement moves, and pinned in
`env_prod.sh`. Takes effect from v17; v16 ran without it on all three benchmarks and stays internally
consistent.

**Standing decision.** Audit the shipped set the same way candidates are audited, keyed by (class, pid),
whenever a benchmark is added. And before pruning on a bad lift, split the rule's own findings by era and
by corpus: `RET_001` shows a corpus labelling difference can look exactly like a broken rule.

---

## G11. TOD: the obvious import from a reputable tool cannot reach a single case

TOD is the weakest class on **both** large benchmarks (DAppSCAN 0.308, Salzano 0.357), which by G9's
standard is the best kind of target — two independent corpora pointing at one place.

**Research step (charter: read the theory in reputable repos).** `eth-sri/securify2` is on disk. Its TOD
family is the canonical formalisation, in Datalog:

```
// abstract-tod-pattern.dl
violationInContext(callContext, "") :- applicableInContext(callContext),
    dependency(call, dependency), mustDepeondOnState([dependency, context]).
mustDepeondOnState(element) :- dataflow.isDerivedFrom(element, load),
    storageAnalysis.mustDependOnPrecedingTransaction(load).
```

with three instantiations — `tod-amount` (the value), `tod-receiver` (the address), `tod-transfer`
(whether it executes) — and **all three share one applicability condition**:

```
externalCall(call), callValue(call, amount), !valueOf([amount, context], "0")
```

an external call sending **non-zero ether**.

**Ceiling check before writing anything (charter rule 7):** of DAppSCAN's 33 TOD `no_anchor`
functions, how many contain such a call?

| | n |
|---|---:|
| contains an ether-sending call | **0** |
| contains any external call | 10 |
| contains **no call at all** | **23** |

**Securify's TOD definition cannot reach one single case.** Ten minutes of measurement instead of a day
of implementation. Taking the vocabulary of a reputable tool (charter rule 8) still requires checking
that the vocabulary describes the data.

### What DAppSCAN actually calls TOD

The 9 dev `no_anchor` cases, from 9 distinct audit directories, read after the split:

| n | shape |
|---:|---|
| **3** | literally `approve()` — the ERC-20 approve race, SWC-114's own textbook example |
| 1 | `Synthetix.exchange` — exchange front-running |
| 1 | `ImpossibleWrappedToken.deposit` — balance-delta accounting |
| 1 | `StrategyUtils.getAmountOut` — spot quote from a router |
| 3 | setter / initializer / commit-reveal ordering (`setRequesterBlockStatus`, `initializeHermez`, `convict`) |

Three candidates measured on both benchmarks:

| candidate | dappscan dev | dappscan hold | salzano | verdict |
|---|---|---|---|---|
| `TOD_V14_APPROVE_RACE` | .086 / 9.6 — 3/3 | .097 / **10.1** — **2/2** | .071 / 3.2 — 0 | see below |
| `TOD_V14_SPOT_UNBOUNDED` | .069 / 10.8 — 1/1 | .065 / 11.9 — 2/2 | .000 / **0.0** — 0 | reject |
| `TOD_V14_APPROVE_STRICT` | .052 / 21.9 — 1/1 | .032 / 14.1 — **0/0** | .071 / 3.2 — 0 | reject |

`TOD_V14_SPOT_UNBOUNDED` looked good on both DAppSCAN halves and fires on **0 of 14** Salzano positives:
another instance of G9's rule.

`TOD_V14_APPROVE_RACE` is the first TOD candidate with consistent lift across dev and hold (9.6 / 10.1)
and NEW > 0 on hold from two distinct audit directories. It also costs about **1 180 false anchors across
the three corpora for 2 held-out functions** — the same bracket as `INT_V13_RET_ARITH` (~1 150 for ~2)
and 5–12× worse than every other rule kept so far:

| kept rule | FP over 3 corpora | NEW functions | FP per function |
|---|---:|---:|---:|
| `GAS_V12_LOOP_HOISTED_LEN` | 143 | 3 | 48 |
| `ACC_V12_RECV_WRITES` | 63 | 1 | 63 |
| `REE_V12_TWO_XFER` | 344 | 3 | 115 |
| `INT_V13_RET_ARITH` | ~1 150 | ~2 | **~575** |
| `TOD_V14_APPROVE_RACE` | ~1 180 | 2 | **~590** |

**The criterion I had been applying was incomplete.** "NEW > 0 out of sample and lift > 1" has no floor
on false anchors per gain, and the last two candidates cost ten times what the first three did. Deciding
both on the v16/v17 numbers together rather than shipping one and then arguing about the other.

### G10b. 32 rules fire and hit nothing on any benchmark — but most cannot be judged

With TP = 0 the lift is undefined, so G10's test does not see these. 32 rules produce ≥5 false anchors
and **zero** true positives on all three corpora: **1 511 false anchors in total**.

The number that matters is the breakdown, not the total: **only 201 of those 1 511 come from rules that
are testable on ≥2 benchmarks.** For the rest, the class has positives on just one corpus, so "0 TP" is
one observation. Deleting on that would be the mistake G9 made standing: acting on single-corpus
evidence. **No mass prune.**

One family is an exception, and it is not really about the rules:

| CallToUnknown rule | TP (all 3) | FP (all 3) |
|---|---:|---:|
| `CTU_002` | 5 | 854 |
| `CTU_003` | 1 | 47 |
| `CTU_007` | **0** | 213 |
| `CTU_008` | **0** | 165 |
| `CTU_006` | **0** | 99 |
| `CTU_010` | **0** | 63 |
| `CTU_009` | **0** | 13 |

Five of seven never hit anything, and the whole class has **11 positives on DAppSCAN and none on either
other benchmark** (L1 0.545 = 6 of 11). CallToUnknown is not measurable in this project: 11 cases on one
corpus cannot separate a working rule from a lucky one, and the 1 241 false anchors the family produces
are paid on every corpus.

This is the evidence for **step 4 of the 5-step plan** (drop DoSGas/CallToUnknown from the headline
taxonomy), which has been pending since before this ledger started. For CallToUnknown the case is now
quantified: report it separately or not at all, and do not spend iterations on it. DoSGas is different -
112→126 positives on DAppSCAN and a rule at lift 21 - so that half of step 4 should not be done.

---

## G12. INT_V13_RET_ARITH withdrawn, and the probe that approved it was measuring the wrong thing

**Production numbers after v16 shipped it:**

| benchmark | TP | FP | lift |
|---|---:|---:|---:|
| DAppSCAN | 3 | 95 | 4.1 |
| SmartBugs-curated | 0 | 5 | — |
| Salzano | 2 | 852 | **0.1** |

Net gain over three corpora: **+1 annotated function on DAppSCAN, +1 on Salzano**, for 952 false
anchors — and below random on Salzano, which is the exact test that pruned `GAS_GFB` in G10.
Withdrawn: `int_v13.KEEP` is now empty, the code kept because the mechanism is sound.

### The probe said Salzano lift 5.1. The error was mine, and it was structural

`probe_rule` computed lift on the candidate **in isolation**: its recall over all annotated
functions of the class, against its fpr over all unannotated ones. Production **dedupes**. On a
class already near saturation — Salzano IntegerOU is at 0.968 — almost every annotated function the
candidate fires on is *already anchored by INT_011/INT_008/INT_009*, so:

- its true positives are **absorbed** (138 isolation hits → 2 surviving TPs),
- its false positives are **not** (nothing else was flagging those functions).

Isolation lift is therefore meaningless once a class is saturated, and it is systematically
optimistic. `probe_rule` now reports:

| column | meaning |
|---|---|
| `NEW` | annotated functions with **no anchor of the class yet** that the candidate adds |
| `NEWFP` | unannotated functions with no anchor yet that it would also add |
| `FP/NEW` | false anchors paid per function gained |
| `mlift` | lift computed **only** over functions with no anchor of the class yet |

Re-measured on the pre-v16 cache, this rule reads **mlift 1.3, FP/NEW 835** on Salzano. That is what
should have been read, and it predicts the production outcome.

**Standing decision.** Decide candidates on `mlift` and `FP/NEW`, never on isolation lift. Isolation
lift answers "is this predicate informative about the class", which is not the question; the question
is "does it add anchors a rule does not already place, and at what price".

### A second correction: the FP-per-gain table in G11 was wrong

G11 reported `TOD_V14_APPROVE_RACE` at ~1 180 false anchors for 2 functions (~590 each) and
`INT_V13_RET_ARITH` at ~1 150 for ~2. Those came from `fpr × all negatives`, which counts false
findings on functions that **already carry an anchor of that class** — there no new function is
falsely flagged, so they are not a cost in the unit the metric uses (charter rule 2). On marginal
counts:

| rule | FP/NEW, corrected |
|---|---:|
| `GAS_V12_LOOP_HOISTED_LEN` | 48 |
| `ACC_V12_RECV_WRITES` | 63 |
| `REE_V12_TWO_XFER` | 115 |
| **`TOD_V14_APPROVE_RACE`** | **30 dev / 36 hold** |
| `INT_V13_RET_ARITH` (Salzano) | **835** |

So `APPROVE_RACE` is the *cheapest* rule in the set, not the most expensive, and `RET_ARITH` is
worse than G11 said. The ranking in G11 was inverted for both.

---

## G13. The approve race was already implemented twice. What is actually new is the wrapper

Before shipping `tod_v14`, a check of the existing code found the mechanism already present **twice**:

1. **`TOD_T1`** (via `tod_v2`, active under `RULES_TOD_V2=1` in the production flags) — the approve
   race, shipped and measured: DAppSCAN 3 TP / 133 FP, Salzano 1 TP / 1 118 FP, SmartBugs 1 TP / 4 FP.
2. **`TOD_010`** (`_V4_TOD010`, `vulnerability_analyzer.py:13`) — default **off**, with the reason
   recorded in the flag's own comment: *"INDEP-DEV CGT P 0.957->0.756 -> TAT, giao chuyen gia TOD"*.
   An earlier session measured a precision drop from 0.957 to 0.756 on an independent dev set,
   disabled it, and handed the class to `tod_v2`. **That decision stands; nothing here overrides it.**

So the question became: what does `tod_v14` add that `TOD_T1` does not? The probe's own two variants
isolate it. `TOD_V14_APPROVE_STRICT` requires the allowance write to be *in* the function, as
`TOD_T1` does (`allowed[a][b] = v`), and adds **NEW 1 on dev, 0 on hold**. `TOD_V14_APPROVE_RACE`
also accepts the delegating form and adds **NEW 3 on dev, 2 on hold**. The entire difference, and
therefore all of the gain, is the wrapper:

```solidity
function approve(address spender, uint amount) public returns (bool) {
    _approve(msg.sender, spender, amount);     // the write is in ANOTHER function
    return true;
}
```

The annotation sits on the public `approve`; the allowance write sits in the internal `_approve`. Any
rule keyed on the write inside the function body structurally cannot anchor the annotated function.
That is 2 of the 3 dev approve cases (`ERC20.approve`, `TokenInfo.approve`); `ERC20Facet.approve`
writes directly and `TOD_T1` can already see it.

It ships on DAppSCAN evidence, which G9 forbids in general, and the exception is argued on numbers:
**Salzano cannot test it.** TOD there has 14 positives with 5 anchored, leaving 9 addable; at this
rule's DAppSCAN marginal recall (~5%) the expected Salzano hits are 0.5, so 0 is uninformative. That
is not the `INT_V13_CHECK_ARITH` situation, where Salzano had 37 addable positives and `mlift` was
measurable at 1.4. Cost of shipping anyway: 134 marginal false anchors on Salzano, where 0.4-era
token code rarely uses the OpenZeppelin `_approve` idiom — which is also why the gain there is 0.

**Standing decision.** Before writing a candidate, grep the existing rule set for the mechanism. Two
prior implementations of this one existed, one of them disabled for a measured reason, and neither
turned up until the wiring was already done.

---

## G14. Why DAppSCAN L1 is 0.593, measured: reach is at 85% of its ceiling

Asked directly: if the rule set is not weak, what is it? Answer, per class, using a **semantic**
precondition - a feature without which no rule that sees only this function can ever fire.

An earlier version of this used loose syntactic preconditions and reported a ceiling of 0.830.
Tightening showed how much that inflates, and the Reentrancy case is the one to remember:

| Reentrancy's 69 DAppSCAN misses, tightened step by step | n |
|---|---:|
| no member call at all | 20 |
| a member call but no hazard call (`SafeMath.add`, `balanceOf`, …) | 24 |
| a hazard call but **already guarded** with `nonReentrant` | 4 |
| a hazard call, unguarded, but **no state write after it** - no CEI violation | 20 |
| **a real CEI violation the 22 shipped Reentrancy rules still miss** | **1** |

One. Of sixty-nine. The loose measure had called 53 of them reachable.

| class | L1 now | attainable | reachable misses |
|---|---:|---:|---:|
| Reentrancy | 0.496 | **0.504** | 1 / 69 |
| TOD | 0.363 | 0.495 | 12 / 58 |
| IntegerOU | 0.615 | 0.736 | 21 / 67 |
| DoSGas | 0.651 | 0.746 | 12 / 44 |
| UnusedReturn | 0.685 | 0.852 | 18 / 34 |
| AccessControl | 0.567 | 0.783 | 13 / 26 |
| Timestamp | 0.807 | 0.830 | 2 / 17 |
| **ALL** | **0.593** | **0.699** | **87 / 335** |

**248 of the 335 misses are on functions that do not contain their own class's semantic
precondition.** L1 0.593 is 85% of the 0.699 that is attainable. Reach is nearly exhausted.

### L2 is not a ceiling, and I had been treating it as one

L2 = 0.806 looks like 0.213 of free headroom - "the anchor is in the right function, only the class
label is wrong". It is not. In **all 175** wrong-class misses the gold class **never fired**:

```
gold class present among the classes that fired: 0 of 175
```

So there is nothing to re-rank to; arbitration cannot produce a class no rule emitted. L2 mostly
measures how broadly the noisy rules fire (`ACC_V11_PRIV_FUNDS` alone: 2 448 false anchors). The
no_anchor / wrong_class split is cosmetic - both need a detector for the gold class.

### And interprocedural analysis is 9%, not the main cause

I had told the user, and written in G7, that the remaining mass is interprocedural. Measured over
all 335 misses by asking whether a local callee holds the class's precondition:

| | n | % |
|---|---:|---:|
| the function itself has the precondition | 195 | 58% |
| only a local callee has it → needs cross-function analysis | **29** | **9%** |
| calls local functions, none has it | 50 | 15% |
| no local callee at all | 61 | 18% |

(The 195 is the loose measure; tightening it is what produced the table above.) **Cross-function
analysis would address 9% of the misses.** G7's own finding - reachability-only interprocedural
analysis at lift 1.9-2.7 - was consistent with a small bucket, and I should have read it that way
instead of calling it the main blocker.

**Conclusion to state plainly.** 0.593 on DAppSCAN is not a weak rule set. The architecture is
per-function text/AST anchors; DAppSCAN's annotations are auditors' findings about contract-level
and cross-function properties, and 30% of them are on functions that do not contain the feature
their own class names. SmartBugs-curated (0.958) and Salzano (0.946) are textbook single-function
bugs, which is what this architecture is for.

---

## G15. The product is labels, not anchors - and a per-class policy over the SAME rules is 2-11× better

The objection that reframes everything: *a rule that labels wrongly teaches the model wrongly.* The
deliverable is weak labels for training, so the binding quantity is **precision**, and
RESULTS_label_model_2026-12-08 already measured it: OR-voting on real audited DApp code gives
**precision 0.003-0.087**. The labels fed to training on that code are mostly wrong. That is the real
ceiling on the 99% goal, and it is in the labels, not the model or the tokenizer.

That document also measured why a label model did not fix it: Dawid-Skene **loses to picking the
single best rule**, because the rules are **correlated** - many fire on the same line - which breaks
its conditional-independence assumption. It misestimates rule sensitivity by 3× to 17×.

**That diagnosis names its own fix, and it had never been tried.** 22 of the rules are `REEN_V10_*`
variants of one mechanism; counting raw pids lets one mechanism agree with itself. `label_policy.py`
collapses each mechanism family to a single vote and compares four policies, fitted on the DAppSCAN
dev audit directories only:

| policy | |
|---|---|
| `OR` | any rule of the class fires — what `label_unified_v9` does today |
| `BEST` | the single best rule on the fit split, with a **minimum support of 20** |
| `PREC-GATE` | OR over rules whose fit precision clears a threshold |
| `FAMILY-2` | **two distinct mechanism families** must fire — the correlation fix |

Held-out results, versus OR:

| class | set | OR F1 | best policy | F1 | precision |
|---|---|---:|---|---:|---|
| AccessControl | salzano | 0.060 | FAMILY-2 | **0.291** | 0.031 → **0.344** (11×) |
| AccessControl | dappscan-hold | 0.053 | FAMILY-2 | **0.121** | 0.028 → **0.182** (6.5×) |
| AccessControl | smartbugs | 0.255 | FAMILY-2 | **0.316** | 0.150 → 0.353 |
| IntegerOU | dappscan-hold | 0.131 | BEST | **0.247** | 0.073 → 0.172 (2.4×) |
| UnusedReturn | dappscan-hold | 0.144 | BEST | **0.196** | 0.080 → 0.129 |
| Timestamp | dappscan-hold | 0.089 | FAMILY-2 | 0.110 | |
| TOD | dappscan-hold | 0.045 | BEST | 0.062 | |

**5 of 8 classes improve on DAppSCAN hold, with precision gains of 2-6.5×, and no new rule was
written.** On Salzano and SmartBugs OR is already near-optimal except AccessControl, because recall
there is 0.95+ and gating costs more recall than it buys precision.

The class that moves most, AccessControl, moves under **FAMILY-2** - requiring independent
mechanisms. That is the correlation fix working exactly where the diagnosis pointed, and it is the
evidence that a model over rule signatures can help, provided correlated rules are collapsed first.

**A bug found and fixed inside this measurement.** The first run had no minimum support, so `BEST`
selected rules with 1-3 firings on the fit split (`TOD_T7` n=1, `DOS_006` n=1, `INT_002` n=3) and
`BEST`/`PREC-GATE` were measuring noise. With a floor of 20 the comparison is fair, and `BEST` then
wins outright on IntegerOU, UnusedReturn and TOD.

**Next step this implies.** The labelling policy should be chosen **per class**, on dev, instead of
one global OR - a measured improvement to the actual product that costs no new rules. Absolute
numbers on DAppSCAN stay low (best F1 0.247): on that corpus the labels are not usable at any
policy, which G14 explains.

---

## G16. Per-class labelling policy: worth exactly one class. Signature model: worth exactly one class.

Two things were asked for and both are now measured rather than argued.

### The per-class policy (`label_emit.py`)

**First attempt, and its failure.** Selecting the policy per class on DAppSCAN dev and applying it
everywhere is **worse** on the other corpora: UnusedReturn F1 0.509 → 0.002 on Salzano, 0.876 →
0.000 on SmartBugs. Cause: `BEST` pins a rule identity, and `RET_001` barely fires on 0.4-era code
where `EXC_007` dominates at lift 392. **A labelling policy fitted on one corpus transfers no better
than a classifier does** (G9 again, now at the labelling layer).

**Second attempt: the worst-case ceiling.** Choosing per class to maximise the *minimum* F1 across
all three corpora — an illegitimate selection, since it uses the check sets, used only to bound the
idea — beats OR on **3 of 9 classes**: AccessControl ×2.28, IntegerOU ×1.88, Timestamp ×1.24. Of
those, only AccessControl and Timestamp use a corpus-invariant policy (`FAMILY-2`); IntegerOU's win
pins a rule identity and is not portable.

**A bug in that criterion, caught by running it.** max-min F1 chose `FAMILY-2` for Timestamp
(DAppSCAN hold 0.089 → 0.110) because it ignores losses *above* the minimum — and the losses are
large: Salzano 0.564 → 0.156, SmartBugs 0.326 → 0.214. Trading +0.016 for −0.52 is wrong on any
accounting. Timestamp was reverted to OR.

**Shipped: `AccessControl` requires two independent mechanism families; every other class stays OR.**

| AccessControl | precision | F1 |
|---|---|---|
| DAppSCAN | 0.030 → **0.080** (2.7×) | 0.057 → 0.047 |
| Salzano | 0.031 → **0.344** (11×) | 0.060 → **0.291** |
| SmartBugs | 0.150 → **0.353** (2.4×) | 0.255 → **0.316** |

**The per-class policy is worth exactly one class.** That is the measured answer, not the one I
expected when I proposed it.

### The signature model (`signature_features.py`, `signature_model.py`)

Designed against the three recorded failures: family-level votes for the **correlation** that killed
Dawid-Skene, **structural non-lexical** features for the **non-transfer** that killed
`discriminate_v3`, and a **per-function** decision with abstention for the limit of a fixed policy.
Full design and the measurement behind each choice: `ARCHITECTURE_signature_model.md`.

Gate: model precision ≥ policy precision on DAppSCAN hold **and** Salzano **and** SmartBugs.

**One class of nine passes: UnusedReturn.** Precision 0.084 → **0.222** (DAppSCAN hold), 0.348 →
**0.467** (Salzano), 0.779 → **0.852** (SmartBugs). That is the first time anything in this project
raised label precision on a corpus it was not fitted on. Recall falls hard (0.950 → 0.111 on
Salzano), so **F1 drops** there — the right trade for training labels, but it must be stated, not
hidden.

`DoSGas` also "passes" and the pass is **vacuous**: neither gate corpus has a single DoSGas positive,
so nothing was tested. Not counted.

**Why the other eight fail, and what the limiting factor actually is.** Fit precision is 0.64–1.00
and collapses on the gates: the model fits **DAppSCAN's label distribution**, and G14 established
what that distribution is — 248 of 335 misses sit on functions that do not contain their own class's
semantic precondition, because the annotations are auditors' findings about contract-level and
cross-function properties. A model trained there learns that, and it does not describe the
single-function textbook bugs in Salzano and SmartBugs.

**So the limiting factor is the training corpus, not the architecture.** DAppSCAN is the only corpus
this project may fit on, and its labels are not the labels the model needs.

A consistent signal worth recording: **UnusedReturn was also the only usable class in the earlier
label-model work** (F1 0.880 on Salzano; every other class below 0.21). Two unrelated methods, same
single class. Its signature is genuinely learnable; the others' are not, with this feature basis and
this training corpus.

**An ablation that refuted my own hypothesis.** `own_best_family_prec` carries DAppSCAN-measured
family precision into the gates, where the same family scores differently (`RET_001`: 0.35 vs 0.002),
so I expected removing it to improve transfer. Measured: Timestamp/Salzano precision 0.328 → **0.633**,
but UnusedReturn/SmartBugs 0.852 → 0.600 and it **loses the gate**, and IntegerOU/Salzano 0.440 →
0.200. Adding or removing features moves the win between classes rather than creating one. The full
basis is kept.

**Standing decision.** Do not widen the feature basis for the eight failing classes before a second
training corpus exists. The measured bottleneck is label provenance: `dfhl_v1`'s 248 confirmed
on-chain exploits are the only available source of labels that are both **certain** and
**function-local**, and that work is blocked on one Bash permission, with `fetch_sources.py` written
and the host already approved.

---

## G17. dfhl_v1 is live: 196 exploited contracts, and a span-naming bug it exposed

The Bash permission came through. `fetch_sources.py` pulled verified source from Sourcify for the
pre-2025 DeFiHackLabs victims:

| | |
|---|---:|
| victims with a `Vulnerable Contract` header | 248 |
| **verified source retrieved** | **196 (79%)** |
| not verified on Sourcify | 52 |
| on disk | 20 MB, `/home/user/dfhl_sources` |

79% is far better than the README warned: I expected Sourcify's opt-in verification to be thin for
2018-2021 BSC tokens and said the honest options were a smaller corpus or raising Etherscan's
query-parameter problem. Neither was needed. **This is the third corpus G9 said the project needs,
and the only one whose labels are confirmed on-chain exploits rather than opinions.**

### The bug it exposed, which was never about dfhl

`dfhl_measure.py` located **0 of 2** entry-point functions on its first run. The span names were
`'FunctionDefinition'`, not function names. One line in `ext_measure.func_spans`:

```python
nm = n.get('name') or (n.get('attributes') or {}).get('name') or '?'
```

In a **legacyAST** - every solc below 0.8, and the 0.4.x parse-only fallback - `node['name']` holds
the **node type** and the function's name is in `attributes.name`. The `or` short-circuits on
`'FunctionDefinition'` and the real name is never read.

**Consequence beyond dfhl: `ext_measure`'s own `ann_placed_by_function_name` fallback has been dead
for every legacy-AST file since it was written.** The counters show it:

| benchmark | annotations placed by name | unplaceable |
|---|---:|---:|
| DAppSCAN | 27 | 23 |
| **Salzano** | **0** | **24** |
| SmartBugs-curated | 0 | 2 |

Salzano is almost entirely 0.4.x, so name-based placement never worked there at all - 0 of 24
candidates. DAppSCAN's 27 successes came from its 0.8-era files, where `node['name']` happens to be
the real name.

Fixed. The effect is bounded and additive: span **ranges** are unchanged, and name matching is only
a fallback for annotations that no line resolves (`if not placed`), so at most 24 Salzano and 23
DAppSCAN annotations join the positive pool. It lands in v18; v17 was already running with the old
code in its forked workers, so v17 stays internally consistent and comparable with v16.

### What is measured on this corpus first, and what is not

No CL10 class is claimed per exploit. Turning DeFiHackLabs write-up titles into classes would
re-introduce the opinion-based labelling this corpus exists to avoid. The first measurement is
class-free and answers two questions that need no class:

1. **Does the rule set look at the function that was actually attacked?** Of located entry points,
   how many carry any anchor - an L2-style number with certain labels.
2. **What does it cost on real production code?** The share of all other functions in the same
   contracts that also carry an anchor - the honest false-positive pressure on exploited mainnet code.

Caveat carried forward from the README: the function an attacker calls is the entry point, which is
not always the function containing the flaw.

---

## G18. Slither's own confidence ratings explain "still catching wrong", and its best mechanisms add nothing here

Asked why the rule set still mislabels when tool rules, CWEs and datasets exist. Measured on
`crytic/slither`, 105 detectors, split by whether they map onto CL10 and by Slither's own
`CONFIDENCE` field:

| | n |
|---|---:|
| detectors mapping onto CL10 | 23 |
| of those, `CONFIDENCE = HIGH` | **7** |
| detectors with HIGH/MEDIUM impact **and** HIGH confidence that fall **outside** CL10 | **26** |

Every reentrancy detector is MEDIUM (`reentrancy-eth` is HIGH impact, MEDIUM confidence). So is
`timestamp`. So are all three unchecked-return detectors, `calls-loop`, `costly-loop` and
`divide-before-multiply`. **Trail of Bits does not claim high confidence on five of CL10's nine
classes.** The project's false anchors on those classes are the state of the art, not a defect
peculiar to this rule set.

And where Slither *is* precise - `uninitialized-state`, `write-after-write`, `incorrect-equality`,
`locked-ether`, `shadowing-state`, `mapping-deletion`, `msg-value-in-nonpayable`, `rtlo`,
`encode-packed-collision` and 17 more - **CL10 has no class to put the finding in.** The limit is
the taxonomy, not the number of rules.

### The four importable mechanisms were imported and measured. All four add nothing

`slither_v15.py` re-expresses Slither's HIGH/HIGH CL10-mapped mechanisms as text predicates
(vocabulary, not thresholds - charter rule 8). `protected-vars` is deliberately absent: it fires on
a `@custom:security write-protection=` NatSpec annotation that no corpus here carries, so it could
never fire and shipping it would add an unmeasurable rule.

| candidate | DAppSCAN dev | DAppSCAN hold | cve_v1 (820) | dfhl_v1 (196) |
|---|---|---|---|---|
| `ACC_V12_OPEN_INIT` | NEW 1 / 1 audit, mlift 49 | **NEW 0** | **0 of 122** | **0 of 111** |
| `SLI_V15_ARB_FROM` | NEW 0, lift 4.9 | **NEW 0**, lift 4.3 | 0 of 122 | 4 of 111, lift 3.32 |
| `SLI_V15_SHIFT_MIXUP` | **never fires** | **never fires** | **never fires** | **never fires** |
| `SLI_V15_TAUTOLOGY_UINT` | NEW 0 | NEW 0 | 0 of 481 | 0 of 111 |

`SHIFT_MIXUP` does not fire **once** across three benchmarks and one exploit corpus - over 60 000
functions - and it is a mechanism Slither rates HIGH impact, HIGH confidence. **The tools' most
precise mechanisms are not present in this project's data.** Importing them is measurable, and the
measurement is zero. `KEEP` stays empty.

### I pushed to restore ACC_V12_OPEN_INIT and the measurement says I was wrong

My argument for reversing G13's rejection was that Salzano is 0.4-era with no proxies and therefore
structurally cannot test an unprotected-initializer rule, while Slither rates the mechanism HIGH/HIGH.
Two modern corpora have now tested it: **0 of 122** CVE-labelled AccessControl functions, **0 of 111**
functions that attackers actually called, and NEW 0 on DAppSCAN hold. The original rejection stands.

Stated precisely, because it matters: `OPEN_INIT` fires on 11 of 17 979 functions in the exploit
corpus, so at that rate the expected number of hits among 111 attacked functions is ~0.07. The
mechanism is therefore still **untestable** rather than **refuted**. But untestable on four corpora
is itself a verdict - a mechanism that nothing in the project's data exercises cannot ship on
evidence, and "a famous bug class" is not evidence.

### Fourth independent confirmation of one thing

| | finding |
|---|---|
| G11 | Securify2's canonical TOD definition reaches 0 of 33 cases |
| G14 | 248 of 335 misses lack their own class's semantic precondition; ceiling 0.699 |
| G18 | 26 of Slither's precise detectors fall outside CL10; 5 of 9 CL10 classes are MEDIUM even for Slither |
| G18 | the 4 importable HIGH/HIGH mechanisms add NEW 0 everywhere |

**Rule vocabulary is saturated against the available data.** Five loop iterations plus four tool
imports produced about +11 gross anchors on 824 positives. What remains measurable is precision
(G15: AccessControl ×11 under FAMILY-2; G16: UnusedReturn precision up on all three corpora) and the
per-class lift of 10-18x on confirmed exploits, which suggests the rule set may be stronger than the
DAppSCAN-based evaluation says.

**Standing decision.** Do not import further detectors from tools without first measuring whether
the mechanism occurs in the corpora at all. `candidate_lift.py` does that in about a minute per
corpus and needs no compiler.

---

## G19. The dropped-flags error, made twice. A guard so it cannot happen silently a third time

**v17 Salzano read ALL 0.911 against v16's 0.946** — AccessControl 0.713 → 0.540, Reentrancy 0.816 →
0.713, TOD 0.357 → 0.214. The numbers are void, not a regression.

Diffing which rules fired: **72 rules present in v16 were absent in v17** (`ACC_V11_PRIV_FUNDS`,
`ACC_V12_RECV_WRITES`, `ACC_V10_*`, `GAS_G1`, `DOS_D*`, …), replaced by **27 rules from the v1
families** (`ACC_001`, `ACC_CTX`, `REEN_005`, `TOD_001`, …). The production flags never loaded.

**The cause was shell operator precedence, and it is worth writing down:**

```sh
cd X && source env_prod.sh && nohup A &     # `&` backgrounds the WHOLE chain
nohup B &                                   # B runs in a parent shell that never sourced env_prod.sh
```

Two measurements were launched on consecutive lines. The first chain, including the `source`, went
into a background subshell. The second inherited nothing.

**This is the same error as G8's `run_v14.sh`, which lost TOD (0.315 → 0.022).** I wrote `env_prod.sh`
then so a measurement could not silently run a different rule set, and then bypassed it by invoking
python directly. Pinning the flags in a file does not help if the file is not sourced in the shell
that runs the command.

### The guard

`ext_measure.py` now prints its governing flag state at startup, warns loudly when any production
flag is missing, and **records `rule_flags` in the report JSON**:

```
rule flags: ANALYZER_RULES_V4=1 PIPELINE_FIX_V3=1 ... RULES_V10=1 RULES_V11=1
*** WARNING: 3 production rule flag(s) are NOT set: RULES_V10, RULES_V11, RULES_ACC_V2
*** The v1 rule families will run instead of v10/v11/v12 and the numbers will NOT be comparable.
```

A mis-flagged run is now detectable **from its own first line of output and from its stored report**,
instead of from diffing rule tables after the fact. Verified both ways: with the flags unset the
warning fires; with `env_prod.sh` sourced it prints all nine as 1.

**Standing decision.** Launch a measurement only through a script that sources `env_prod.sh` in the
same shell and then `exec`s the command. Never `source` and `nohup` on one `&`-terminated line, and
never invoke `ext_measure.py` directly from an interactive shell for a number that will be compared.

## G20. The CVE corpus' best numbers were measured against prose-scraped labels. One of them was a label bug, one is a single clone family - and a matched-pair test rescues the mechanism

Context. G17-G19 ended with the cve_v1 corpus reporting the one measure DeFiHackLabs cannot
give - class-aware L1 on the annotated function:

    class            npos     L1 L1 rate  wrong_class  no_anchor
    IntegerOU         480    476   0.992            1          3
    AccessControl     118     76   0.644           14         28
    CallToUnknown      20      0   0.000           10         10
    ALL               618    552   0.893

I reported 0.893 and 0.992 with the caveat that precision was not yet computable. That caveat
was the wrong one to lead with. The deeper problem was in the labels, not the missing
denominator, and I found it by taking the charter's instruction literally on the smallest
miss set: CallToUnknown is 0 of 20, and 20 functions can simply be read.

### 20.1 CallToUnknown 0.000 was my labelling bug, not a rule miss

The 20 gold functions are ten contracts x two names:

    0x01f2acf291  approveProxy    fired: []
    0x01f2acf291  transferProxy   fired: ['IntegerOU']
    ... eight more addresses, same two names ...

Reading the first one (cve_sources/1_0x01f2acf2.../MESH.sol) settles it. `approveProxy` is an
ecrecover signature-authorised approve, with a nonce, and it contains no call at all:

    function approveProxy(address _from, address _spender, uint256 _value,
        uint8 _v,bytes32 _r, bytes32 _s) public returns (bool success) {
        uint256 nonce = nonces[_from];
        bytes32 hash = keccak256(_from,_spender,_value,nonce,name);
        if(_from != ecrecover(hash,_v,_r,_s)) revert();
        allowed[_from][_spender] = _value;

The bug sec-bit actually reported for these addresses - bug type `custom-call-abuse`, their
code A16, "arbitrary call with caller-supplied target/data" - is three functions further down:

    function approveAndCallcode(address _spender, uint256 _value, bytes _extraData) ... {
        allowed[msg.sender][_spender] = _value;
        if(!_spender.call(_extraData)) { revert(); }    // target AND calldata from the caller

Caller-supplied target and caller-supplied calldata. That is A16 exactly, and there are two
more sites in the same file (`approveAndCall` line 267, `getBackToken` line 283).

Probing the rule set on that file with the production flags:

    transferProxy         206-226  [IntegerOU/INT_008, IntegerOU/INT_011]
    approveProxy          238-248  []
    approveAndCall        260-269  [CallToUnknown/CTU_007, Reentrancy/REEN_V10_CALLONLY, TOD/TOD_T1]
    approveAndCallcode    272-279  [AccessControl/ACC_V10_SETTER, CallToUnknown/CTU_007, ...]
    getBackToken          282-284  [CallToUnknown/CTU_007, Reentrancy/REEN_V10_CALLONLY]

CTU_007 fires on all three real arbitrary-call sites and on nothing else in the file. The rule
set found this bug, in the right place, with the right class. The measurement scored it 0
because the gold function name was wrong.

### 20.2 Root cause: every entry point in cve_v1 is scraped from the write-up's prose

`pick_by_class/cve_v1/build_labels.py:138`:

    cl10=cls, entry_points=[fn] if fn else (meta.get('functions') or [])[:3],

`fn` is the explicit function name in `MAP`. When `MAP` has none, the fallback takes names
harvested out of the issue page's descriptive text by

    functions=sorted({f for f in re.findall(r'`(\w+)\s*\(\s*\)`', body)})

- every backtick-quoted `name()` in the prose. A write-up names whatever functions it
discusses: the correct usage, a related getter, an illustrative example. For
`custom-call-abuse` the prose names `approveProxy()` and `transferProxy()`, so those became
the gold sites and the actual vulnerable function was never scored.

How much of the corpus rests on that fallback:

    fetch_list rows with class + entry points : 607
      explicit (MAP named the function)       :   0
      prose-scraped                           : 607

All of it. Zero rows have an explicitly named function. So 0.893 and 0.992 are both measured
entirely against prose-derived labels. This is not a rule result and I should not have
presented it as one without saying where the labels came from.

### 20.3 IntegerOU 0.992 is 486 clones of one function name

    IntegerOU entry-point names used, all 501:
       mintToken       486
       batchTransfer    13
       burn              2

The 480 scored positives are, to 97%, one name. `mintToken` in this token template is always

    function mintToken(address target, uint256 mintedAmount) onlyOwner public {
        balanceOf[target] += mintedAmount;
        totalSupply += mintedAmount;

so "does an IntegerOU rule fire inside mintToken" is close to "does INT_011 see an unguarded
`+=`", answered 486 times over on redeployments of the same contract. HANDOFF.md's own NO-GO
list names this: *counting clones of one family as independent*. 480 independent positives is
in truth one mechanism and one family. AccessControl is the same shape but milder: 83 of its
106 entry points are `transferFrom`.

### 20.4 The matched-pair test, which is what actually defends the mechanism

Clone-heavy labels do not prove the rule is wrong; they prove the number is uninformative.
The informative test is a matched pair: the same template, the same function name, with and
without the guard. `mintToken` appears in 516 of 820 CVE-listed contracts and in 9 analysable
functions of the 774 sec-bit-examined contracts that carry no exploitable finding. Probing
those 9:

    IntegerOU fired in mintToken, examined-clean corpus: 4 of 9   (0.444, vs 0.992 vulnerable)

The five that did NOT fire, read individually, all carry the guard - and are otherwise the
identical template, down to the `freezeAccount` function that follows:

    0x489ddc20  balanceOf[target] = safeAdd(balanceOf[target], mintedAmount);
    0x5a82de35  balanceOf[target] = safeAdd(balanceOf[target], mintedAmount);
    0x691a75b0  balanceOf[target] = balanceOf[target].add(mintedAmount);

The rule is guard-sensitive, not name-sensitive. That is the claim the 0.992 was supposed to
support, and the matched pair supports it properly where the clone count did not.

### 20.5 The four that fired are not false positives, and that breaks the precision plan

Reading them:

    0x6012ad64  var totalTokenToMint = tokensToMint * (10 ** 18);
                balanceOf[owner] += totalTokenToMint;      SafeMath/safeAdd/.add( in file: 0
    0x8237796f  balanceOf[target] += initialSupply;
                totalSupply += initialSupply;              SafeMath/safeAdd/.add( in file: 0
    0x3bb831e1  var totalTokenToMint = tokensToMint * (10 ** 18);
                balanceOf[owner] += totalTokenToMint;      SafeMath/safeAdd/.add( in file: 0

Unguarded `+=` with no SafeMath anywhere in the file, and an unchecked `* (10 ** 18)` on top.
Mechanically identical to the family sec-bit listed. These addresses are absent from the CVE
csv because that crawl is not exhaustive, not because the bug is absent.

On the matched set the rule set is therefore 9 for 9: it fires on the four that are genuinely
unguarded and declines the five that are genuinely guarded. Zero errors.

And the consequence for the measurement I had queued: **the examined-clean corpus cannot
measure IntegerOU precision.** Membership in sec-bit's list reflects crawl coverage, not
absence of the bug, so for this class every "false positive" it reports has to be read
one by one before it counts. The pre-registered caveat - "a negative that really does carry
an unreported bug is counted as a false positive when it is not one" - is not a footnote
here, it is the dominant term. The corpus stays useful for classes whose bug is not endemic
to the ERC20 template (CallToUnknown, Reentrancy, TOD, Timestamp), where an audited contract
that fires is much more likely to be a real error.

### 20.6 What to change

1. `build_labels.py` must stop scraping entry points from prose. For `custom-call-abuse`
   the vulnerable site is found in the code, not the text: the function containing a
   `.call(` / `.delegatecall(` whose target is a parameter. Same for the other `MAP` rows
   with `fn=None`. Until then, cve_v1 L1 is a lower bound of unknown tightness.
2. cve_v1 must report a family count beside every npos. 480 IntegerOU positives = 1 family;
   118 AccessControl = 2-3; 20 CallToUnknown = 1.
3. Any future per-class claim on this corpus needs the matched-pair form of 20.4, not the
   clone-counted L1 of 20.3.
4. The withdrawn claim: I should not repeat "cve_v1 L1 ALL 0.893, IntegerOU 0.992" as a
   result. The defensible statements are: CTU_007 locates A16 correctly in 10 of 10 contracts
   of that family; and IntegerOU is guard-sensitive, 4/9 vs 5/9 correct on matched clean twins.

## G22. An independent audit of the bug-type map found a class that was 100% mislabelled, a slug that does not exist, and two parser bugs

After G20/G21 fixed where the gold function comes from, the remaining question was whether
the CLASS each sec-bit bug type maps to is right at all. That mapping was written by reading
sec-bit's prose, which is exactly the method G20 showed to be unreliable, so it was audited
independently against sec-bit's own problematic-implementation blocks and the SWC Registry.
Everything below was re-verified here before being acted on.

### 22.1 check-effect-inconsistency was mapped to Reentrancy and contains no external call

`MAP` had:

    'check-effect-inconsistency': ('Reentrancy', None, 'state effect before the check/call ordering holds'),

sec-bit's problematic implementation for A21 is:

    function transferFrom(address _from, address _to, uint256 _value) public returns (bool) {
        require(_value <= allowed[_from][msg.sender]);    // checks msg.sender's allowance
        allowed[_from][_to] -= _value;                   // but updates _to's allowance
    }

There is no external call anywhere in it. The bug is that the guard reads one allowance entry
and the update writes a different one - a wrong-variable defect whose consequence is an
underflow. The reason string I had written, "check/call ordering", is the tell: I read the
slug name `check-effect-inconsistency` as the checks-effects-interactions pattern and assigned
reentrancy from the name alone, without reading the snippet.

This was the ONLY Reentrancy row in the corpus, so Reentrancy drawn from cve_v1 was 100%
mislabelled. It never reached a measurement - its address has no verified source, so the class
does not appear in any per-class table - but it would have entered the first training set
built from this corpus. Now abstains: CL10 has no wrong-variable class, and asserting one of
its ten would be a second guess on top of the first.

### 22.2 owner-SelfDestruct is a slug that exists nowhere in sec-bit

    'owner-SelfDestruct': ('AccessControl', None, 'owner can selfdestruct the token'),

Verified: no such section in `ERC20_token_issue_list.md`, no entry in `issues.json`, no
`csv/owner-SelfDestruct.o.csv`, and the string "selfdestruct" does not occur anywhere in the
sec-bit repository. I invented the key. It affected nothing, because the build loop iterates
the csv directory rather than `MAP` - which is also why it never raised the
`bug_type_unmapped` warning that was supposed to catch exactly this. A table whose value rests
on every row being checkable had an unchecked row in it for as long as it existed. Removed.

### 22.3 Two parser bugs in the issue-list reader

**A19's heading is indented.** Line 1123 is `" ### A19. approve-with-balance-verify"`, with one
leading space, and both readers anchored on `^#`. Consequences: A19 was dropped from the parse
(32 sections instead of 33), and A18's section body ran on through A19 and A20, so
`allowAnyone`'s scraped names came out as `['approve', 'transferFrom']` - `approve` being
contamination from a different bug - and its stored text was the wrong bug's prose. Fixed by
allowing leading whitespace; `allowAnyone` now yields `['transferFrom']` alone.

Worth noting why this one did not corrupt the new labels: `secbit_gold` cuts each section at
its first "Recommended Implementation", and the absorbed A19/A20 text fell after that cut. The
new reader was immune by construction, not by having got the regex right.

**The last section ran to end of file.** C1 is the final `[A-E]<n>` heading, so its body
extended to EOF and absorbed the file's trailing reference list. All six
`centralAccount-transfer-anyone` rows were emitted carrying five CVE ids - the correct
CVE-2018-1000203 plus four belonging to other bugs - and the "bug types with a CVE" count was
computed from the same parse (11; it is 13). Both readers now stop the last section at the
next heading of any level.

**fake-burn's hardcoded function was wrong.** `MAP` pinned `'burn'`; sec-bit's function is
`burnWithDecimals(uint256 _value, uint256 _dec)`. The new problem-block reader already
returned `burnWithDecimals`, so this only mattered to the old path, but the hardcode is
corrected so the two sources agree.

### 22.4 The duplication behind "IntegerOU has ~1000 addresses"

    A2 totalsupply-overflow                      : 520 addresses
    A6 owner-decrease-balance-by-mint-by-overflow: 487 addresses
    A2 n A6                                      : 455
    union                                        : 552

sec-bit quotes the SAME `mintToken` snippet under both bug types, framed once as a totalSupply
overflow and once as a balance overflow. 455 addresses therefore carry one signature under two
labels, and a per-row class count double-counts nearly all of them. Measured distinct
addresses with any CL10 class: 836 - IntegerOU 577, CallToUnknown 144, AccessControl 113 after
the source filter. This is G20.3 restated with the mechanism named: IntegerOU in this corpus is
substantially one signature, unchecked `+=` inside an owner-only mint, and the honest class
size is the deduplicated address count, not the row count.

### 22.5 Classes this corpus cannot supply at all

A20 `re-approve` is the genuine approve/transferFrom front-running bug - SWC-114, CL10's TOD -
and it is correctly absent from `MAP` because sec-bit publishes no address list for it
("Buggy Contracts are unlisted"). So nothing is lost there, but the consequence is worth
stating plainly: cve_v1 feeds exactly three CL10 classes (IntegerOU, AccessControl,
CallToUnknown) and supplies ZERO data for TOD, Timestamp, DoS, DoSGas, UncheckedCall,
UnusedReturn, and - after 22.1 - Reentrancy. Any claim about those seven classes has to come
from DAppSCAN, Salzano, SmartBugs or dfhl_v1, never from here.

### 22.6 Left as they are, deliberately

- **A12/A13 transferProxy/approveProxy-keccak256 -> AccessControl.** A real authentication
  bypass (CVE-2018-10376): `ecrecover` returns `0x0` for a malformed signature, so `_from ==
  0x0` passes and anyone spends the zero address's balance. No SWC entry covers this primitive
  - SWC-122 is about substituting other trust assumptions for signature recovery, SWC-117 is
  malleability - so the class is the best of the ten available rather than a precise fit. Kept,
  because abstaining would discard 20 real positives. Flagged for the signature model: their
  code surface (keccak256 + ecrecover + nonce) shares nothing with the onlyOwner-shaped code
  that makes up the rest of AccessControl, and 20 of 114 is enough to pull the class.
- **A15 custom-fallback-bypass-ds-auth -> CallToUnknown.** Its problematic block holds both the
  arbitrary call and the broken `isAuthorized` (`src == address(this)` returns true), so it is
  genuinely a composition of the two; sec-bit's description frames the harm as the auth bypass
  and the custom fallback as the vehicle. Kept as CallToUnknown because its single address is a
  strict subset of A16's 144 and already carries that class, so the choice changes no label.
- **All ten IntegerOU mappings.** Checked individually against SWC-101. For the owner-reachable
  ones (A4, A5, A6, A7, A8) the privilege is the intended design and the defect is the
  unchecked arithmetic, with SafeMath as sec-bit's own fix, so they are not access-control bugs
  that an overflow amplifies.
- **All eight abstains (B1-B7, A19).** ERC20 interface non-compliance, not exploitable.

### 22.7 Effect on the measurement in flight

Re-running the label build end to end after 22.1-22.3 changed the gold of **zero** addresses:
A21's address has no source, `owner-SelfDestruct` had none, `fake-burn` already resolved to
`burnWithDecimals` through the problem block, and A19 maps to abstain. So the run measuring
fetch_list_v2 stays valid. The fixes matter for the next corpus built from this source, not
for this one - which is the right time to find them, and only visible because the mapping was
checked row by row instead of trusted.

## G23. A non-circular, human, function-level ground truth does exist for this corpus - and it corrects 33 addresses

G20 withdrew cve_v1's function-level numbers because the gold came from prose. G22 replaced
that with sec-bit's problematic-implementation block, which is honest but GENERIC: it names
one function per bug type, so it cannot say which function of a particular contract carries
the bug, and it abstains wherever sec-bit's example used a token-specific name. The open
question was whether anything better exists that is not a detector's output.

It does. Two independent human sources, joinable to sec-bit by address:

**VeriSmart-benchmarks** (kupl/VeriSmart-benchmarks; artifact of VeriSmart, IEEE S&P 2020, and
SmarTest, USENIX Security 2021). `labels/cve_labels.csv` gives ID, LINE, VALIDITY, FUCNTION
per CVE; `metadata/cve-meta.csv` gives each CVE's deployed address, which is what makes the
join possible - sec-bit's own csvs carry no CVE id. The authors marked 58 of 308 CVEs
VALIDITY=X, rejecting them as not actually vulnerable; that is human judgement overriding the
CVE, so this is annotation, not advisory transcription. 242 valid rows with a named function.

**EtherTokens** (BlockChainsSecurity/EtherTokens, Venustech ADLab, 2018). One markdown
advisory per token per bug, each carrying the Etherscan address and the full quoted vulnerable
function. Pre-LLM, human-written; these folders are the third-party advisory a large batch of
2018 NVD entries points at. 374 addresses with a quoted function.

### 23.1 What was verified here before using any of it

- **The line labels are real.** 25 of 25 sampled VeriSmart rows (VALIDITY=O, named function)
  have their LINE land on the declaration of the function the same row names. 0 misses.
- **Two-annotator agreement.** 177 addresses carry a label from both sources; on 173 of them
  (0.977) VeriSmart's function is among the functions ADLab quotes. Neither annotator is a
  detector, so this is a genuine inter-rater check on a function-level label.
- **The 4 disagreements are not errors.** Three are contracts carrying two distinct bugs - one
  source describes the mint overflow, the other the sell overflow - and one is a typo pair
  (`mintlvToken` / `mintlvlToken`). A bug-specific label behaving bug-specifically.
- **Coverage:** 264 of sec-bit's 4418 addresses get a label from at least one source (155 from
  VeriSmart, 236 from ADLab). Concentrated on the arithmetic families A1/A2/A4/A5/A6/A8/A10/
  A12; essentially nothing for A3, A7, A9, A11, A13-A25, B1-B7, C1. A high-confidence subset,
  not a replacement.

The class is NOT taken from these sources, which label a site and not a taxonomy. It comes
from the sec-bit bug type whose own problematic block names the same function: the humans say
the bug is in F, sec-bit says bug type s is the one about F, so s's class applies to F. Where
no bug type of that address names F, ADLab's advisory type supplies it where that type is
unambiguous ("mint integer overflow", "sell integer overflow" are arithmetic by definition),
and otherwise the row abstains on class rather than guessing. No rule predicate is consulted
anywhere in this chain.

### 23.2 The override bug, caught before it reached a number

The first wiring let the per-address human label REPLACE the per-bug-type one. That moved 33
addresses, 30 of them from `mintToken` to `sell`, and the change looked like a straight
correction - exactly the story I wanted, which is why it was worth checking rather than
reporting. Reading three of the thirty:

    0x070c9244a543  sec-bit bug types: totalsupply-overflow, owner-decrease-balance-by-mint-
                    by-overflow, transfer-no-return, no-Approval
       declares mintToken  True   balanceOf[target] += mintedAmount; totalSupply += mintedAmount;
       declares sell       True   balanceOf[this] += amount; balanceOf[msg.sender] -= amount;

All thirty declare BOTH functions, each with unguarded arithmetic. sec-bit lists them under
A2/A6 for the mint overflow; ADLab filed a separate advisory for the sell overflow. Two real
bugs in one contract. Replacing one gold site with the other would have silently discarded 30
valid labels while reporting it as an improvement. Changed to a union.

### 23.3 Result

v3 is a strict superset of v2: **703 gold pairs against 670**, nothing lost.

    30 addresses  ['mintToken']  ->  ['mintToken', 'sell']
     1 address    ['mintToken']  ->  ['mint', 'mintToken']
     1 address    []             ->  ['mintlvlToken']
     1 address    []             ->  ['mint']

    IntegerOU gold sites: mintToken 947, sell 59, batchTransfer 11, mint 8, distributeBTR 7,
                          buyTokensICO 4, burnWithDecimals 2, mintlvlToken 2

The `sell` family is the substantive gain: sec-bit's A4 csv lists a single address, so the
generic labels had essentially no `sell` coverage at all, while ADLab filed 39 sell advisories.
Those 59 pairs are sites no sec-bit-derived label could have reached.

Because v2's pairs are a subset of v3's and the row dump carries a per-pair hit flag, both
numbers come out of one measurement run - the v2 figure is recoverable by filtering the v3
rows, so the comparison costs nothing extra.

### 23.4 What is still not obtainable

- **A16 custom-call-abuse has no per-address human label.** The two references sec-bit cites
  for it are both dead: `atn.io/resource/aareport.pdf` returns 404, and the CSDN article
  returns 521 behind anti-bot JS. Reachable equivalents (SlowMist's disclosure, SECBIT's own
  OpenZeppelin issue #1044, SECBIT's ERC223/ERC827 article) describe the ERC223/ERC827 pattern
  and the single ATN incident, naming `transferFrom(..., string _custom_fallback)` as the entry
  point and `setOwner` as the attack target - but they do not label the other 143 A16
  addresses. So A16 stays contract-level only, as G22 already had it.
- **No paper annotates sec-bit's address lists at function level.** The works that reuse
  sec-bit use it contract-level only. The FSE 2024 SAST benchmark IS expert-labelled at
  function level by three auditors over 11 person-months, but it is assembled from SolidiFI
  and SmartBugs-curated - both on this project's forbidden list - and its only clean portion is
  120 vulnerabilities in 113 BscScan contracts, which are BSC tokens and cover none of A1-A25.
  Recorded as unusable rather than quietly skipped.
- **smartbugs-results** publishes per-function output from 9 tools over 47,398 addresses, of
  which 2904 overlap sec-bit (66%). That is detector output, category (b): usable to triage
  which addresses deserve manual labelling, never as a label for scoring detectors. Its
  `curated/` tree is SmartBugs-curated and forbidden; only the `icse20/` wild tree may be read
  at all.

---

## G24. The measurement harness visited every AST node 2**depth times, and the one step that could hang had no deadline

**Symptom.** The negative-corpus measurement (sec-bit examined-clean, 774 contracts) sat at
99% CPU for 65 minutes and printed not one progress line. No `.sol` file descriptor was open,
no `solc` child was running, 64.5 min of pure user time.

**What I had said before, and it was wrong.** I had attributed stalls of this shape to
catastrophic backtracking inside `re`, on the argument that a Python signal handler runs only
between bytecodes and so `signal.alarm` cannot interrupt a single long `re` call. That argument
is true, and it is not what was happening here. `py-spy dump` on the live process:

```
walk (ext_measure.py:322) / walk (:331) / walk (:324)   x 35 frames
func_spans (ext_measure.py:340)
job (ext_measure.py:419)
```

Pure Python recursion, no regex in the stack.

**Root cause, part 1 - exponential traversal.** `walk()` descended the named child keys and then
swept `node.values()` again:

```python
for k in ('nodes', 'children', 'body', 'statements', 'declarations', 'parameters', 'returnParameters'):
    ...                       # descends `children`
for v in node.values():       # `children` is in values() too -> descends it a SECOND time
    ...
```

Every node was therefore entered twice per level, so a node at depth *d* was entered **2**d**
times. `func_spans` dedupes its output by `src`, so the spans were always correct - only the
cost was exponential. That is why this survived every earlier run: it is invisible until a
contract is deep enough.

**Root cause, part 2 - the unguarded gap.** `job()` wraps the compile attempts in
`signal.alarm(120)` / `signal.alarm(150)` and the analyzer call in `signal.alarm(150)`, but calls
`func_spans` at `:419`, *between* those windows, with no alarm set. So the exponential walk had
no deadline at all and the stall was unbounded. The `hard_timeout` rows in earlier runs (Salzano
v17 had 3) come from `run_pool`'s batch deadline, which only applies to pooled runs; a single-
process measurement had nothing.

**Fix.** Skip the named keys in the generic sweep - same reachable set, linear cost - and wrap
`func_spans` in `signal.alarm(60)` -> `fail='span_timeout'`.

**Verification** (`/tmp/.../g24_verify2.py`, 25 real contracts from the examined-clean corpus,
old and new `func_spans` run on the *same* AST object):

```
identical 24   different 0   old_hang 1   no_ast 0
func_spans on the comparable files: new 0.053s   old 4.800s   speedup 90.7x
```

Not one span differed. The speedup rises with nesting, not with function count:
`TokenERC20.sol` 9 spans 36x, `MintableToken.sol` 38 spans 127x, `PreICOProxyBuyer.sol` 84
spans 236x. The one file where the old code blew the 20 s cap is **`POWHClone.sol`** - 23 spans
only, so it is expression depth, not size: new 0.002 s, old > 20 s, a factor above 10,000.

**Evidence the fix works end to end.** The same negative corpus that had hung for 65 minutes
completed all 774 contracts, 24,261 functions, with zero `span_timeout`.

**What this invalidates.** Nothing measured, because the walk's output was always correct. What
it does mean: any contract dropped as a timeout in an earlier run may have been dropped for this
reason and not for anything about the contract. Re-run the three benchmarks before quoting their
timeout counts again.

---

## G25. Re-measurement on the human-corrected labels: the labels moved, the number did not

The question G23 left open was whether better labels change measured recall. They do not.

```
                        npos     L1   L1 rate
v3 (secbit UNION human)  703    649     0.923
v2 (secbit alone)        670    618     0.922
pairs the humans ADDED    33     31     0.939
```

The 33 pairs that VeriSmart + ADLab contributed score 0.939, against 0.995 for the IntegerOU
pairs sec-bit's own problem blocks gave. So the human-sourced sites are **harder** than the
prose-scraped ones, as expected - they are not `mintToken` clones - but there are too few of
them to move the aggregate. The aggregate held at 0.92 because 577 of 703 pairs are still
IntegerOU and IntegerOU still scores 0.995.

Per class on v3:

```
class            npos     L1  L1 rate  wrong_class  no_anchor
IntegerOU         577    574    0.995            2          1
AccessControl     124     75    0.605           14         35
CallToUnknown       2      0    0.000            0          2
```

**AccessControl 0.605 is the real finding here** and it is not a labelling artefact: 124 pairs
across 16 distinct function names, 35 with no anchor of any class and 14 anchored to the wrong
class. That is the next rule target.

**CallToUnknown 2/2 no_anchor.** Both pairs are A16 (`custom-call-abuse`). Per G20 the A16 call
site is `approveAndCallcode`, which `CTU_007` does fire on - but the gold pair names
`approveProxy`/`transferProxy`, the functions sec-bit's prose discusses. These two rows are the
residue of the prose-scrape and should be dropped, not chased: A16 has no per-address human
label (both sec-bit references are dead), so there is no sound gold for it at function level.

### Contract-level firing share, 820 CVE-listed against 774 examined-clean

```
class            CVE n=820  clean n=774   ratio    delta
TOD                  0.951        0.765    1.24   +0.186
IntegerOU            0.888        0.730    1.22   +0.158
AccessControl        0.620        0.435    1.43   +0.185
Reentrancy           0.310        0.386    0.80   -0.076
DoSGas               0.210        0.238    0.88   -0.028
Timestamp            0.170        0.324    0.52   -0.154
CallToUnknown        0.165        0.019    8.68   +0.146
DoS                  0.146        0.120    1.22   +0.026
UnusedReturn         0.089        0.244    0.36   -0.155
```

**Read this as a lower bound and nothing more.** Membership in sec-bit's examined-clean list
means sec-bit's crawl found no *reported* issue, not that the contract is free of the bug - G20.5
proved that directly: on the 9 analysable `mintToken` functions inside these "clean" contracts,
IntegerOU fires 4/9 and all 4 have unguarded `+=` with no SafeMath in the file, i.e. they are
unreported instances of the same bug. So **for IntegerOU this corpus cannot measure precision at
all**, and its 0.730 is not a false-positive rate.

What the table is still good for is the *shape*:

- `TOD` fires on 76.5% of examined-clean contracts, ratio 1.24. Combined with its function-level
  recall of 0.004 on attacked functions (3 of 703) and lift **0.07** - below 1, i.e. TOD fires
  *less* often on the attacked function than on an average function of the same contract - TOD is
  firing on ERC20 `approve` shape, not on the exploited path. This is the same signal that made
  `TOD_V14_APPROVE_RACE` 1 TP / 969 FP on Salzano.
- `Timestamp` 0.52, `UnusedReturn` 0.36 and `Reentrancy` 0.80 fire *more* on the clean corpus than
  on the CVE one. For these three the two corpora are not separated by the rules at all.
- `CallToUnknown` ratio 8.68 (0.165 vs 0.019) is the one clean separation in the table, which is
  the opposite of its function-level 0/2 - the class finds the right *contracts* and the function
  gold for it is the part that is broken.

### What cve_v1 can and cannot be used for

It carries function-level gold for **three** CL10 classes only (IntegerOU, AccessControl,
CallToUnknown), and for IntegerOU 947 of the sites are one name, `mintToken`, in one clone family.
Per G20.4 that family must be counted as one family, not 947 independent samples. cve_v1 is
therefore a corpus for the AccessControl work and for contract-level shape; it is not a benchmark
to quote an aggregate recall from.

---

## G26. AccessControl 0.605 -> 0.766, and the eight misses that were my labelling, not a rule miss

G25 named AccessControl as the next target: 124 gold pairs over 16 distinct function names, L1 0.605,
35 no_anchor and 14 wrong_class. The misses were not spread out. `transferProxy` 10 and
`approveProxy` 10, none hit by any rule, were one mechanism; eight more were one labelling defect.

### The mechanism: ACC_V12_ECRECOVER_ZERO

CVE-2018-10376; sec-bit A12 `transferProxy-keccak256`, A13 `approveProxy-keccak256`. `ecrecover`
returns `address(0)` when recovery fails - it does not revert. So

```solidity
if (_from != ecrecover(h, _v, _r, _s)) revert();
```

is satisfied by `_from == address(0)` together with any malformed signature, and the caller is then
authorised AS `0x0` - which is exactly the account burned tokens accumulate in. The authority of the
whole function rests on the failure value of the recovery primitive being an acceptable principal.
OpenZeppelin's `ECDSA.recover` exists because of this: it reverts instead of returning zero.

The predicate needs three things, and the second is what makes it a rule rather than a grep:

1. a comparison between `ecrecover`'s result and a named address, directly or through a local;
2. the compared address is a PARAMETER of the same function, i.e. the attacker chooses it;
3. neither side is rejected when zero.

Condition 2 separates the two populations rather than describing one of them:

```
cve_sources      compared to a PARAMETER 20   to non-parameter  0   (all 20 in the two gold functions)
cve_neg_sources  compared to a PARAMETER 67   to non-parameter 92   (signerAddress 65, msg.sender 26)
```

`is_guarded()` abstains on guarded and unreachable functions, which is load-bearing here and not
cosmetic: the examined-clean corpus contains `ShortOrder.claimDonations`, the identical shape behind
`onlyAdmin`, where the signature is not the authorisation boundary and an outsider cannot reach it.
Its sibling `nonActivationWithdrawal` is the same shape `external` with no modifier, compared against
the parameter array `tokenUser[1]` - read by hand, that is the same bug, unreported. G20.5 again.

Measured before it was kept:

```
corpus                      functions   fires   TP(AccessControl)     rate      lift
cve_v1 CVE-listed  (dev)        18809      20      20 of 20         0.00106   131.2
cve_v1 examined-clean           22369      60      - (unlabelled)   0.00268      -
Salzano            (test)       39654       8       0               0.00020      -
DAppSCAN           (test)      172800      25       0               0.00014      -
SmartBugs                         936       0       0               0.00000      -
```

Kept under the SECOND clause of the criterion acc_v11.py states for this family, written before this
rule existed - "near-zero fpr and a lift above 50 on dev" - at fpr 0.0012 and lift 131.2.
ACC_V12_OPEN_INIT was rejected under that same sentence because its dev lift was 36.0.

The two zeros are recorded as zeros and they are the weak part of the case. They are not a
refutation: of 1510 annotated Salzano files only 6 contain `ecrecover` at all and none of those is
AccessControl-annotated, and DAppSCAN's two overlapping spans are annotated TOD. Neither benchmark
can currently test this mechanism.

### A defect in a shared helper, found by the 8 bodies that would not fire

`acc_v11.is_guarded` read a missing visibility keyword as internal, on the comment "default
visibility in modern solc = internal". Omitting visibility is a COMPILE ERROR from solc 0.5.0 on, so
a body that really compiled and carries no `public`/`external` must be pre-0.5 source, where the
default is public. These corpora are almost entirely 0.4, so the helper was reading 0.4-era code as
unreachable: 8 of the 20 known-vulnerable proxy bodies declare no visibility at all and the rule
abstained on every one. `is_guarded` gained a `default_public` flag, left False so rules measured
before this keep their behaviour until re-measured one at a time. This rule passes True: 12 -> 20.
Whether the other ACC rules gain recall from the same correction is a separate experiment.

### Result through the full analyzer

```
class            npos     L1 L1 rate  wrong_class  no_anchor        was
AccessControl     124     95   0.766            4         25   75  0.605 / 14 / 35
ALL               703    669   0.952            -          -  649  0.923
```

Exactly 20 pairs flipped, exactly the expected ones (`approveProxy` 10, `transferProxy` 10), and 0
pairs were lost. 10 came from wrong_class - they had an IntegerOU anchor and now carry the right
class - and 10 from no_anchor. False-positive cost on this corpus is nil:
`functions_with_any_anchor` 5653 -> 5663 (+10 of 20338; the other 10 functions already had an
IntegerOU anchor) and AccessControl `all_fns` 1081 -> 1101, i.e. +20, exactly the 20 gold functions.
No function outside the gold set received an AccessControl anchor. The 20/20 precision measured by
text scan holds through the real analyzer.

### MAP defect 5: the constructor family was labelled backwards

Eight of the 49 misses were `constructor-case-insensitive` (A14, 4 addresses) and
`constructor-mistyping` (A22, 2 addresses). Reading the source:

```solidity
contract Owned {
    address public owner;
    function owned() public { owner = msg.sender; }      // contract "Owned", function "owned"
    modifier onlyOwner { require(msg.sender == owner); _; }
}
```

Before solc 0.4.22 the constructor was the function whose name matched the contract's EXACTLY. So
`owned` is not a constructor - it is an ordinary public function, and whoever calls it first owns the
contract. The bug is `owned`. All four A14 cases are this, identical. The two A22 cases are
`function constructor(...)` inside `contract owned`: `constructor` was not a keyword in 0.4 either.

`secbit_gold.resolve()` returned `ctor_names`, the functions whose name matches their contract's
exactly - which is what a WORKING constructor is, and therefore never the bug. Backwards. All 8 rows
pointed at valid constructors and counted as AccessControl rule misses when no rule could have been
right. `declared()` now also returns the functions that match a contract name case-insensitively but
not exactly, plus any function literally named `constructor`; `resolve()` uses that set for the
constructor slugs and abstains with a reason when it is empty (2 rows). Gold for the class is now
`transferFrom` 82, `approveProxy` 10, `transferProxy` 10, `zero_fee_transaction` 6, `owned` 4,
`constructor` 3, `getToken` 3, `setOwner` 3.

`relabel.py` does blank comments before scanning, so the bogus contract names ("contract to",
"contract with") that showed up while investigating were my throwaway script's fault, not the
repository's. Recorded so it is not carried as a defect that does not exist.

### Why no rule for the constructor family yet

The body of a real constructor and of a failed one are character-for-character the same -
`{ owner = msg.sender; }` - so a rule that sees only the function body cannot separate them. Measured
rather than assumed, a body-only predicate (reachable, unguarded, assigns an authority variable from
msg.sender) gives:

```
cve_sources      838 fires / 18805 functions   for 7 TP   -> lift ~1.3
cve_neg_sources  579 / 22319      salzano 930 / 38320      dappscan 142 / 106845
```

Rejected on those numbers. Separating these needs the ENCLOSING CONTRACT NAME, which
`_detect_v11(func_source, func_name)` does not receive. `function_node` is in scope at the call site
(vulnerability_analyzer.py:3316), so the route exists, but it changes the rule interface and will be
measured on its own rather than folded into this change.

### Remaining 29 misses

`transferFrom` 12 (2 wrong_class), `zero_fee_transaction` 6 (1), `getToken` 3, and the 8 constructor
rows whose labels are now corrected and await the interface change above.

## G27. The measurement scored only the FIRST span of a function name, which for ERC20 is an interface declaration - 8 correct detections were recorded as misses

Found while investigating the 12 `transferFrom` misses left after G26. I wrote a text probe that
pulls function DEFINITIONS out of each source, and its first version brace-matched past the `;` of
an interface declaration into the following contract, so the "body" it fed to `detect()` was junk.
Fixing my probe is what exposed the real defect, because the probe and the measurement disagree about
declarations on purpose: my probe skips them, `func_spans` keeps them.

solc emits a `FunctionDefinition` node for a declaration too. In a single-file ERC20 the order is
almost always

```solidity
contract ERC20Interface {
    function transferFrom(address from, address to, uint tokens) public returns (bool);   // span 1, 1 line
}
contract Token is ERC20Interface {
    function transferFrom(address from, address to, uint tokens) public returns (bool) {  // span 2, the code
        ...
    }
}
```

`dfhl_measure.py` resolved a gold function name to `byname[e][0]` - the first span of that name -
which is the one-line declaration. No rule fires on a declaration, so the pair was recorded as
`no_anchor` no matter what the detector found on the real body.

### The fix, and the counter that measures it

A pair now counts as L1 if ANY span carrying that name holds an anchor of the class. Two counters
were added so the effect size is visible rather than asserted: `pair_fn_multi_span` (names with more
than one span) and `pair_rescued_by_later_span` (pairs that a span other than the first rescued).

```
pair_fn_multi_span          15
pair_rescued_by_later_span  14
```

Known limitation, stated rather than discovered later: if one file defines the same name in two
different contracts, a pair can be credited from the wrong one. In this corpus it does not happen -
all 82 `transferFrom` addresses have exactly 1 definition, every multi-span case being
declaration + definition - and `pair_fn_multi_span` is the counter that will show it when a corpus
does.

### What it changed, decomposed so that two fixes are not credited as one

v6 = labels v5 (G26) + this fix. AccessControl L1 **95/124 = 0.766 -> 108/123 = 0.878**, ALL
669/703 = 0.952 -> 683/702 = 0.973, `entry_points_with_anchor` 675/701 = 0.963 -> 694/700 = 0.991.

```
pairs flipped miss -> L1 with NO label change  = +8   this fix alone, all 8 transferFrom
new pairs from the G26 constructor label fix   =  7   of which 5 L1 (owned x4, constructor x1), 2 miss
wrong pairs removed by G26                     = -8   all 8 had been misses
pairs lost                                     =  0
```

The 8 are exactly the 8 predicted before the fix was written. `ACC_OWN` went 3 -> 8 fires, which is
the 4 `owned` cases arriving once the label pointed at the right function.

14 rescues but only 8 L1: the other 6 are 5 AccessControl `wrong_class` (4 -> 9) and 1
CallToUnknown. The counter counts a rescue even when the class surfaced is wrong, so
**14 = 8 + 5 + 1** reconciles exactly. That is the check that this fix moved scoring and not firing:
`functions_with_any_anchor` is 5663/20338 = 0.278 in both v4 and v6, unchanged to the function.

## G28. AccessControl 0.878 -> 0.927: a rule for "spends a third party's balance without their consent", and a second rule rejected at lift 128 because it bought nothing

The 15 AccessControl misses left after G27 fell into three groups, each with a different mechanism:

```
zero_fee_transaction  6   sec-bit C1 centralAccount-transfer-anyone  (CVE-2018-1000203, Soarcoin)
transferFrom          4   sec-bit A?? verify-reverse-in-transferFrom (CVE-2018-10468)
getToken              3   sec-bit getToken-anyone
constructor           2   awaiting the enclosing-contract-name interface change (G26)
```

Ten of the fifteen already carried an `IntegerOU` anchor. `INT_011` fires correctly on
`balances[_from] -= _value` because it is an unguarded subtraction; what is actually wrong is that
there is no check on `allowed[_from][msg.sender]` anywhere. One line, two mechanisms, and the class
being surfaced was the wrong one.

### The predicate, and what each half of it is for

> the function debits a balance-like mapping at an address PARAMETER, credits a SECOND address
> parameter, and nothing in the body constrains whether the first account consented.

`is_guarded` is deliberately not consulted. Soarcoin's `zero_fee_transaction` is
`onlycentralAccount`, and that modifier IS the vulnerability - the central account can move any
holder's balance. A modifier naming authority cannot exempt a function whose defect is that it
exercises authority over someone else's property. Visibility still is consulted: an `internal`
function has an in-contract caller that may have checked, and the body alone cannot see it.

The credit-to-a-second-parameter condition is what keeps the rule off auditors' centralization
findings. Without it the rule also fires on privileged burn / withdraw / seize / sweep - DSToken's
`destroy` carries the comment "do not require allowance" - and acc_v11.py settled that firing there
is a false positive by the rule's own definition. On DAppSCAN that one condition takes 50 fires to
11.

### CHECK vs WRITE, which is where the first two measurements went

First measurement: 155 fires on the examined-clean corpus. 127 of them were one shape:

```solidity
uint _allowance = allowed[_from][msg.sender];
balances[_from] = safeSub(balances[_from], _value);
allowed[_from][msg.sender] = safeSub(_allowance, _value);     // <- enforced, by a throw
```

The Zeppelin-era StandardToken. `safeSub` reverts on underflow, so the allowance IS a constraint -
it is just not a comparison. Reading "no comparison" as "no check" was my defect, not the corpus's.
Second measurement, after teaching it that a checked subtraction is a check: 30 fires. Then
`allowed[from][msg.sender].sub(tokens)` - the same thing with the receiver indexed - another 16 gone.
Final: **3**. The four shapes that each cost a measurement are now in
`acc_v12_allowanyone_cases.py` as must-not-fire cases, together with ERC721 approval vocabulary and
`allowances[msg.sender][_from]` - keys the wrong way round, which is a DIFFERENT defect and left to
a rule of its own rather than absorbed into this one.

CVE-2018-10468 (the 4 reversed-comparison `transferFrom`) is also a must-not-fire here: the
allowance IS in a condition, with the comparison inverted. Folding it in would have made the two
mechanisms impossible to measure apart.

### Two pids, because they do not have the same era behaviour

```
S1 ACC_V12_SPEND_NO_ALLOW        no allowance for that account in the body at all -> theft in any era
S2 ACC_V12_ALLOW_UNCHECKED_SUB   allowance decremented but never checked -> wraps only below 0.8
```

S2 needed a per-pid era gate; `int_v13`'s existing `ERA_PRE08_ONLY` is module-wide and the other
rules in `acc_v12` are era-free, so `ERA_PRE08_PIDS` was added next to it in
`vulnerability_analyzer._detect_v11`. The one 0.8.10 fire measured on DAppSCAN (LunaFi `claimToken`)
is exactly the shape the gate exists for.

### The A/B, run in the same harness because subtraction from an older run is not attribution

The examined-clean baseline on record (4780 anchored functions) came from an earlier code state, so
the first +35 could not be assigned to these rules. Re-run with the two pids patched out of `KEEP`
and nothing else changed:

```
                                   both OFF        both ON       delta
cve_v1 CVE-listed, AccessControl L1  108/123  ->   114/123        +6
  ... no_anchor                            6  ->        1
  ... wrong_class                          9  ->        8
cve_v1 ALL L1                        683/702  ->   689/702        +6
anchor on the attacked function      694/700  ->   699/700
AccessControl all_fns                   1101  ->     1129        +28
functions_with_any_anchor (positive)    5663  ->     5688        +25
functions_with_any_anchor (clean)       4814  ->     4815         +1  of 24261
AccessControl contracts (clean)      337/774  ->   337/774         0
```

The both-OFF run reproduces v6 to the function, which is the check that the surrounding changes
(the analyzer edit, the candidate_lift fix) changed no measurement.

**+6, all six `zero_fee_transaction`, 0 pairs lost.** 28 new AccessControl anchors for 6 functions
gained = 3.7 false anchors per function. Shipped rules in this project sit at 48-115.

### S2 rejected at lift 128.5

All 4 of its dev true positives are the sec-bit A18 `allowAnyone` family (VRToken, BAI20, EduCoin,
PDAToken - four byte-identical bodies), and **all four already carry `ACC_V10_FROM` on the same
line**. Checked directly: with the new pids patched out, `ACC_V10_FROM` is the AccessControl anchor
in each; with them in, S2 replaces it by line dedupe. So S2's marginal recall is 0 while it would
add 3 false anchors across the two test benchmarks. A true positive on an already-anchored function
is absorbed by dedupe and a false positive is not - the rule adopted after INT_V13_RET_ARITH probed
at Salzano lift 5.1 and shipped at 0.1 - so lift 128.5 does not save it. Code and era gate stay,
measured and documented, for the first corpus where the A18 shape is not already covered.

### S1's own lift is 50.2 against a bar of 50, and that is too thin to decide on

So the decision rests on the marginal numbers above and on the other 25 dev fires and 3 clean-corpus
fires having been read by hand. Every one is the same mechanism under another name:
`com_fee_transaction` x5 (the sibling of `zero_fee_transaction` in the same Soarcoin-family
contracts, not in sec-bit's list), `transferFromAdmin`, `transferFromSystem`, `settlvlement`,
`tokenTransfer`, `_fulfillPayment`, `transfer(from,to,...) onlyToken`, and on the clean corpus
`Talentum.ForceCoinTransfer onlyOwner` and `NeterContract.transferViaProxy`. Not one is a case where
the predicate misread the code. That is not a claim that those 28 are vulnerabilities - this project
does not treat "no CVE filed" as a certain negative in either direction - it is why the lift
denominator is what it is.

### A harness defect found on the way

`candidate_lift.split_functions` did not blank comments, so the word "function" inside a comment
("// function called by owner only") started a header and brace matching ran on into the real
function below it, counting the same body twice under a junk name. 3 of 44 fires. Every rate this
harness has printed was slightly inflated; ACC_V12_ECRECOVER_ZERO's dev lift moves 131.2 -> 128.5.
The production analyser blanks comments before the rules run, so only this harness was affected.

### Remaining AccessControl misses: 9, in three groups, none of them a labelling problem

```
getToken      3   balances[msg.sender] += _value from an unguarded public function: free self-credit
transferFrom  4   CVE-2018-10468, reversed comparison - deliberately not folded into this rule
constructor   2   needs the enclosing contract name (G26)
```

## G29. AccessControl 0.927 -> 0.951: tokens out of nothing for whoever calls, and a defect in shared parameter parsing that had been latent

The `getToken` group, 3 of the 6 misses left after G28. Three byte-identical bodies:

```solidity
function getToken(uint256 _value) returns (bool success){
    uint newTokens = _value;
    balances[msg.sender] = balances[msg.sender] + newTokens;
}
```

sec-bit's slug is `getToken-anyone`. No guard, no payment, no supply update: the caller names an
amount and receives it. `INT_011` already fired on the addition - correctly, it is an unguarded
addition - so the class being surfaced was IntegerOU while the defect is that nothing authorises the
credit at all. The same shape as the `transferFrom` group in G28: one line, two mechanisms.

### `params_of` closed the parameter list at the WRONG paren, and had done so all along

`acc_v11.params_of` took `decl.rfind(')')` as the end of the parameter list, so on any declaration
with a `returns (...)` clause it ran past the list:

```
function getToken(uint256 _value) returns (bool success)   ->  [('uint256', 'success')]
function f(uint v, address to) returns (bool)              ->  [('uint', 'v')]      # `to` LOST
```

The last real parameter was swallowed into a group that parsed as (its type, a return value's name),
and every such declaration produced one pair that does not exist. The new rule could not see
`_value`, its only parameter, which is how this surfaced.

Direction of the defect: recall, not precision - a parameter name that does not exist matches
nothing downstream. Measured rather than asserted: the fix was run on its own, with no new rule,
over both cve_v1 corpora, and **changed nothing** - AccessControl 114/123, ALL 689/702,
5688/20338 on the positive corpus and 4815/24261 on the examined-clean one, identical to v8 in every
field. A real defect in shared code with no measured effect yet, fixed because it blocked the rule
and because ACC_V12_ECRECOVER_ZERO and ACC_V12_SPEND_NO_ALLOW both read parameters through it.

### ACC_V12_FREE_CREDIT

> an externally reachable, unguarded function credits a balance-like mapping by an amount taken from
> a PARAMETER, and the body pays nothing for it.

`is_guarded` IS consulted here, the opposite of ACC_V12_SPEND_NO_ALLOW one entry above, and the two
are not inconsistent. There the defect is exercising authority over someone else's property, which a
modifier makes worse. Here the slug says "-anyone": the defect is that no authority is required.
Owner-only minting is `ACC_MINT`'s business (acc_v2.py:560) and the centralization reading of
AccessControl. A body carrying `_mint(` or a totalSupply write abstains for the same reason -
that is literally ACC_MINT's shape, and staying off it keeps this rule's contribution marginal.

There is no Slither detector for this. The practical check in the audit literature is "a public or
external function that calls `_mint` or writes balances with no modifier or role check", and the one
such finding judged INVALID in those reports was an exposed internal `_mint` - one whose caller
could have checked. Hence the visibility condition.

### The cost conditions, which is where the predicate was wrong three times

Each was found by reading its fires on DAppSCAN, not by guessing:

```
TDTT.transfer                   debits through a HELPER CALL: subFromBalance(msg.sender, _value)
DODOMigrationBSC.lock           pays by claimTokens(token, msg.sender, address(this), amount)
AnyswapV4ERC20.transferAndCall  debits as balanceOf[msg.sender] = balance - value
                                -> neither `-=` nor `sub(` matches it
```

The answer to all three is to state the mechanism at full strength: **the body must do nothing but
credit**. Any call that is not a check, an event, a cast or SafeMath add/mul/div is work, and work
can be the payment. 53 fires -> 29 on DAppSCAN, and 1 -> 0 on the examined-clean corpus.

Known cost of that, recorded rather than hidden: an event call in pre-0.4.21 code is
indistinguishable from a function call without an AST, so the uppercase-initial convention stands in
for `emit`, and a capitalised helper would be let through.

### Measured before the keep decision

```
corpus                     functions   fires   TP   rate      lift    new false anchors
cve_v1 CVE-listed  (dev)      16453       5     3   0.00030   77.1     -
cve_v1 examined-clean         18560       0     -   0.00000     -      -
Salzano            (test)     33152       3     0   0.00009     -      3
DAppSCAN           (test)    155896      29     0   0.00019     -      0 dev / 0 hold
SmartBugs-curated               854       0     0   0.00000     -      0
```

Kept under the second clause of acc_v11.py's criterion - near-zero fpr and a lift above 50 on dev -
at fpr 0.0003 and lift 77.1, with more margin than ACC_V12_SPEND_NO_ALLOW's 50.2.

The 2 non-gold dev fires were read: both are `mintTo(address _to, uint256 _value) public` with
`balances[_to] += _value` and no guard, in MiCarsToken and SetherToken, where the gold names a
different function. MiCarsToken carries the comment `// Abort if not in Operational state.` above
the credit and no code that does it.

The 29 DAppSCAN fires were read too: 23 are in files named `Mock*`, `Test*`, `*Mockup`,
`WETH9Mocked`; the other 6 are `MintableERC20.mint` and `DSToken.allocateTo`, the second of which
carries the comment "Arbitrarily adds tokens to any account". All 29 are true instances of the
mechanism, in test faucets rather than production paths, and in the measured span set they add 0 new
false anchors. The honest statement: on modern audited code this shape survives only where it is
deliberate, which is why the rule is nearly free there and why its recall value is confined to
2017-18 token contracts.

### Full A/B, v9 (params_of fix, no new rule) vs v10 (+ the rule)

```
                                        v9            v10        delta
AccessControl L1                     114/123  ->   117/123       +3     0.927 -> 0.951
  ... wrong_class                           8  ->        5
  ... no_anchor                              1 ->        1
ALL L1                               689/702  ->   692/702       +3     0.981 -> 0.986
anchor on the attacked function      699/700  ->   699/700
AccessControl all_fns                   1129  ->      1134       +5
functions_with_any_anchor (positive)    5688  ->      5688        0     of 20338
functions_with_any_anchor (clean)       4815  ->      4815        0     of 24261
AccessControl contracts (clean)      337/774  ->   337/774        0
```

Exactly the 3 `getToken` pairs flipped, 0 lost. All 5 new fires landed on functions that already
carried an anchor of some class, so the count of functions carrying any anchor did not move at all,
on either corpus. 2 new non-attacked AccessControl anchors for 3 functions gained = **0.67 false
anchors per function**; shipped rules in this project sit at 48-115.

### Remaining AccessControl misses: 6

```
transferFrom  4   CVE-2018-10468, the allowance compared the wrong way round
constructor   2   needs the enclosing contract name (G26)
```

## G30. AccessControl 0.951 -> 0.976: the sign is not the bug, the branch is - and the reference dataset has a false label

CVE-2018-10468, sec-bit A10 `verify-reverse-in-transferFrom`: the 4 `transferFrom` misses left after
G29. sec-bit's own definition is the specification, so it was read first rather than inferred from
the four bodies:

> The developer wrote the opposite comparing sign when checking `allowance` in `transferFrom()`, thus
> there would be an overflow or anyone could transfer out balances of any accounts.

with two canonical bad shapes and one good one:

```solidity
bad 1   if ( allowed[from][msg.sender] >= value ) return false;        // REJECT branch, wrong sign
bad 2   bool sufficientAllowance = allowance <= _value;                // GATE, wrong sign
        if (sufficientFunds && sufficientAllowance && !overflowed) { ...debit... }
good 1  require( allowed[from][msg.sender] >= value );
```

`>=` appears in bad 1 and in good 1. **The sign decides nothing on its own**: it is correct in a gate
and the bug in a reject branch. A rule that keys on the operator alone cannot exist. So the predicate
pairs every comparison with the control flow it governs and asks one question:

> does the debit happen on the branch where the balance or allowance is INSUFFICIENT?

### Four false-positive families, each read off a corpus, each paid for one piece of the implementation

```
SoarCoin.transferFrom      an operand regex accepting word chars, dots and brackets starts the left
  (sec-bit's GOOD code)    operand of `balances[_to] + _value > balances[_to]` at `_value`, so the
                           ERC20 overflow idiom reads as "amount > balance" in a gate.
                           -> operands are walked out to the nearest expression boundary
bitqy.transferFrom         `if ((a < b) || (c < d)) return false;` - taking "the first ) after the
                           comparison" finds the one closing the FIRST group and reads the rest of
                           the condition as the branch.
                           -> the governing `if` is found by matching its own parens
NeterContract, 3 functions `if (balances[_from] < _amount) { return 55; }` - an error-code
                           convention that a `return false|revert|throw` pattern misses.
                           -> the context is decided by whether the branch holds the DEBIT
SynthetixDebtShare         a view function comparing `balances[account][i].periodId <= periodId`.
  .balanceOfOnPeriod       -> no fallback to "any uint parameter": a body that debits nothing
                           cannot exhibit this mechanism
```

Firing rate went 5 -> 0 on the examined-clean corpus and 2 -> 0 on DAppSCAN across those four fixes.

### The number that decides it is family recall, not lift

```
corpus                     functions   fires   TP    rate      lift    new false anchors
cve_v1 CVE-listed  (dev)      16453      79    76   0.00480   123.7     -
cve_v1 examined-clean         18560       0     -   0.00000     -       -
Salzano            (test)     33152       5     0   0.00015     -       1
DAppSCAN           (test)    155896       0     0   0.00000     -       0 dev / 0 hold
SmartBugs-curated               854       0     0   0.00000     -       0
```

Of the **78** addresses sec-bit lists under A10 that this corpus holds, the rule fires on the
annotated function of **76**. A predicate written from 3 bodies that covers 76 of 78 is describing
sec-bit's class, not those 3 bodies. That, and 0 fires on both clean corpora, is the case; the lift
is secondary.

Its 3 non-gold dev fires were read, and all three are **real A10 instances sec-bit does not list
under A10**, in contracts it already lists for another bug: RemiCoin and RoyalClassicCoin
(`if (allowed[from][msg.sender] >= value) return false;`, listed under totalsupply-overflow) and
FansChainToken (`require (_value > allowance[_from][msg.sender]);`, listed under
constructor-case-insensitive). Both shapes are literally sec-bit's own bad code 1.

### The 2 A10 addresses it does not fire on, and what each one is

**0xcda0f7d68e XmasToken - the label is right and the miss is the rule's.** Its balance and allowance
signs are correct. The reversal is in the OVERFLOW guard:

```solidity
bool overflowed = balances[_to] + _value > balances[_to];     // true when it does NOT overflow
if (sufficientFunds && sufficientAllowance && !overflowed) { ...debit... }
```

so the gate requires an overflow. Deliberately not covered: adding it would gain 0 marginal L1 here
(that pair already carries an anchor) and the rule stays one mechanism wide.

**0xd65960facb Soarcoin - a FALSE LABEL in the reference dataset.** Its one `transferFrom` is

```solidity
if (balances[_from] >= _amount && allowed[_from][msg.sender] >= _amount && _amount > 0 &&
    balances[_to] + _amount > balances[_to]) { ...debit... }
```

which is sec-bit's own good code 1, from the verified Etherscan source for that address (compiler
0.4.16, 151 lines, one `transferFrom` definition, every `balances`/`allowed` comparison listed and
read). Soarcoin's real defect is the C1 row sec-bit also gives it, `zero_fee_transaction`
(CVE-2018-1000203), which `ACC_V12_SPEND_NO_ALLOW` catches.

The gold rows are left UNCHANGED, so that the measurement stays comparable with v4-v10, and the
consequence is stated instead: **AccessControl's achievable L1 on these labels is 122 of 123, not
123 of 123.** Recorded with the evidence in `pick_by_class/cve_v1/SECBIT_LABEL_DEFECTS.md`. Dropping
a gold row that a new rule happens to miss is exactly the move that makes a number meaningless, so
it is not made.

### v10 -> v11

```
                                        v10           v11        delta
AccessControl L1                     117/123  ->   120/123       +3    0.951 -> 0.976
  ... wrong_class                           5  ->        2
  ... no_anchor                              1 ->        1
ALL L1                               692/702  ->   695/702       +3    0.986 -> 0.990
anchor on the attacked function      699/700  ->   699/700
AccessControl all_fns                   1134  ->      1140       +6
functions_with_any_anchor (positive)    5688  ->      5688        0    of 20338
functions_with_any_anchor (clean)       4815  ->      4815        0    of 24261
AccessControl contracts (clean)      337/774  ->   337/774        0
```

Exactly the 3 pairs flipped, 0 lost, and not one function anywhere in either corpus gained its first
anchor. 3 new non-attacked AccessControl anchors for 3 functions gained = **1.0 false anchor per
function**; shipped rules in this project sit at 48-115. `ACC_V12_VERIFY_REVERSED` is now the third
most productive rule on attacked functions, behind `INT_011` and `INT_008`.

### Remaining AccessControl misses: 3, of which 1 is the label defect

```
constructor   2   needs the enclosing contract name (G26)
transferFrom  1   Soarcoin, sec-bit's false A10 label - unreachable by any rule
```

## G31. AccessControl reaches its ceiling, 122 of 123 - and G26's own conclusion was wrong about half the family

The 2 `constructor` misses left after G30, both sec-bit A22 `constructor-mistyping`:

```solidity
pragma solidity ^0.4.7;                          // MDOT, 0xef7d906fd1
contract MDOT is StandardToken {
    function constructor() public {              // anyone, any number of times
        totalSupply = 5000000000000;
        balances[0xbfC729007CE9CBBE54132Fb9BFa097D80AAC791C] = 5000000000000;
    }
}

pragma solidity ^0.4.15;                         // MultiSigTokenWallet, 0xc0ffeee619
function constructor(address[] _owners, uint _required) public validRequirement(...) {
    require(owners.length == 0 && required == 0);     // one-shot, but not deployer-only
    for (uint i = 0; i < _owners.length; i++) {
        require(!isOwner[_owners[i]] && _owners[i] != 0);
        isOwner[_owners[i]] = true;
    }
    owners = _owners;
    required = _required;
}
```

`constructor` was not a keyword before 0.4.22, so both are ordinary public functions and neither
contract has a constructor at all. Whoever calls MultiSigTokenWallet's first owns the multisig;
MDOT's can be called repeatedly.

### G26 said this family needs the enclosing contract name. That was true of half of it

Ledger G26 concluded: *"The body of a real constructor and of a failed one are character-for-character
the same - `{ owner = msg.sender; }` - so a rule that sees only the function body cannot separate
them"*, and it measured and rejected a body-only predicate at 838 fires for 7 TP, lift ~1.3.

That holds for **A14 `constructor-case-insensitive`**, where the evidence is `function owned()` inside
`contract Owned` and nothing in the body distinguishes it. It does **not** hold for **A22**, where the
function is literally named `constructor` and the name alone is decisive - and the name is already in
the body text that `_detect_v11` receives. The interface change G26 queued is therefore still not
needed and still not made; what was needed was to notice that the family has two halves.

### The era gate this rule does NOT have, settled by compiling rather than by memory

`function constructor() public { owner = msg.sender; }` against the solc versions installed here:

```
0.4.15 compiles    0.4.21 compiles    0.4.22 compiles    0.4.26 compiles    0.5.0 REJECTED
```

and 0.5.0's message is the entire mechanism in one sentence:

```
Error: This function is named "constructor" but is not the constructor of the contract. If you intend
this to be a constructor, use "constructor(...) { ... }" without the "function" keyword to define it.
```

So a body that compiled and declares a function of that name is pre-0.5 **by construction**, and in
every pre-0.5 version it is an ordinary function. No era gate; the same self-evidencing argument as
`is_guarded(default_public=True)`. Worth recording that solc itself promoted this bug class to a
compile error, which is as strong a confirmation of a mechanism as this project is likely to get.

### A second defect in the shared guard vocabulary, found because my own fixture was kinder than the code

The rule did not fire on MultiSigTokenWallet, while my hand-written fixture of the same function
passed - because the fixture had dropped one line. `acc_v11.GUARD_INLINE` carried `isOwner` as a bare
alternative, so

```solidity
require(!isOwner[_owners[i]] && _owners[i] != 0);
```

a test on the ownership flag of a PARAMETER, which says nothing about who is calling, counted as a
caller check and made the whole function "guarded". `isOwner` must now be indexed or called with
`msg.sender`. `hasRole(` has the same shape (`hasRole(role, someParameter)` guards nothing either)
and is left alone for now, because no case in any corpus here shows it; it is a candidate for the
same treatment with evidence.

Blast radius, counted before the fix shipped - functions whose guarded/unguarded verdict changes:

```
cve_sources 5 / 16453    examined-clean 9 / 18560    Salzano 30 / 33152
DAppSCAN 43 / 155896     SmartBugs-curated 4 / 854
```

Measured on its own, with the new rule out of KEEP, the fix changed **nothing**: 120/123, 695/702,
5688/20338 on the positive corpus and 4815/24261 on the examined-clean one, identical to v11 in every
field. None of those 5 positive-corpus functions is a gold row and none triggered a rule. Shipped
anyway, because it is wrong, and because every ACC rule reads guards through it.

### Measured before the keep decision

```
corpus                     functions   fires   TP   rate      lift    new false anchors
cve_v1 CVE-listed  (dev)      16453       3     3   0.00018   128.5    -
cve_v1 examined-clean         18560       0     -   0.00000     -      -
Salzano            (test)     33152       0     0   0.00000     -      0
DAppSCAN           (test)    155896       0     0   0.00000     -      0 dev / 0 hold
SmartBugs-curated               854       0     0   0.00000     -      0
```

Not one fire outside the gold rows, anywhere. But the flatness of those zeros is structural, not
lucky, and it is therefore NOT evidence of generalisation: `function constructor(` occurs 3 times in
cve_sources and 0 times in each of the other four corpora. The zeros say the shape does not occur
there, not that the rule would be right if it did. (Checked and not assumed: no contract is named
`constructor` in any corpus either - the one case-insensitive grep hit in the clean corpus is the
words "Contract constructor" inside a comment, and the analyser blanks comments before the rules run.
A contract of that name would make `function constructor()` the real constructor pre-0.5 and this
rule wrong on it; that limitation is in the rule's own comment.)

### v11 -> v12a (guard fix) -> v12b (+ the rule)

```
                                        v11          v12a          v12b       delta
AccessControl L1                     120/123  ->  120/123  ->   122/123       +2    0.976 -> 0.992
  ... wrong_class                           2  ->       2  ->         1
  ... no_anchor                             1  ->       1  ->         0
ALL L1                               695/702  ->  695/702  ->   697/702       +2    0.990 -> 0.993
anchor on the attacked function      699/700  ->  699/700  ->   700/700       +1    0.991 -> 1.000
AccessControl all_fns                   1140  ->     1140  ->      1142       +2
  ... of which on attacked functions      132 ->      132  ->       134       +2
functions_with_any_anchor (positive)    5688  ->     5688  ->      5689       +1    of 20338
functions_with_any_anchor (clean)       4815  ->     4815  ->      4815        0    of 24261
AccessControl contracts (clean)      337/774  ->  337/774  ->   337/774        0
```

Exactly the 2 pairs flipped, 0 lost. Both new AccessControl anchors are on gold functions, so
**0 false anchors per function gained**. The one function that gained its first anchor of any class
is MDOT's `function constructor`, a gold row that had none.

### AccessControl is now at the ceiling these labels allow

`no_anchor` is 0 and the single remaining `wrong_class` is Soarcoin's `transferFrom` - the false A10
label recorded in G30 and in `pick_by_class/cve_v1/SECBIT_LABEL_DEFECTS.md`, whose source is
sec-bit's own good code. **122 of 123 is the stated ceiling, and it was stated before this run, not
after it.** No rule can take the last one, and no rule should.

### What is left across all classes: 5 of 702

```
IntegerOU      3   0x8ba49452e1 mintToken and sell (both anchored TOD), 0xf121ce76c6 mint (no anchor)
CallToUnknown  1   0x461733c17b isAuthorized (no anchor)
AccessControl  1   Soarcoin - the label defect
```

---

## G32 (2026-12-10) The ADLab annotation was a PER-FILE label wearing a per-address shape

Chasing the two IntegerOU misses left after G31 - `0xf121ce76 mint` with no anchor at all - led to
my own label builder, not to a rule.

`ERT.mint` in EristicaICO:

```solidity
using SafeMath for uint;
modifier icoOnly { require(msg.sender == ico); _; }

function mint(address _holder, uint _value) external icoOnly {
   require(_value != 0);
   balances[_holder] = balances[_holder].add(_value);
   totalSupply = totalSupply.add(_value);
}
```

Both writes revert on overflow, behind a caller check. It is not an instance of A2
`totalsupply-overflow` and no rule should ever fire on it. sec-bit's A2 problematic block names
`mintToken`, and `Presale.mintToken` in the same bundle IS the genuine instance, already anchored by
INT_011 at lines 59-60. So where did `mint` come from?

### The mechanism

`human_gold.load_adlab()` read `adlab_ethertokens.json`, vendored from
BlockChainsSecurity/EtherTokens (Venustech ADLab, 2018), which I had built by walking the
repository's one-directory-per-token layout and reading the advisory markdown in each. Counting the
result is all it took:

```
addresses: 374      distinct function lists: 3      distinct token names: 2
 335  ('mint','mintToken','mintTokens','mintlvlToken')          token 'ABLGenesisToken'
  31  (those four plus 'sell','sellBuyerTokens')                token 'ABLGenesisToken'
   8  ('sell','sellBuyerTokens')                                token 'CCindexToken'
```

374 addresses, 2 token names. Every one of the 398 advisory files in that repository is a SYMLINK:

```
EnterToken/mint integer overflow.md -> ../GEMCHAIN/mint integer overflow.md   (137109 bytes)
EnterToken/sell integer overflow.md -> ../ETHEREUMBLACK/sell integer overflow.md (31716)
find . -name '*.md' -type l  ->  398        find . -name '*.md' -type f  ->  2
```

There are exactly TWO advisories. Reading "the file for token X" read a 137 KB umbrella listing 370
tokens and harvested every address and every function name in it. The vendored JSON was therefore
not a per-address label at all, and my own docstring's claim - "one markdown advisory per token per
bug, each carrying the Etherscan address and the full quoted vulnerable function" - was false of the
file it described.

Then `gold_for` filtered that list with

```python
want = [f for f in a['functions'] if any(k.split()[0] in f.lower() for k in a['advisories'])]
```

`'mint' in 'mint'.lower()` - a substring test, under a comment claiming it kept "only the functions
ADLab's advisory type is about". On the old data it removed NOTHING: all four mint-file names contain
`mint` and both sell-file names contain `sell`. It was a filter that never filtered.

### The agreement check that measured nothing

`human_gold`'s docstring also carried a two-annotator check: *"177 addresses carry a label from BOTH
sources; on 173 of them (0.977) VeriSmart's function is among the functions ADLab quotes."* With one
4-name list stamped on every address, that only asked whether VeriSmart had named one of
mint/mintToken/mintTokens/mintlvlToken. **0.977 was not evidence of anything and is WITHDRAWN** - the
NO-GO list's "99% that measures nothing", in my own notes, written by me.

Recomputed against per-address lists of one or two names: **172 of 177 = 0.972**, and now a match is
two independent human annotators landing on the same function out of all the contract declares. The
5 disagreements are nameable: `mintlvToken`/`mintlvlToken` is a typo pair; `0x9653cfd086`
(transferFrom vs mintToken), `0xab3a93b317` and `0xe2fa3d7b29` (mintToken vs sell) are contracts
carrying two distinct bugs, one per source; `0x2d6669c810` (mintToken vs mint) is the remaining one.

### The repair

`pick_by_class/cve_v1/adlab_parse.py` parses each umbrella into per-token sections - `###` for the
primary token, `##### <Token>` for each entry under "Similar Vulnerabilit[i]es" - taking each
section's own address and its own quoted function, and records which advisory quoted it so the
consumer needs no substring guess. The two files spell that heading differently (GEMCHAIN
"Vulnerabilities", ETHEREUMBLACK "Vulnerabilies", a typo in the source); requiring the full word
matched only the first file and silently dropped all 39 sell-overflow labels, which is why the first
count came back 366 instead of 373.

```
                      addresses  distinct fn lists  distinct tokens  fns/address
old (file-wide)             374                  3                2  4 or 6
new (per-token)             373                  7              372  1 (372), 2 (1)
```

The one address that leaves is `0x8000000000000000000000000000000000000000` - not an address but the
40-hex-digit CONSTANT in ETHEREUMBLACK's prose ("the owner could set sellPrice to 0x8000...").

### Blast radius on the measured corpus: one row

`relabel.py` reproduces `fetch_list_v5.json` byte-identically from the old JSON, so the A side is
pinned. With the new JSON exactly one gold pair changes, across all 820 addresses:

```
0xf121ce76c6470fa3b0a5d4240f55eff10c8b221e   A-only: [('IntegerOU','mint')]   B-only: []
gold pairs 702 -> 701      IntegerOU 577 -> 576      AccessControl 123, CallToUnknown 2 unchanged
```

An extraction defect spanning 374 addresses cost exactly one row here, because the phantom names
happen not to be declared in the other contracts. That is luck, not design, and it is worth saying
plainly: **the repair does not improve L1 by catching anything.** A row no rule could ever satisfy
stops being counted. Written to `fetch_list_v6.json`; v5 is kept so every earlier number stays
reproducible.

---

## G33 (2026-12-10) Every line-oriented rule is blind to minified source, and skips the body it reads

The other IntegerOU misses after G31 were `0x8ba49452e1 mintToken` and `sell` (GMile). The file
compiles (solc 0.4.24), the analyzer finds all 18 functions, TOD_T1 fires on every one of them - and
not one IntegerOU anchor appears, on a contract whose mint is the textbook unguarded one:

```solidity
function mintToken(address target, uint256 mintedAmount) onlyOwner {
    balanceOf[target] += mintedAmount;   // no SafeMath, no check, pre-0.8
    totalSupply += mintedAmount;
```

GMile.sol is **one line of 3862 characters**: the whole contract, minified. `_get_function_source_text`
returns the AST `src` slice, so `func_source` for `mintToken` is that declaration and its body on a
single physical line, and `_iter_code_lines` yields exactly one line. INT_011's first act is

```python
if re.match(r'(?:function|modifier|event|emit|pragma|import|using|require|assert|for)\b', text):
    continue
```

The line starts with `function`, so **the entire body is skipped**. Every one of the seven callers of
`_iter_code_lines` carries the same assumption, "one physical line is one statement", and minified
Etherscan source breaks it.

### How much source is like this

```
                      files  with_fn  minified_files  functions  body on the DECLARATION line
cve_sources             820      820              83      19034                           324
cve_neg_sources         774      774              20      22537                            71
```

103 files, 395 functions. Not a one-off: the widest lines are 3862 and 583 characters, and the
ZodiacToken family (four contracts) and UselessEthereumToken2 are all in it.

### The fix, and why it is not a blanket reformat

`_split_statements` cuts a physical line at `;`, `{` and `}` that sit OUTSIDE parentheses, brackets
and string literals, and `_iter_code_statements` yields `(physical line index, statement)`. Three
properties made it safe to wire into a rule:

  * A line holding a single statement comes back **byte-identical**, so no number on ordinary
    formatted source can move. 13 identity cases in `split_statements_cases.py`, including `}`,
    a declaration line, and `string public note = "a; b; c";`.
  * `for (uint i = 0; i < owners.length; i++) {` is one piece, because those `;` are inside the
    parentheses. Splitting it would have broken the DoSGas rules, which read the loop bound off the
    `for` line - the reason a pretty-printer pass was rejected.
  * The index yielded is the PHYSICAL line, so `_rel_line` and every span lookup downstream are
    unchanged. On a minified file every anchor is still line 1, which is where it belongs.

Only `_detect_unguarded_arithmetic` (INT_011) was wired to it, so the measurement isolates one rule.
A pleasing check fell out: GMile's `transfer` and `transferFrom` correctly get NO anchor, because
with statements `guards` now sees `if (balanceOf[_to] + _value < balanceOf[_to]) throw` and INT_011's
existing solc-0.4 reverse-check logic recognises it.

### Measured alone (g33a vs v12b, same labels, same flags)

```
                                    v12b       g33a    delta
IntegerOU L1                     574/577    576/577       +2    0.995 -> 0.998
ALL L1                           697/702    699/702       +2    0.993 -> 0.996
attacked (IntegerOU)                 670        672       +2
IntegerOU all_fns                   3059       3060       +1
any anchor, positive corpus         5689       5689        0    / 20338
any anchor, CLEAN corpus            4815       4815        0    / 24261
contract-level shares, clean   identical  identical        0    all nine classes
```

Function-level attribution, which the measure's table cannot give, from a two-process A/B over all
**402 files in both corpora that hold a multi-statement line** (`int_pass.py`, pristine module loaded
from a shadow repo root of symlinks so the live file is never swapped under a running measurement):

```
functions that GAINED an INT_011 anchor: 3   GMile.mintToken, GMile.sell, GMile.buy
functions that LOST   an INT_011 anchor: 0
same function, different line:           0
```

So the change touches exactly one file in two corpora, two of its three new anchors are the gold
pair, and nothing anywhere regressed. FP cost on the clean corpus: zero.

### A measurement artefact this exposed, stated against my own credit

`dfhl_measure` keys `hit_any` by the function SPAN `(path, lo, hi)`. On a minified file every
function has span `(1,1)`, so all 18 GMile functions collapse to ONE key: that is why three new
anchors moved `all_fns` by one and `functions_with_any_anchor` by zero. It also means L1 for such a
contract is satisfied by an anchor anywhere in the file. **The +2 here is not that artefact** - the
per-function diff above shows INT_011 firing on exactly `mintToken` and `sell`, the two gold names -
but for the other 102 minified files the span collapse makes both credit and FP accounting coarser
than the table suggests, and no number in this project separates them yet.

---

## G34 (2026-12-10) CTU_V13_SELF_AUTH_CALLABLE - the ATN attack, as two local facts

The last rule-reachable miss was `0x461733c17b isAuthorized`, gold CallToUnknown. This is ATN
(May 2018), and it is a real attack, not a lint finding.

### The mechanism, read before writing anything

`DSAuth.isAuthorized` grants on a self-call:

```solidity
function isAuthorized(address src, bytes4 sig) internal view returns (bool) {
    if (src == address(this)) { return true; }                 // <- the anchor
    else if (src == owner)    { return true; }
    else if (authority == DSAuthority(0)) { return false; }
    else { return authority.canCall(src, this, sig); }
}
modifier auth { require(isAuthorized(msg.sender, msg.sig)); _; }
```

and `ATN.transferFrom` hands a caller BOTH the target and the selector of a low-level call:

```solidity
receiver.call.value(0)(bytes4(keccak256(_custom_fallback)), _from, _amount, _data);
```

`transferFrom(victim, ATN_ITSELF, 0, "", "setOwner(address)")` makes the token call its own
`setOwner`; inside that call `msg.sender` IS the token, so `auth` passes and the attacker owns the
contract. This is "call to the unknown" in Atzei-Bartoletti-Cimoli (*A Survey of Attacks on Ethereum
Smart Contracts*, FC 2017) at its sharpest: control re-enters the contract's own authority gate
through a callee it does not know.

**Neither half is a bug alone.** S on its own is dapphub's ds-auth, which MakerDAO and hundreds of
sound contracts use; C on its own is ERC223's `custom_fallback`, which CTU_007/CTU_008 already
anchor. So the predicate is the conjunction, over one source bundle - and that needed an interface
change, because `anchors()` sees one function body and C lives in another function. A module may now
declare `NEEDS_SOURCE = True` and is called as `anchors(body, src)`, with the cleaned source cached
per file (cleaning a 20k-line bundle once per function is quadratic). This is the `_detect_v11`
interface experiment G26 queued; G31 showed the constructor family did not need it, this does.

### Specificity measured BEFORE the rule was written

```
corpus                contracts   S self-trust   C caller-selector   S and C
cve_sources                 820              5                 147         4
cve_neg_sources             774              1                   4         0
```

4 and 0. The four: ATN `0x461733c17b`, OMT `0x047187e5`, AGT `0xed1eba8b`, BetGame `0x32ceb540`.
**All four are on sec-bit's `custom-call-abuse` (A16) list** - a contract-level label this predicate
had no part in making, since A16 abstains at function level precisely because deriving its gold from
the code would mean deriving it from the detector's own definition.

### The clone warning, applied to my own result

ATN, OMT and AGT are the same file:

```
diff <(sed s/ATN/XXX/g ATN.sol) <(sed s/OMT/XXX/g OMT.sol)
  pragma solidity ^0.4.13  vs  ^0.4.17
  setName("AT Network Token")  vs  setName("OTCMAKER Token")
```

Two lines. So the rule has **2 independent cases, not 4** - the ATN family and BetGame. The NO-GO
list forbids counting clones of one family as independent, and that applies to my own numbers.

BetGame is the independent one, and it is a true positive on reading:

```solidity
function tokenFallback(address _from, uint256 _value, bytes _data) public {
    require(msg.sender == address(pls));
    ...
    if (! this.call(_data)) { revert(); }        // the contract calls ITSELF with caller data
```

`this.call(_data)` is the self-call written out explicitly, reachable by whoever initiates an ERC223
transfer of the PLS token, and the same `isAuthorized` sits behind `auth`.

### Measured (g33c vs g33b, same labels, same flags)

```
                                    g33b       g33c    delta
CallToUnknown L1                     1/2        2/2       +1    0.500 -> 1.000
ALL L1                           699/701    700/701       +1    0.997 -> 0.999
CallToUnknown attacked                 1          2       +1
CallToUnknown all_fns                349        353       +4
any anchor, positive corpus         5689       5693       +4    / 20338
any anchor, CLEAN corpus            4815       4815        0    / 24261
CallToUnknown contracts, clean   15 (0.019)  15 (0.019)    0    / 774
```

4 fires, every one of them on a function that had NO anchor of any class before, 1 on gold and 3 on
contracts sec-bit lists for the same bug type at contract level. **Zero fires on 774 examined-clean
contracts and 24261 of their functions.**

KEEP is provisional until the benchmarks answer: a rule validated on 2 independent cases of one
corpus has not been shown to generalise, and I will not claim it has. The three benchmark runs are
v18.

### What is left: 1 of 701

Soarcoin's `transferFrom`, the false A10 label of G30. `no_anchor` is 0 in every class.

---

## G35 (2026-12-10) "anchor on the ATTACKED function" printed 1.003, and I had quoted it as 1.000

The g33c run printed

```
anchor on the ATTACKED function: 701 of 699 located entry points = 1.003
```

A ratio above 1 is the harness telling on itself. The numerator and the denominator had different
units: `entry_points_located` counts `len(located)`, the DISTINCT NAMES of annotated functions found
in the source, while in the `gold_pairs` branch `entry_points_with_anchor` was incremented once per
gold PAIR. Two addresses in cve_v1 name one function under two classes -

```
0x01f2acf291 transferProxy  [AccessControl, transferProxy] [IntegerOU, transferProxy]
0x55f9398543 transferProxy  [AccessControl, transferProxy] [IntegerOU, transferProxy]
```

- so the pair count runs 2 ahead of the name count, and with the G32 label repair (702 pairs -> 701,
700 names -> 699) the excess became visible.

**This defect was in the number I reported for G31.** v12b printed "700 of 700 = 1.000"; that was a
pair-numerator over a name-denominator, with two pairs lacking an anchor cancelling the two
duplicate names. The right figure is the same 1.000, but the earlier one was arithmetic luck and the
claim rested on it.

Fixed by keeping the per-name fact per name: a `(victim, function name)` set, with the per-pair fact
left to the L1 table, which was always per pair and always correct. The line now reads "annotated
functions". Re-run as g33d.

---

## G36 (2026-12-10) v17 is not a valid baseline, and reading it as one credited G33 with +8 it did not earn

The three benchmarks were re-measured as v18, the first run to carry G27, the five acc_v12 rules of
G28-G31, G33 and G34. Read against v17, Salzano looked like this:

```
IntegerOU  L1 1078 -> 1086  (+8)      INT_011  TP 578 -> 586  FP 1744 -> 1754
ALL        L1 2508 -> 2518 (+10)      L1 rate 0.941 -> 0.945
```

+8 true positives for +10 false ones would be the best trade in this project. It is not what
happened. The two runs do not share a file set:

```
                    v17                              v18
fails        {'hard_timeout': 3, 'no_ast': 6}   {'no_ast': 6}
IntegerOU pos             1115                             1123     (+8)
UnusedReturn pos           378                              379
Reentrancy pos              87                               88
AccessControl pos           87                               88
negative pool      42464..43579                     42552..43675     (+88..+96 functions)
```

**Three Salzano contracts timed out in v17 and were analysed in v18.** They carry exactly 8
IntegerOU annotations, and IntegerOU's L1 rose by exactly 8: the denominator moved, not the rule.
The same cause explains why a dozen unrelated rules each gained one to five false positives
(TIME_003 +5, GAS_005 +3, TOD_T1 +1, CTU_006 +1) - more source was read, so every line rule saw
more lines. v17 ran `--workers 4 --resume`; v18 ran `--workers 3` with no resume, on a machine
running other work.

A second, separate defect in v17: its own header says "+ RULES_PRUNE_V1=1 (GAS_GFB off)" and the
`env_prod.sh` it sourced - the scratchpad copy, not the repository one - has no such line. GAS_GFB
was ON in v17 and fired 60 times on DAppSCAN for 0 TP. That accounts for the single DAppSCAN L2 that
"regressed" in v18 (AccessControl 43 -> 42, a payable fallback whose only anchor was a GAS_GFB
false positive).

**Standing rule from this.** A benchmark comparison is only a comparison when `fails` and the
per-class `pos` match on both sides. Check those two fields before reading any delta, and never
compare across runs with different `--workers` or a `--resume` cache.

The honest A/B is v18base vs v18: the same session, the same env, the same worker count, no resume,
and the only difference a pristine `vulnerability_analyzer.py` loaded from a directory of symlinks
to the repository (`io/shadow_root`), which has neither the G33 statement iterator nor the
NEEDS_SOURCE plumbing CTU_V13 needs to load.

What v17-vs-v18 does say, because a rule that never fires cannot move a number: on DAppSCAN and
SmartBugs-curated, `ACC_V12_SPEND_NO_ALLOW`, `ACC_V12_FREE_CREDIT`, `ACC_V12_NAMED_CONSTRUCTOR` and
`CTU_V13_SELF_AUTH_CALLABLE` produce **no per-rule row at all** - zero fires, so zero cost. On
DAppSCAN `ACC_V12_ECRECOVER_ZERO` is 0 TP / 6 FP (fpr 0.00026) and `INT_011` is unchanged at
69 TP / 404 FP. On Salzano the three acc_v12 rules that fire are 0 TP for 8, 9 and 5 FP against a
negative pool of 43587.

---

## G37 (2026-12-10) The clean A/B: G33 and G34 cost nothing on three benchmarks, and could not have gained anything either

v18base is the repository's own `pick_by_class` modules with a PRISTINE `vulnerability_analyzer.py`
loaded from `io/shadow_root`, a directory of symlinks to the repository with that one file replaced.
It therefore has neither the G33 statement iterator nor the NEEDS_SOURCE plumbing CTU_V13 needs to
load. Same session, same env, same `--workers 3`, no `--resume`.

```
benchmark          comparable   ann     L1 base -> v18     L2 delta   total TP        total FP
DAppSCAN (clean)        yes     825     489 ->   489  (0)        0     617 -> 617   11189 -> 11189
SmartBugs-curated       yes     168     161 ->   161  (0)        0     175 -> 175     593 ->   593
Salzano                 yes    2664    2518 ->  2518  (0)        0    2870 -> 2870  14210 -> 14210
```

`comparable=yes` means `fails` and every per-class `pos` match on both sides, the check G36 added.
Not one row of either per-rule table differs, on any of the three. **Zero false positives added by
either change, on 3657 annotations and ~43000 negative functions per class.**

### Zero effect is no evidence of transfer, so the opportunity was measured too

The important question is whether these corpora could have shown anything. For G33 that is
answerable: count the functions whose body sits on the declaration line, then subtract the ones
where INT_011 would be right to stay silent.

```
corpus              fns on decl line   no arithmetic   from 0.8   SafeMath   CANDIDATES
cve_sources                      324             301          0          0           23
DAppSCAN                         733             630         59          5           39
Salzano                          286             235         51          0            0
SmartBugs-curated                 10              10          0          0            0
```

**Salzano and SmartBugs-curated offer no opportunity at all** - every minified function there is
either compiled from 0.8, where the compiler reverts, or holds no arithmetic. Their zeros are the
absence of the shape, not a failure to transfer.

DAppSCAN's 39 are one shape, and reading them settles it: they are `BoringMath`-style library
one-liners,

```solidity
function add(uint256 a, uint256 b) internal pure returns (uint256 c) { require((c = a + b) >= b, "BoringMath: Add Overflow"); }
```

where the arithmetic is checked by the `require` on the same line. INT_011's `guards` sees that
check and is right not to anchor - which is why 39 opportunities produced 0 fires and 0 false
positives. The 23 in cve_sources beyond GMile are literal arithmetic (`(2 * 32) + 4` in ZEROtoken)
that `is_num` correctly calls benign.

For CTU_V13 the same question has the same answer: `CallToUnknown` has `pos = 0` on Salzano and on
SmartBugs-curated, and the rule produced no per-rule row on any of the three, so its recall has NOT
been tested outside cve_v1.

### KEEP decisions, stated with what they rest on

**G33 (`_iter_code_statements` in INT_011) - KEEP.** It is not a new rule; it is a correctness fix to
how an existing rule reads its input, and the claim "a line is a statement" is false of 103 files in
these two corpora. Cost measured at zero on three benchmarks and on the 774-contract examined-clean
corpus; gain +2 L1 on cve_v1 with 0 anchors lost anywhere, attributed per function.

**G34 (`CTU_V13_SELF_AUTH_CALLABLE`) - KEEP, on the fpr side of the criterion only.** `acc_v11.py:206`
keeps a rule that scored TPs outside the dev split, OR has near-zero fpr and lift above 50 on dev.
This one has fpr **exactly 0**: 0 fires on 24261 clean cve functions, 22759 DAppSCAN negatives,
43675 Salzano negatives and all of SmartBugs-curated. Its positive evidence is 2 independent cases
(the ATN/OMT/AGT family counted once, plus BetGame), both read and both true, and 4 of 4 fires on
addresses sec-bit lists for A16 independently of this predicate. **It has not been shown to
generalise, and nothing here could have shown it.** That is the honest state of this rule, recorded
rather than dressed up.

---

## G38 (2026-12-10) - one audit finding counted once per function it touched

TOD was the weakest class on both external benchmarks (DAppSCAN L1 0.363, Salzano 0.357), so it was
the next target by G9's standard. Reading the misses first, before writing anything, found eight of
the 58 DAppSCAN TOD misses in ONE file:

```
recoverable-wallet.sol  [39,43] [45,49] [51,56] [90,94] [96,99] [101,115] [117,120] [122,130]
```

Eight annotated TOD functions. The file's SWC json holds **two** SWC-114 entries:

```json
{"category": "SWC-114-Transaction Order Dependence", "function": "start_ownership_transfer", "lineNumber": "L39-L57"}
{"category": "SWC-114-Transaction Order Dependence", "function": "add_recovery_address",      "lineNumber": "L88-L128"}
```

`L39-L57` spans three short functions and `L88-L128` spans five. `_load_gt_dappscan` merged every
line of one category into one set per file and the matcher then placed the annotation on EVERY
function span containing any of those lines - so one finding became three, and another became five.
Seven of the eight were recorded as misses that no rule could ever fix: the auditor pointed at one
function and six of its neighbours were counted against the rules.

The source settles which function was meant, because DAppSCAN writes the marker into the .sol:

```solidity
	//SWC-114-Transaction Order Dependence: L39-L57
	function start_ownership_transfer(address _pending_owner) external only_owner {
```

The comment sits immediately above the function, and the entry's own `function` field names it. So
the fix is not a heuristic: **one `lineNumber` piece is one place the auditor pointed at, and when
that piece straddles several functions while naming one of them, the name is the auditor's own
placement.** `_dappscan_lines` now returns per-piece line groups, each tagged with the name from the
entry it came from, and the matcher narrows a multi-function piece to the named span.

The distinction that makes this safe is between a REGION and a LIST:

```
'L39-L57'                 one region          -> ONE finding, even over three functions
'L61、68、76、162、173、180'  six places listed  -> SIX findings, in five functions
```

Both shapes occur. Narrowing per piece keeps the second intact: each of its pieces covers one
function, so nothing collapses. `pick_by_class/rules_v11/ds_place_cases.py` holds 29 cases over both
shapes, including an ambiguous name (two functions called `deposit` in one file - then the name
cannot decide and both spans are kept) and a name that resolves outside the region (then the lines
win, which is the behaviour before this change).

Scope, measured over all 948 annotated contracts: 5 contiguous ranges straddled several functions
and produced 14 annotated functions where 5 were meant.

```
class        annotated functions dropped   of which were counted as MISSES
TOD                             9                               8
DoSGas                          1                               1
Reentrancy                      1                               1
Timestamp                       1                               1
IntegerOU                       1                               0
```

Effect on the numbers, rules untouched (v18 -> v19gt):

```
             npos          L1               L2
TOD        91 -> 82   0.363 -> 0.390   0.692 -> 0.720
ALL       825 -> 812  0.593 -> 0.600   0.804 -> 0.808
```

**This is a measurement correction, not a rule gain.** The numerator moved too: TOD_T5's TP count
went 10 -> 9, because one of the dropped functions was a hit, not a miss. 32 of 82 rather than 33 of
91. Any comparison across this change is not a rule A/B and is not presented as one.

## G39 (2026-12-10) - the taxonomy number read as a line number

The case file written for G38 failed on a case that had nothing to do with G38:

```
FAIL  '// SWC-114-Transaction Order Dependence'  -> 1 lines, 1 group(s)  want 0 lines 0 groups
```

Four entries give the marker comment itself as the location. `_DS_NUM = r'L?\s*(\d+)'` then matched
the `114` of `SWC-114` and placed the annotation at **line 114 of the file**. In three of the four
that line fell outside every function and the `function`-name fallback recovered the right span. In
the fourth it did not:

```
UnusedReturn  Etherscan-0x98a5...sol  '// SWC-104-Unchecked Call Return Value'
              -> line 104, inside `allowance`, while its own function field says `transfer`
```

One annotation on the wrong function, silently, since the loader was written. Fixed by removing
`SWC-\d+` tokens from a piece before looking for digits; a piece left with nothing is file-level.
Small, and it is the kind of defect that only a case file finds, because the number it invents is a
plausible line number.

## G40 (2026-12-10) - TOD_V15_SPOT_BOUND: the bound computed from the price it is meant to bound

With G38's phantoms gone, 50 TOD misses remained. A structural triage of all 82 annotations, so that
reading went where the mass is:

```
shape                     L1 hits / annotations
defi sink (swap, liq)            15 / 18     the existing TOD_DEFI_* family works on its shape
approve race                      8 / 11
quote or oracle read              5 / 8
token or eth send                13 / 22
block value                       7 / 14
plain setter                      2 / 23     <- the collapse
other                             1 / 14     <- and here
no body                           0 / 1
```

Reading the `plain setter` and `other` groups found what DAppSCAN calls SWC-114 there:

```solidity
function approve(address spender, uint256 value) public returns (bool);   // ERC20.sol, a DECLARATION
function SetZauction(address zauctionaddress) external onlyAdmin { zauction = zauctionaddress; }
function transferOwnership(address newOwner) external onlyOwner { pendingOwner = newOwner; }
function burn(uint256 _value) { balances[msg.sender] = balances[msg.sender].sub(_value); }
function finalizePresale() external onlyOwner returns (bool) { presaleFinalized = true; }
```

An interface declaration with no code, and four ordinary setters. A rule reaching these would have
to fire on every `onlyOwner` setter in existence, which is the NO-GO item "99% macro-F1 on weak
labels the rules generated" with the labels supplied by someone else. The part that is provable
rather than judged: 3 of the 82 TOD annotations sit on a `view`/`pure` function or on a body-less
declaration, where the class cannot occur at all. Measured for every class, that is 2-8 annotations
each - real, but a small part of each gap, so it is recorded and not used as an excuse.

Two shapes in those groups ARE mechanisms, not generic setters, and both were read before anything
was written:

```solidity
// MixinSignatureValidator (0x Exchange): an approval mapping overwritten with an absolute value
allowedValidators[signerAddress][validatorAddress] = approval;
// DYTokenERC20.depositTo: the share price read in the same transaction
uint total = underlyingTotal();  ...  shares = _amount * totalSupply() / total;
```

### The rule that was written

The one that measured well is the slippage bound computed from a same-transaction spot quote:

```solidity
uint[] memory amounts = router.getAmountsOut(amountIn, path);
uint amountOut = amounts[amounts.length.sub(1)];
router.swapExactTokensForTokensSupportingFeeOnTransferTokens(
    _amountIn, amountOut.mul(_slippageFactor).div(1000), _path, _to, _deadline);
```

A sandwicher moves the pool first; `getAmountsOut` returns the price the attacker chose; the bound is
a percentage of that price. **It is the complement of TOD_DEFI_NOBOUND rather than a duplicate**:
`_slippageFactor` IS a caller-supplied bound, so "no caller bound reaches the call" is false and
NOBOUND correctly stays silent. A bound exists, and it is pinned to nothing the caller knows.

Grounding, stated with what is missing. SWC-114 supports the class - "A race condition vulnerability
occurs when code depends on the order of the transactions submitted to it" - but its worked example
and its remediation (a commit-reveal scheme) are about reward submission and the ERC-20 approve
race, so it does not state this pattern. Slither has **no** detector for front-running, transaction
order dependence or slippage: the whole detector list was read and the nearest name,
`out-of-order-retryable`, is about Arbitrum retryable tickets. The three sources that would state the
pattern itself - the Consensys front-running page, dacian.me's slippage taxonomy, Solodit's finding
index - could not be fetched in this session. **So this rule is not grounded in a published rule. It
rests on four code families, read one at a time.**

Opportunity first, because a number from a corpus without the shape means nothing:

```
corpus              files   functions in quote-bearing files   a spot quote reaching a local
cve_sources           820                                468                               0
cve_neg_sources       774                                435                               0
smartbugs-curated     143                                  0                               0
salzano              2181                                526                               0
dappscan            21452                              22078                             838
```

cve_v1, Salzano and SmartBugs-curated hold no instance of the shape, so they can neither confirm nor
refute the rule - and it costs them nothing. Everything below is DAppSCAN.

```
predicate                                   annotated     not annotated     lift
a spot quote reaches a local                 6 / 82         100 / 19155     12.9
+ used as the bound of a swap call           3 / 82           2 / 19155    322.8
```

End to end on the real pipeline, same ground truth as v19gt (same 812 rows, keys identical):

```
TOD      L1  0.390 -> 0.415   (32 -> 34 of 82)        L2 unchanged 0.720
ALL      L1  0.600 -> 0.602                            0 annotations lost
TOD_V15_SPOT_BOUND   3 TP   0 FP   fpr 0.0000   precision 1.000 (lcb95 0.368)
```

Gained: `StratX2_PCS._safeSwap` and `StratX2_HERO_QuickV2._safeSwap` - **the same family, so one
independent case**, two annotated functions. The third TP, `MarketImpl.merketSell`, was already
anchored by TOD_DEFI_SPOT.

On the metric G11 says decides, FP-per-NEW over functions carrying no TOD anchor yet:

```
rule                          fires   NEW   TP on anchored   FP on unanchored   FP/NEW
TOD_V15_SPOT_BOUND                5     1                2                  0      0.0
(shipped rules, for scale)                                                       48-115
(TOD_V14_APPROVE_RACE)                                                            30-36
```

Over the WHOLE of DAppSCAN the rule fires 9 times in 4 families, every one read by hand: yearn
`Controller.yearn` (3 files, `getExpectedReturn` -> `OneSplitAudit.swap` minReturn), the StratX2
`_safeSwap` family (2 files), `MarketImpl` (2 functions), LuckyChip `Dice._calculateRewards` (2
files, minOut = quote * 5 / 10). The 6 unannotated ones read as the same pattern - which is a
judgement of mine about my own rule's output, not an independent label, and is recorded as such.

### Two exclusions, each removing a shape where the quote provably is not the bound

1. A caller parameter is COMPARED against the quote: `require(amountOut >= amountOutMin)`. Then the
   quote is the real output and the caller's number decides. Removed both `UniswapSingleEthRouter`
   swap entries.
2. The quote-derived value must be SCALED or NAMED as a bound. Passed unscaled and unnamed it is an
   amount: `pair.swap(amount0Out, amount1Out, to, data)` has no bound parameter at all. Removed
   `UniswapV2Router02._swapSupportingFeeOnTransferTokens`, verbatim in MdexRouter, PancakeRouter,
   PancakeRouterV2, WaultSwapRouter and SpiritRouter - one canonical router internal, five times.

### A guard that was wrong, recorded because it cost a true positive

The first version refused any right-hand side containing a subtraction, on the reasoning that a
difference of two reads is a balance delta rather than a price. It is - but `amounts[amounts.length
.sub(1)]` is an INDEX, and that is how every caller reads a Uniswap `getAmountsOut` result. The
guard took the one gold case the rule exists for and the predicate measured **0 of 82**. The delta
family is excluded by a different and correct condition: the propagation step accepts EXACTLY ONE
tainted source, so `_amount = _after.sub(_before)` (two) is refused and the index (one) is not. That
single condition removed all 11 balance-delta firings on DAppSCAN. The lesson is the ordinary one -
a guard aimed at a false-positive family has to be stated over the thing that distinguishes it, not
over a token that both families happen to contain.

## G41 (2026-12-10) - the vault share-price race, measured and REJECTED

The second mechanism found by reading, `shares = _amount * totalSupply() / total` with the total read
in the same transaction, was built as a predicate and measured on the same yardstick:

```
TOD_V15_SHARE_PRICE   gold 1 / 89   other 11 / 19155   lift 19.6   NEW 1   FP/NEW 11.0
```

FP/NEW of 11 is better than every rule this project has shipped (48-115). The lift is 19.6, below
`acc_v11.py:206`'s bar of 50, and the whole positive case is ONE function in ONE family
(`DYTokenERC20.depositTo`). **Rejected on the lift criterion, with the number recorded, rather than
tuned until it passed.** The shape is real - it is the ERC4626 inflation / first-depositor attack -
and if a corpus with more than one instance appears, this is the predicate to re-measure, not
re-invent.

## G42 (2026-12-10) - Reentrancy: two widenings measured, both REJECTED

Reentrancy carries the most DAppSCAN misses of any class (68 of 136). The triage says where:

```
shape                      L1 hits / annotations
low level call                      9 / 9      perfect
token or eth send                  44 / 73
external interface call             8 / 32     <- 24 misses in one shape
plain                               1 / 10
```

Reading them, the shape is an external call on a TYPED interface followed by a state write -
`require(newComptroller.isComptroller()); comptroller = newComptroller;` in `CToken._setComptroller`,
`CToken(cTokenBorrowed).borrowBalanceStored(borrower)` in `Comptroller.liquidateBorrowAllowed`. Two
things in `ree_v11` stop it: a fixed mutating-verb list, and `STATE_WRITE` which only recognises
member and index assignments because, as its own comment says, from one function body "a bare `x = `
is usually a local".

Both were widened and measured. Neither is kept.

**(a) Replace the guess about `x = ` with a fact.** The G34 interface hands a module the whole
cleaned source, so contract-level declarations can be collected and a bare assignment to a declared
state variable recognised as a storage write:

```
fires 56   NEW 0   TP on anchored 1   FP on unanchored 21   FP/NEW inf
```

**Zero** new functions. The misses are not missed for want of write detection.

**(b) Widen the verb list to any method on a typed receiver** - Slither's own definition of an
external call:

```
fires 746   NEW 2   TP on anchored 26   FP on unanchored 424   FP/NEW 212.0
```

212 false anchors per function gained, against 48-115 for everything shipped. Rejected.

So the 68 remaining DAppSCAN Reentrancy misses are not reachable by a text rule at a cost this
project accepts, and that is now a measured statement rather than an impression. What would reach
them is what Slither does: an interprocedural state-write analysis over the call graph, with the
benign cases separated by severity rather than by syntax. That is a different instrument, not a
tighter regex.

## G43 (2026-12-10) - L1 per SWC id, not per class: two zeros hidden inside class averages

Five CL10 classes merge several SWC ids. Measuring L1 per id instead of per class (v20, DAppSCAN):

```
class          SWC id      ann    L1   rate
DoSGas         SWC-128     101    78  0.772
DoSGas         SWC-126       7     2  0.286
DoSGas         SWC-134      13     0  0.000   <-
AccessControl  SWC-105      42    23  0.548
AccessControl  SWC-115       7     6  0.857
AccessControl  SWC-106       2     2  1.000
AccessControl  SWC-124       6     0  0.000   <-
Timestamp      SWC-116      68    56  0.824
Timestamp      SWC-120      19    15  0.789
```

DoSGas reads 0.656 while one of its three ids has never been caught once. Both zeros were chased.

### SWC-134, "Message call with hardcoded gas amount": a lint, priced and rejected

DAppSCAN's own marker says what it means by it:

```solidity
IWETH(WETH).withdraw(returnAmount);
// SWC-134-Message call with hardcoded gas amount: L281
msg.sender.transfer(returnAmount);
```

The hardcoded amount is the 2300-gas stipend of `.transfer`. The predicate is therefore exact, and
derived from the SWC text rather than from the misses: a **one-argument** `.transfer(` / `.send(` on
an address - `addr.transfer(amt)` takes one argument where `token.transfer(to, amt)` takes two, which
separates the two meanings of the name without any name list. Measured:

```
predicate                            TP        FP          lift   NEW   FP/NEW
1-arg .transfer / .send         17 / 124   195 / 19120     13.4    16     11.8
.call{gas: <literal>}            0 / 124     2 / 19120      0.0     0      inf
```

FP/NEW of 11.8 is better than every rule this project has shipped (48-115), and NEW 16 would move
DoSGas L1 from 0.656 to 0.784 - the largest single gain available anywhere. It is still rejected,
because of what it costs where DoSGas carries no annotation at all:

```
corpus              functions   fires   share
cve_sources             17429     684   0.039
cve_neg_sources         20038     684   0.034
salzano                 36539    1529   0.042
smartbugs-curated         968     104   0.107
```

The predicate fires on 3.4-10.7% of every Solidity corpus here, 684 of them on the 774-contract
examined-clean set whose any-anchor rate is the project's cleanest negative evidence (4815 of
24261). And those 684 are not demonstrably false: a `msg.sender.transfer(x)` in an examined-clean
contract IS a 2300-stipend call, so SWC-134 would flag it too. That is the point. **SWC-134 as
applied here is a lint, not a vulnerability class**: thousands of functions in DAppSCAN itself
qualify and are unannotated, which is exactly why the same predicate scores 195 FP on DAppSCAN. Its
13 annotations exist because seven audit teams chose to write them, not because those 13 functions
differ from the rest. Optimising this number is the NO-GO item "99% macro-F1 on weak labels", so the
zero stays and the price of removing it is recorded instead.

`.call{gas: <literal>}` - the shape SWC-134 is actually about in modern code - fires twice in all of
DAppSCAN and catches nothing. The shape is not there to be caught.

### SWC-124, "Write to Arbitrary Storage Location": six annotations, none of them one

The six SWC-124-only annotated functions, in three audit directories. The marked line in each:

```solidity
(address tokenIn, address tokenOut) = _extractTokens(params.path);   // UniswapV3.sol      memory
(address tokenOut, address tokenIn) = _extractTokens(params.path);   // UniswapV3.sol      memory
address[] memory currentPath = ...                                   // CreditManager.sol  memory
uint length = observations[pair].length-1;                           // Keep3rV1Oracle     a READ
_prices[index] = computeAmountOut(...)                               // Keep3rV1Oracle     memory
_notifyFor(account, balanceOf(msg.sender));                          // GovernanceMothership  a call
```

Not one is a write to a storage location. Four write **memory**, one is a read of an array length,
one is an internal call. And two of them - `Keep3rV1Oracle.quote` and `Keep3rV1Oracle.sample` - are
declared `view`, so they cannot write storage at all; the compiler forbids it. That part is provable
rather than judged.

So SWC-124's 0.000 is not a rule failure: there is nothing of that class in the corpus to find.
`HANDOFF.md` section 5 already says DAppSCAN's SWC-104/128/105 are badly mislabelled; **SWC-124 and
SWC-134 belong on that list**, the first because none of its six instances is an instance, the second
because its shape is universal.

### What this changes about reading the class table

DoSGas 0.656 should be read as SWC-128 0.772 with two small ids attached, one of which is a lint and
one of which has no true instances. AccessControl 0.567 should be read as SWC-105 0.548 / SWC-115
0.857 / SWC-106 1.000, with 6 annotations that cannot be met. Per-class L1 on DAppSCAN mixes
detectors of very different kinds, and the per-id table is the honest denominator from here on.

## G44 (2026-12-10) - the deep literature pass on G40, and a claim of mine it withdrew

G40 shipped with its grounding section headed "what grounds it, and what does NOT", because three
sources could not be fetched. They were fetched on a second pass. Two things came back: the pattern
has an industry name and a reporting history, and **one sentence I had written about it is not
supported and is withdrawn.**

### Route, because the first route failed and the second is the one to reuse

`WebFetch` returned `getaddrinfo ENOTFOUND` for consensys.github.io, dacian.me and solodit.xyz even
after those hosts were allowed, while `curl` from this container reached all three (404 / 200 / 429).
So the failure is in that tool's resolver, not the network policy. The route that worked, and the one
to use next time, is **`gh api -X GET search/issues`**: Code4rena publishes every contest's findings
as GitHub issues, so the whole public audit-finding corpus is queryable from here without any host
being allowed. arxiv.org worked directly.

### The pattern's industry name: "on-chain slippage calculation"

`gh api -X GET search/issues -f q='is:issue "on-chain slippage" org:code-423n4'` -> 35 hits;
`"onchain slippage"` -> 8. Across independent contests, reported Medium and High:

```
goodentry 2023-08  #308  3 High  "On-Chain Slippage Calculation can be Manipulated and deadline is
                                  hardcoded to block.timestamp"
tapioca   2023-07  #163  2 Med   primary issue, SELECTED FOR REPORT as M-89
tapioca   2023-07  #1219 2 Med   "Onchain slippage calculation is same as Zero slippage and doest
                                  not protect against frontrunning"              (dup of 163)
juicebox  2023-05  #7    3 High  primary issue, "...can be manipulated and lead to MEV / sandwich"
noya      2024-04  #406  2 Med   "On-chain slippage calculation can be manipulated"
noya      2024-04  #588  3 High  "Onchain calculation of `minAmountOut` ... slippage loss or DoS"
noya      2024-04  #266  2 Med   SATISFACTORY, "forced on-chain calculated slippaged amount"
dopex     2023-08  #2203 2 Med   "Calculating slippage from price oracle is not accurate"
```

goodentry #308 quotes code that is this rule's shape character for character:

```solidity
swapExactTokensForTokens(amount,
    getTargetAmountFromOracle(oracle, path[0], amount, path[1]) * 99 / 100, // allow 1% slippage
    path, address(this), block.timestamp);
```

Its recommendation - **"Pass the slippage and deadline as function params"** - is exactly the
discriminator the rule already uses, so the fix the industry prescribes is the rule's own exclusion.
tapioca M-89's walk-through is the mechanism: a searcher "bundle this transaction by first dumping
some ETH into tricrypto", then "add_liquidity would call calcWETHToLP to fetch the latest conversion
rate ... Since there is a frontrun swap" the rate is the one the attacker set.

Against the rule: many of these carry `unsatisfactory` or `downgraded by judge`, which is C4's bar
for the published report rather than a rejection of the bug; the one selected for a report is Medium.
Only code-423n4 was searched.

### A limitation, measured instead of guessed

Three of those findings reach the quote by a route `QUOTE` does not list: Curve's `calc_token_amount`
/ `calcWETHToLP` (tapioca M-89), an oracle wrapper `_priceOracle.getValue()` (noya #406), and an
internal `getTargetAmountFromOracle(...)` (goodentry #308). Each was added and measured on DAppSCAN:

```
QUOTE variant                            fires   new functions reached
as shipped                                   5                       -
+ calc_token_amount / calcWETHToLP           5                       0
+ .getValue / .getTargetAmount*              5                       0
+ internal get*FromOracle                    5                       0
```

All three change nothing here, so none is added. `getValue` especially is a generic name; it stays
out until a corpus shows a case, rather than going in on the strength of a finding in another
codebase. The oracle-wrapper and Curve-LP routes are a recorded blind spot of this rule.

### THE CORRECTION: "the bound limits nothing" is withdrawn

G40 and `tod_v15.py` said the slippage factor "is a percentage of a number the attacker picked, so it
limits nothing" and "a bound exists, and it is worthless". **No paper read says that, and the one
paper that studies the question says something weaker.** Zhou, Qin, Torres, Le, Gervais
(arXiv:2009.14021) show that the bound DOES bind the adversary:

```
"the adversary can only withdraw a limited amount of liquidity without triggering the slippage
 protection on victim's transaction"
"because the adversary must satisfy the victim's slippage limit"
"The optimal adversarial revenue, however, depends on the slippage protection setting."
```

and that sandwiches nevertheless succeed inside an ordinary bound: "VV purchases 100 ETH with
15,223.02 SAI without triggering a 0.5% slippage protection as a result of AA's front-running
transaction." Their zero-slippage proposal is a failure mode rather than a defence - the trade
reverts if front-run: "If the DEX is used securely (i.e. under a low or zero price slippage), trades
are likely to fail under high transaction volume".

So a slippage bound caps what the attacker can take; it does not prevent the attack. The precise
defect this rule finds is narrower than "the bound is worthless", and the paper states it in one
line - Figure 3: **"Transaction T_V specifies its slippage protection based on the AMM state of block
N."** The bound is a cap pinned to a state the victim can see. Deriving it from a quote read during
execution removes the pin: the cap becomes a percentage of whatever price the attacker set. The bound
still binds, to nothing the victim knows.

The rule, its measurements and its KEEP decision are unaffected - the predicate never depended on the
stronger claim. What changes is what the module says it is, and that mattered enough to correct in
all three files. For the record of what the class is: the attack is an INSERTION attack in Eskandari,
Moosavi, Clark (FC 2019, arXiv:1902.05164) - "the state of the contract is changed and she needs
Alice's original function to run on this modified state" - which Torres, Camino, State
(arXiv:2102.03347) note is "also sometimes called a sandwich attack", and which they measured at
"199,725 attacks, 1,580 attacker accounts, 526 bots, and over 18.41M USD profit" over 11M blocks.

---

## G45 (2026-12-10) - the benchmark acc_v12 asked for existed; its fetcher stopped at the proxy

AccessControl is the next target by G9's rule: weakest on BOTH external benchmarks (DAppSCAN 0.567,
Salzano 0.716) now that Reentrancy's two widenings are measured and rejected (G42). Per SWC id (G43)
the weak one is SWC-105, 42 annotations at 0.548.

### What the 20 non-SWC-124 AccessControl misses on DAppSCAN actually are

Read one at a time:

```
7   the ordinary ERC-20 body       transfer x4, burn, OUSD._executeTransfer, Pool.burnFrom
3   already guarded by a modifier  claimToken.mint onlyAdmin, Controller.withdraw (three
                                   modifiers), StakingController.approveDomainBid authorizedOwner
2   an inflow, not a withdrawal    a payable fallback buying tokens, receive() accumulating
4   not a state-moving function    a condition predicate, emitVotingBalances, an internal array
                                   cleanup, a liquidation gated on !isSafe(guy)
4   genuinely unprotected          LighthouseLib.to(_to, _data) {require(_to.call(_data));},
                                   ReferralFeeReceiver.updateReward, TokenDrop.initialize,
                                   BorrowerOperations.closeTrove
```

The seven ERC-20 bodies are missed because `ACC_V11_PRIV_FUNDS` deliberately excludes them:

```python
# exclude the ordinary ERC-20 body, where the mover is the caller's own balance, not the contract's
own_accounting = re.search(r'\b(?:_?balances|_balanceOf)\s*\[\s*(?:msg\.sender|_msgSender\(\))\s*\]\s*(?:=(?!=)|-=)', ...)
```

That exclusion is right, and DAppSCAN labels exactly those bodies SWC-105 "Unprotected Ether
Withdrawal". Removing it would fire on every ERC-20 token ever written. So most of this gap is the
project correctly refusing a label, which is the same conclusion G43 reached for SWC-134 - and it is
why the remaining work is on the four genuine cases, not on the number.

### The open question a previous session left, and the answer

`acc_v12.py`'s header rejects `ACC_V12_OPEN_INIT` - an initializer with no guard and no `initializer`
modifier, the proxy-takeover class - and says why:

> "An unprotected initializer is one of the best-attested bug classes there is ... its evidence is one
> dev case from one audit directory, 0 on DAppSCAN hold and 0 on Salzano ... Salzano is 0.4-era code
> with no proxies and no initializers at all, so its 0 there is expected rather than informative; the
> honest statement is that **this project's two benchmarks cannot currently test it. It stays as code
> for the first benchmark that can.**"

DeFiHackLabs pre-2025 is that benchmark - T1-EXPLOIT by `HANDOFF.md` section 6.7, 248 victims of real
thefts - and it is on disk. Its very first row is the Parity first hack, with `initWallet` among the
attacked entry points. Six victims have an initializer-named attacked entry point:

```
0xbec591de 2017-07 initWallet                  no source (Sourcify 404)
0xb8a5890d 2023-09 initialize, upgradeToAndCall no source
0x40c31236 2023-12 initialize                   source ok
0x56bcadff 2023-12 initialize                   no source
0x2c711224 2024-02 init                         source ok
0xfc7599cf 2024-04 initialize, upgradeToAndCall source ok
```

And the shipped predicate fired on **none** of them. Not because it is wrong: because for a
proxy-takeover exploit the victim address IS the proxy, so the fetched source is
`ERC1967Proxy.sol` / `BeaconProxy.sol` / `L1ChugSplashProxy.sol` and the `initialize` the attacker
called lives in the implementation at another address, which was never fetched.

### The corpus defect, measured

```
                                                            attacked entry points found as a function
dfhl_sources     (victim address only)                      103 of 144 = 0.715
dfhl_sources_px  (--follow-proxy)                            115 of 144 = 0.799
```

16 victims with source held NOT ONE attacked function; 8 of those only proxy and library code. **Any
recall measured on that corpus carried a ceiling of 0.715 for reasons that have nothing to do with
any rule**, and the ceiling was invisible because nothing checked it. `fetch_sources.py` now takes
`--follow-proxy`: the Sourcify V2 request also asks for `proxyResolution`, and each implementation it
names is fetched into `<victim dir>/impl_<address>/`. Over the 248 victims: 13 proxies followed, 31
implementations fetched, 1620 files added, 12 implementations not verified on Sourcify. The flag
writes a NEW directory and leaves the old corpus untouched, so earlier numbers still reproduce.

### What following one proxy revealed

`0x2c7112245f`, February 2024, is an ERC-1967 proxy. Its implementation `0xe58acb56...` contains the
function the attacker called:

```solidity
function init(IERC20 initToken, uint256 initPeriods, uint256 initInterval) public {
    token = initToken; periods = initPeriods; interval = initInterval; owner = _msgSender();
}
```

`public`, no `initializer` modifier, no guard, and it assigns `owner = _msgSender()`. Whoever calls
it first owns the contract, and someone did - this is a DeFiHackLabs entry, an actual theft, not an
audit annotation. `acc_v12._open_init` returns True on it and anchors it.

So the rule rejected for want of a benchmark now has a true positive on a real exploit, and the only
reason the project could not see it was its own fetcher. The rule stays OFF by default - the earlier
decision stands until a measurement replaces it - and is enabled for measurement by
`RULES_ACC_V12_OPEN_INIT=1`, added next to `KEEP` in `acc_v12.py`.

## G46 (2026-12-10) - the G33 blind spot in acc_v12 and ree_v12: real, and empty here

`acc_v12.ANY_W` and `ree_v12`'s state-write pattern are anchored with `^` under `re.M`, so a function
whose whole body is one physical line matches nothing - exactly the defect G33 fixed in INT_011. It
is demonstrable in one line: the LinearVesting initializer above fires as written and fires NOTHING
when the same body is put on one line.

Measured, over the four corpora, with G33's own `_split_statements` applied to the rule's input:

```
corpus              functions   one-line bodies   rules GAINED   rules LOST
cve_sources             17429               468              0            0
cve_neg_sources         20038               269              0            0
dappscan               159695              3650              0            0
salzano                  36539              1275              0            0
```

5662 one-line bodies and **not one fire changes**. The blind spot is real in principle and empty in
practice on these corpora, because a one-line body in minified token code is a getter or a one-line
setter, not an initializer or a `receive()` with several writes. Recorded, no change made: fixing a
defect that moves no number would only widen the surface of six shipped rules.

## G47 (2026-12-10) - dfhl_measure has no per-contract timeout, and the new corpus found that out

The proxy-following corpus hung `dfhl_measure` at victim 150 of 196: 28 minutes of CPU on one
contract, no output, no timeout. The module's own comment says why this can happen -

> "A stuck contract is invisible at a stride of 25, and ext_measure's signal.alarm cannot interrupt a
> regex running inside the C engine, so a pathological pattern hangs with no output and no timeout."

- and `ext_measure` solves it by running each contract in a pool child with a hard per-batch
deadline, which `dfhl_measure` did not do.

**CORRECTION (same day, after the fix was built): there was no hanging contract.** What was seen -
"150 of 196, then nothing for fifteen minutes at 90% CPU" - is what this script looks like when it is
simply slow: `PROGRESS_EVERY` was 50, so after the line at 150 the next line would have been at 200,
which never comes for a 196-victim corpus. The run was then killed by the harness's 30-minute cap on
a background command, which is also what ended the old-corpus pass at exactly the same 150. Checked
properly: the 20 victims from the stall point, with `PROGRESS_EVERY=1` and a 120-second per-victim
deadline, all complete, **no TIMEOUT fires**, 6 of 6 attacked functions anchored. The 28 minutes of
CPU is 150 victims at about 11 seconds each, not one victim at 28 minutes.

So of the two defects in this entry, one was real and one was my misreading:

  * **real** - the quadratic finding-to-span loop. The fix reproduces the old corpus number for
    number (107 located, 75 anchored, 23796 functions, 3901 with any anchor).
  * **real as a gap, and it did earn its place - just not where I said.** The full proxy-corpus run,
    once detached from the 30-minute cap with `setsid`, completed and printed exactly one line:
    `TIMEOUT after 180s: 0x62cf82fb0484af382714cd09296260edc1dc0c6c (1356 files)`. So a victim that
    exceeds three minutes does exist - a 1356-file bundle - and `--victim-timeout` is what let the
    run finish instead of dying. It is justified by that run, not by the symptom I built it for.
  * **wrong** - the claim that a pathological contract hung the script AT 150 OF 196. Withdrawn. That
    stall was a progress stride of 50 on a 196-item corpus (the next line would have come at 200)
    plus the harness's 30-minute cap, which is also what ended the old-corpus pass at the same 150.
    The slow victim is the 184th, not the 151st. Two different things, conflated in the first entry
    and then over-corrected in the first version of this correction: I wrote that the timeout "did
    not fire once", and on the completed run it fires once and is the reason there is a result.

### The number the corpus fix actually buys

```
corpus                  anchor on the attacked function   any-anchor pressure      note
dfhl_sources (old)              75 of 107 = 0.701          3901 of 23796 = 0.164
dfhl_sources_px (G45)           84 of 119 = 0.706          4344 of 26168 = 0.166   1 victim timed out
```

The denominator moves by exactly the +12 the file-level scan predicted (103 -> 115 attacked entry
points present as a function), and the numerator by +9. **So following proxies is a denominator
correction, not a recall improvement**: recall is 0.701 -> 0.706, and the rules do about as well on
the newly visible functions as on the rest. What it buys is that the 12 are now measurable at all -
one of them being the `LinearVesting.init` that G48 rests on.

## G48 (2026-12-10) - ACC_V12_OPEN_INIT, measured on the third benchmark and KEPT

### The A/B, exactly, without a full run

The rule's first condition is `INIT.search(decl)`, so on any victim whose bundle holds no
initializer-shaped function the off and on runs are identical by construction. That makes the whole
delta computable on the subset where it can fire - 11 victims of 196 - which matters because the full
measurement could not complete: the proxy corpus hangs one victim (G47) and a background run is
capped at 30 minutes.

```
corpus                               victims   fires   on an ATTACKED entry point
dfhl pre-2025, victim address only         6       8                            0
dfhl pre-2025, --follow-proxy             11      15                            1
```

The one is `LinearVesting.init` of the February 2024 victim. With the baseline anchor state of each
firing function taken from an OPEN_INIT-off analysis of those same bundles:

```
                                      NEW   FP on unanchored   FP/NEW
original predicate                      1                 14     14.0
+ G48 run-once exclusion                1                  3      3.0
(every rule this project has shipped)                        48-115
(TOD_V14_APPROVE_RACE)                                       30-36
```

### The exclusion, and why it is a mechanism rather than a fit

Reading the 14 non-attacked fires, 11 of them protect themselves without the `initializer` modifier:

```solidity
require(slot0.sqrtPriceX96 == 0, "AI");                                  // UniswapV3Pool x3
require(reserve.aTokenAddress == address(0), RL_RESERVE_ALREADY_INITIALIZED); // Aave x3
require(vaultVersion == 0 && owner == address(0), "");                   // Vault
require(!sls._initialized, "");                                          // SmartLoanViewFacet x2
function initialize(...) public notInitialized { ... }                   // BvaultsBank
function init(address to) external auth returns (uint256) { ... }        // yield-protocol
```

That IS `initializer`, written by hand, and it is the protection. So the predicate now abstains when
the body carries a run-once check. Four things had to be right, and two of them were wrong until the
case file caught them:

  1. The compared name must NOT be a parameter. A parameter being zero says nothing about whether the
     function has run before. `params_of` returns `(type, name)` PAIRS, so the first version compared
     a bare name against pairs, matched nothing, and read `require(_x == 0)` on a parameter as a
     run-once check.
  2. String literals are blanked first. `require(x == 0, "x")` otherwise contributes the identifier
     `x` from inside the revert message.
  3. `require(x == 0)` and `if (x != 0) revert` are the same guard written two ways, and the inverse
     of each is not a guard at all - `require(x != 0)` demands the value already BE set. So the
     accepted form depends on whether the branch reverts, which is two patterns, not one.
  4. A bare `auth` modifier is a guard. `acc_v11.GUARD_MOD` spells it `auth[A-Za-z]\w*`, which needs
     two more characters, so `external auth` reads as unguarded - see G49.

Neither bug changed any number on any corpus here, which is stated because it is luck, not design.

### In-sample and out-of-sample, separated

The exclusion was written after reading this corpus's own false positives, so its FP/NEW of 3.0 is
fitted. What is not fitted is how much it removes where it was not written:

```
corpus              functions   original   with G48   removed
cve_sources             17429          0          0         0
cve_neg_sources         20038          6          2         4
dappscan               159695        326        181       145
salzano                 36539         11          7         4
smartbugs-curated         968          2          2         0
dfhl_sources (old)      15808          8          3         5
```

145 of 326 on DAppSCAN and 4 of 6 on the examined-clean corpus, neither of which shaped it. The
distinction generalises even though the headline ratio does not.

### KEPT, and it now satisfies BOTH clauses

`acc_v11.py:206` keeps a rule that **scored TPs outside the dev split**, OR has near-zero fpr and
lift above 50 on dev. The rejection recorded in `acc_v12.py` rested on the lift clause (dev lift
36.0, below 50) and on the absence of any corpus that could test it.

First clause: DeFiHackLabs is that corpus, the TP is outside every dev split this project has used,
and it is an actual theft.

Second clause, from the DAppSCAN run with the rule on (v21), same ground truth as v20:

```
                      v20      v21        delta
AccessControl L1    0.567    0.583    34 -> 35 of 60
AccessControl L2    0.700    0.717    the anchor landed on a function that had none of any class
ALL L1              0.602    0.603
ACC_V12_OPEN_INIT      -     1 TP, 5 FP, fpr 0.0002, lift 75.7
```

Lift 75.7 at fpr 0.0002 clears the bar of 50. Not a like-for-like improvement on the recorded 36.0:
that figure was measured on the DAppSCAN dev half and this one on all 60 annotated AccessControl
functions, so the denominators differ. What is like-for-like is that the run-once exclusion removed
145 of 326 fires on this corpus while keeping the one true positive.

Cost on the benchmarks that cannot test it, from the same runs:

```
benchmark            ALL L1     per-class table    ACC_V12_OPEN_INIT
smartbugs-curated  0.958  =   identical to v20     no row: 0 fires
salzano            0.945  =   identical to v20     0 TP / 6 FP, fpr 0.0001
```

Neither moves by a single cell, and on Salzano the rule is 6 false anchors over 43587 negatives.

Against it, recorded rather than smoothed over: **1 TP in 1 family** on the corpus that can test it,
plus 1 on DAppSCAN; the FP/NEW figure is fitted; and Salzano, cve_v1 and SmartBugs-curated still
cannot test it - no attacked function of this shape exists in any of them, so their zeros say the
shape is absent, not that the rule is right. `RULES_ACC_V12_OPEN_INIT=0` takes it back out and
reproduces the pre-G48 behaviour. Cases: `acc_v12_openinit_cases.py`, 23/23.

## G49 (2026-12-10) - a bare `auth` modifier reads as unguarded, in every rule that asks

```python
GUARD_MOD = re.compile(r'\b(only[A-Z]\w*|auth[A-Za-z]\w*|restricted|requiresAuth|onlyRole|'
                       r'governanceOnly|isAuthorized|permissioned)\b')
```

`auth[A-Za-z]\w*` needs at least two characters after `auth`, so `authorized` and `authOnly` match
and a bare `auth` does not. dapphub's ds-auth - the modifier at the centre of the ATN attack in G34 -
spells it exactly `auth`, and `function init(address to) external auth` therefore reads as reachable
by anyone. `is_guarded` is shared by every acc rule and by ree_v11, so widening it changes six
shipped rules at once and needs its own A/B rather than a quiet edit. G48 handles it inside
`_open_init` only, and this entry records the general gap so the experiment can be done on purpose.


## G50 (2026-12-10) - the two open questions in `is_guarded`, measured and answered differently

`is_guarded` is shared by `acc_v11.fires` and by `acc_v12._recv_writes`, `_open_init`,
`_ecrecover_zero`, `_spend_no_allow` and `_named_constructor`. Two notes in the code asked for an
experiment on it and neither had been run.

### (a) G49: a bare `auth` modifier - APPLIED, with its effect measured at zero

```python
GUARD_MOD = re.compile(r'\b(only[A-Z]\w*|auth[A-Za-z]\w*|...)\b')   # before
```

`auth[A-Za-z]\w*` needs two characters after `auth`, so `authorized` matched and a bare `auth` did
not. dapphub's ds-auth spells it exactly `auth` - the modifier at the centre of the ATN attack in
G34 - so `function init(address to) external auth` read as reachable by anyone.

Widened to `auth(?:[A-Za-z]\w*)?` and measured over five corpora, 218k functions:

```
rule                        cve_src   cve_neg    dappscan     salzano   smartbugs
every ACC_V11_* and ACC_V12_* rule:  every TP and FP cell IDENTICAL, shipped vs +bare_auth
```

Not one cell moves. The gap is real in the pattern and empty in these corpora; the single case is in
the DeFiHackLabs proxy corpus. Applied, because it is strictly more correct and costs nothing
measurable, and because `_open_init` was otherwise carrying a private copy of the same knowledge -
which is now removed. The risk it buys is a parameter named `auth` reading as a guard; that occurs
in none of the 218k functions.

### (b) acc_v11:103: `default_public=True` for the rules that still pass False - REJECTED

The note says: *"The flag stays False by default so the rules measured before this was found keep
their behaviour until they are re-measured one at a time."* Three rules already pass True. The two
that do not are `ACC_V12_RECV_WRITES` and `ACC_V12_OPEN_INIT` (plus `acc_v11.fires`, whose kept rules
turn out not to depend on it at all). Measured, TP/FP:

```
rule                       corpus      False (shipped)   True        verdict
ACC_V12_RECV_WRITES        salzano          3 / 72       5 / 177     lift 17.7 -> 12.0
ACC_V12_RECV_WRITES        dappscan         1 / 33       1 / 38      +5 FP, no TP
ACC_V12_RECV_WRITES        cve_sources      0 / 33       0 / 101     +68 FP
ACC_V12_RECV_WRITES        cve_neg          0 / 16       0 / 36      +20 FP
ACC_V12_OPEN_INIT          dappscan         1 / 180      1 / 185     +5 FP, no TP
ACC_V12_OPEN_INIT          salzano          0 / 7        0 / 11      +4 FP
ACC_V11_* (all four KEEP)  every corpus     unchanged    unchanged   independent of the flag
```

`RECV_WRITES` is the only rule that gains anything: +2 TP on Salzano for +105 false anchors, which
takes its lift from 17.7 to 12.0 and its FP-per-TP from 24 to 35. The rule was kept in the first
place *because* it earned 21.1 lift on the benchmark it was not fitted to; this change spends that.
`OPEN_INIT` gains nothing anywhere and costs FPs on three corpora.

So the answer to the open question is: **leave the flag False for both.** The self-evidencing
argument behind `default_public=True` is sound - a compiled body with no visibility keyword must be
pre-0.5 - but it is an argument about which functions are REACHABLE, and reaching more 0.4-era
functions is worth it only for a rule whose mechanism is specific to that era. `ECRECOVER_ZERO` and
`NAMED_CONSTRUCTOR` are such rules, which is why they pass True and keep it. `RECV_WRITES` and
`OPEN_INIT` are not.
## G51 (2026-12-10) - `hasRole(role, someParameter)`: the evidence arrived and says don't

G30's `isOwner` fix left this recorded: *"`hasRole(` has the same shape (`hasRole(role,
someParameter)` guards nothing either) and is left alone for now, because no case in any corpus here
shows it; it is a candidate for the same treatment with evidence."* `GUARD_INLINE` still accepts a
bare `hasRole(`, so `require(hasRole(ADMIN_ROLE, account))` counts as a caller check even when
`account` is a parameter.

### The count fell 25 -> 15 -> 5 as my own pattern's defects came out

```
tightening                                               verdict changes, six corpora
hasRole(...) must reach msg.sender, no nesting allowed                             25
   + allow one level: hasRole(getRoleAdmin(role), _msgSender())                    15
   + allow a cast:    hasRole(ADMIN, address(msg.sender))                           5
   + blank string literals so a revert message cannot be a guard                    5
```

Each step removed cases that were my regex failing, not the corpus:

  * `hasRole(getRoleAdmin(role), _msgSender())` is OpenZeppelin's own `grantRole`/`revokeRole`. A
    pattern that cannot cross the inner parenthesis reads it as unguarded. 10 cases.
  * `require(hasRole(DEFAULT_ADMIN_ROLE, address(msg.sender)), "Caller is not a owner")` is a caller
    check with a redundant cast. A pattern that consumes `(msg.sender)` as a parenthesised group and
    then looks for `msg.sender` after it reads that as unguarded too. 10 more.
  * `require(hasRole(R, factory), "only msg.sender may call")` - the revert MESSAGE mentions the
    caller. The same string-literal trap as G48; blanked here.

That is the lesson worth keeping: **before believing a count of "cases the current rule gets wrong",
check that the replacement gets the easy cases right.** The first number was 5x the real one.

### The 5 that remain, all in DAppSCAN, all read

```
Meter.mintFromVault              require(hasRole(FACTORY_ROLE, factory), "IA")   factory is state
BasicKYC.setMyAttributes         hasRole(signer, ROLE_SIGNER)                    arguments swapped
Staking.addPresale               hasRole(FABRIC, sender)
AccessControlRegistry.initializeManager  hasRole(rootRole, manager)              manager is a param
```

Four distinct functions (the last appears in two files). The defect is real: none of these checks who
is calling.

### REJECTED, on what the change converts into

```
rule                      dappscan shipped   + hasRole tightened
ACC_V12_ECRECOVER_ZERO             0 / 23            0 / 24
every other ACC rule, all three benchmarks     IDENTICAL
```

**+1 false anchor, 0 true ones.** None of the four functions carries an AccessControl annotation, so
un-guarding them buys nothing and costs one FP. Salzano and SmartBugs-curated do not move at all.

This is the opposite outcome to the `isOwner` fix it was modelled on, and the difference is not the
mechanism - both are the same defect - but where the shape lands: `isOwner[param]` occurred on
annotated functions and `hasRole(role, param)` does not. The candidate is now closed with evidence
rather than left open for want of it. If a corpus appears where one of these four shapes is
annotated, the tightening to use is the cast-tolerant, string-blanked one above, not the first one.

## G52 (2026-12-11) - the labelling layer re-measured; human labels did not buy a better labeller

Full write-up: `RESULTS_label_layer_2026-12-11.md`. The four things in it that belong in this ledger:

1. **Tầng-1 work did not move tầng-2 precision.** v17 -> v22, OR precision moves in the third decimal
   at most on every class and corpus. TOD L1 rose 0.363 -> 0.415 and its OR precision stayed 0.024.
2. **A rule that is free at tầng 1 can cost precision at tầng 2.** AccessControl FAMILY-2 on Salzano
   fell 0.344 -> 0.324; all 4 new flags are false and all have `ACC_V12_VERIFY_REVERSED` as the new
   second family. fpr 0.0001 at the anchor level, and it manufactures agreement in the policy. The
   KEEP criterion only looks at the anchor level.
3. **The signature model's gate rewards abstention.** CVE-fitted IntegerOU "passes" where the
   DAppSCAN-fitted one "fails", and the flip is SmartBugs at 2/2 against 2/16. On Salzano the two
   have the same Wilson lower bound (0.392 / 0.393) and the DAppSCAN one emits 4.7x the labels.
   Support and lower bounds are now printed; the rule is not changed after the fact.
4. **cve_v1's gold is incomplete, and the confound test is what showed it.** The CVE model labels
   134 of 19618 unlabelled same-corpus functions; 11 of 12 read are genuine unchecked arithmetic in
   0.4 code. Excluding those functions instead of calling them negatives was correct, concretely.

One operational note, because it happened twice in this project and once more today: in
`cd X && V=... && cmd1 &` followed by `cmd2`, the `&` backgrounds the whole chain and `cmd2` runs in
a shell that never did the `cd` or set `V`. ext_measure.py's PROD_FLAGS comment records the same
trap for env flags.

## G53 (2026-12-11) - why label precision is low: measured, in five parts

Full write-up and the per-corpus table: `RESULTS_static_rules_2026-12-11.md`. What belongs here:

* **Lift is stable, precision follows the base rate.** IntegerOU lift 6.8x-12.7x on four corpora while
  precision ranges 0.066-0.326. P ~ lift x prevalence; prevalence on DAppSCAN is 0.03%-0.8%.
* **On DAppSCAN the labels are not the class mechanism.** Of 173 IntegerOU annotations, 109 sit in 0.8
  code with only checked arithmetic and 8 have no arithmetic at all: at most 56 (32%) can be overflow.
  CTU_002's 5 TPs: 0 have a caller-chosen callee (FPs: 36%). PRIV_FUNDS's TPs: 60% are guarded. For
  the three classes whose mechanism can be checked, the mechanism does not separate the gold, and for
  two of them it selects against it.
* **The rules also misfire for real**: sole-cause FP samples read SEM_INT 10/10, PRIV_FUNDS 7/8,
  CTU_002 7/8 false. Both statements hold at once.
* **Four mechanism gates were tried and rejected** - era for SEM_INT, unchecked-spot for SEM_INT,
  caller-chosen callee for CTU_002, unguarded for PRIV_FUNDS - each because it separates nothing or
  inverts.
* The lever is an evaluation set whose labels ARE the mechanism; without it every DAppSCAN precision
  number measures agreement with auditor categories.

## G54 (2026-12-11) - the vendor rule sets were cloned, read, and never run; now run

Write-up: `RESULTS_external_tools_2026-12-11.md`. Runners: `ext_tools/slither_lf.py`, `aderyn_lf.py`,
`mythril_lf.py`, `compare_lf.py`.

* Slither and Aderyn run on all three benchmarks they can compile; Mythril runs on SmartBugs; Wake
  (>= 0.6.2), 4naly3er (0.8.23 only) and semgrep-rules (no Solidity) cannot run on these corpora, each
  for a stated reason; Securify2 (>= 0.5.8) needs the proxy CA inside its Docker build.
* **Rules AND Slither's High-impact `reentrancy-eth`** raises Reentrancy precision 0.075 -> 0.162,
  0.037 -> 0.298, 0.206 -> 0.800 on DAppSCAN / Salzano / SmartBugs - the strongest replicated precision
  lever found. Recall falls hard on DAppSCAN; it is a confidence tier, not a filter.
* Agreement with Slither also raises UnusedReturn precision on all three. Timestamp is inconsistent.
* Two defects of mine fixed on the way: the pipeline's `solc` field is the parse fallback, not the
  file's compiler (now chosen from the pragma); and three of Slither's reentrancy checks were mapped to
  a class their own documentation says they are not.
* DAppSCAN compiles for 62% of files because the dataset ships a subset of each project - a ceiling on
  any compiler-based tool there, stated with every number.

## G55 (2026-12-11) - where precision is lost: the rules see structure, not context

The question asked was where the bottleneck is. Measured, in order.

**Reach is not it.** L1 is 0.945-0.999 wherever labels are the mechanism (Salzano, SmartBugs,
cve_v1). Precision is, and it was low before this session's work and after it (G52: v17 vs v22 moves
the third decimal).

**Hypothesis 6 of the precision series, REJECTED - ACC_V11_PRIV_FUNDS's false positives settle the
caller's own claim.** The shipped exclusion only knows `balances[msg.sender]` / `_balanceOf[msg.sender]`;
generalised to any caller-keyed ledger (`investedAmountOf[msg.sender]`, a `storage` alias of
`userInfo[pid][msg.sender]`, ...):

```
            FP removed   TP removed   precision
DAppSCAN        180          1       0.027 -> 0.033
Salzano          92          5       0.020 -> 0.018   worse
SmartBugs         4          0       0.050 -> 0.053
```

It explains 20% / 6% of the false positives and costs Salzano TPs. Not applied.
(`ext_tools/own_ledger_experiment.py`)

**Rule 3 applied to the best lever.** The 31 "false positives" of the Reentrancy tier (rules AND
Slither's `reentrancy-eth`) on DAppSCAN, read one by one, with the question that decides a re-entry -
is state written AFTER the first external call:

```
state written after a call to an admin-configured token (MasterChef lpToken, collateral)   9
the call cannot re-enter (tx.origin, .transfer, call{gas: 3000})                           4
a call, and no state write after it in the body                                            5
the call is in a callee (Slither is interprocedural)                                      11
plainly exploitable                                                                       ~0
```

So these are NOT missing labels: the auditor was right. Rules and Slither both see the CEI
**structure**; neither knows **who controls the called code**. That is the layer under the rule that
METHOD_CHARTER step 3 says to look for, and it is missing.

**A callee-trust model, measured (`ext_tools/callee_trust.py`).** Every function a Reentrancy rule
fires on, classed by the most dangerous call in its body:

```
             untrusted          configured         inert             none (no local call)
DAppSCAN     22/201  0.099      39/585  0.062      1/5    0.167      6/204  0.029
Salzano      22/309  0.066      47/947  0.047      1/98   0.010      2/493  0.004
SmartBugs     7/46   0.132      21/33   0.389      1/20   0.048      1/16   0.059
```

`none` and `inert` are near zero everywhere - that part replicates. untrusted vs configured does not
(SmartBugs inverts it, partly my classifier's misreads of 0.4 code), so it is not used. Dropping
`none` + `inert` from the OR labels:

```
              DAppSCAN          Salzano           SmartBugs
precision     0.075 -> 0.084    0.037 -> 0.053    0.206 -> 0.270
recall        0.60  -> 0.53     0.81  -> 0.79     0.97  -> 0.93
```

Replicated on three benchmarks, small. Stacked on the Slither tier it adds nothing, because that
tier already excludes those shapes.

**The bottleneck, stated.** Syntax-level rules detect the STRUCTURE of a vulnerability (a call before
a write; funds leaving; arithmetic) but precision needs CONTEXT the rules do not model: who controls
the callee, whether the function was meant to be restricted, whether the arithmetic is checked or
bounded. Six rule-level precision fixes have now been measured and rejected or found small; every
large, replicated gain has come from an INDEPENDENT analyser that carries some of that context
(Slither's IR dataflow, Mythril's symbolic execution). And there is a loop to break: the model that
could learn context is trained on labels the rules emit, and the rules' labels do not contain it.
The exit is to train on the high-precision tier - independent analysers agreeing - with
examined-clean contracts as negatives, not on OR labels.

## G56 (2026-12-11) - the consensus tier, measured for every class on three benchmarks

`ext_tools/consensus_tier.py`. A function gets class C in the tier when the project's rules fire C AND
at least k external analysers fire a detector declared IN ADVANCE for C (the `STRONG` table, built from
each tool's own documented mechanism and severity, not from results). Only functions every tool in the
set analysed are counted. P / Wilson-95 lcb / R / n:

```
                 rules (OR)              rules AND >=1 tool        rules AND >=2 tools
DAppSCAN (Slither only; 15542 fns)
  Reentrancy     P.075 R.60 n677         P.107 lcb.08 R.38 n299    -
  UnusedReturn   P.072 R.74 n583         P.131 lcb.09 R.49 n214    -   (status detectors, G57)
  AccessControl  P.034 R.62 n711         P.041 lcb.01 R.05 n49     -
Salzano (Slither + Aderyn; 32306 fns)
  Timestamp      P.441 R.97 n1373        P.561 lcb.53 R.89 n996    -
  Reentrancy     P.042 R.74 n1018        P.047 R.52 n636           P.056 lcb.04 R.36 n374
  UnusedReturn   P.120 R.89 n609         P.135 R.85 n520           P.138 lcb.11 R.78 n464
SmartBugs (Slither + Aderyn; 808 fns)
  Reentrancy     P.177 R.96 n124         P.489 R.96 n45            P.680 lcb.48 R.74 n25
  UnusedReturn   P.884 R1.0 n69          P.923 lcb.83 R.98 n65     P.917 lcb.82 R.90 n60
```

IntegerOU and TOD have no static-tool detector at all (Slither has none for pre-0.8 overflow or for
TOD; Aderyn `unsafe-casting` is a 0.8 cast lint, 0.048 on Salzano). Those two classes need Mythril
(SWC-101 / SWC-114); its runs on SmartBugs and a seeded Salzano sample are in progress.

Measured against benchmark GOLD this tier does not approach 0.98 anywhere except SmartBugs
UnusedReturn (0.92). G57 shows that, at least for UnusedReturn, the gold is the limit, not the tier.

## G57 (2026-12-11) - UnusedReturn: the DAppSCAN "FPs" of the status tier are real unchecked returns

Charter rule: an FP is not an FP until read. Read every DAppSCAN function in the tier "rules AND
Slither unchecked-transfer / unchecked-lowlevel / unchecked-send" whose gold lacks UnusedReturn - 186
functions, each at the flagged call line.

- ~184 / 186 are a statement-level ERC20 `transfer`/`transferFrom` (or a low-level `.call`) whose
  success value is discarded. That IS UnusedReturn by this project's own definition
  (PLAN_DATASET: DAppSCAN SWC-104 "thuc chat la ERC20 transfer bo qua gia tri tra ve" -> UnusedReturn;
  SWC-104: "the return value of a message call is not checked"). Auditors annotated it only where they
  judged the token could return false; the mechanism is present in all of them.
- 2 doubtful: StandardBounties.contribute (the unchecked call is an ERC721 transferFrom, which returns
  nothing) and HermezAuctionProtocol._permit (call line not resolved).

Mechanism precision of the tier on DAppSCAN: (28 gold + ~184 read) / 214 = **0.99, Wilson lcb ~0.97**.
Read by the assistant, at the call line, against the written definition - not a human audit.

The same read of the OTHER Slither branch, `unused-return` alone (12 gold TP / 101 other): ~47 discard
a status (`approve`'s bool, Compound/LendFMe error codes from `mint`/`exitMarket`/`supply`), ~54
discard an AMOUNT (`swapExactTokensForTokens` amounts, `withdraw` amounts, `queueTransaction`'s hash,
`createPair`) - not the mechanism. Slither itself documents unused-return as "any return value" and
the unchecked-* checks as the success status. So the STRONG table now maps only the status checks.
Confirmation on the two benchmarks NOT read: that branch scored 0 TP on Salzano (46 FP) and had no
rows on SmartBugs - dropping it costs nothing there.

Consequence for labels: for UnusedReturn, the low gold precision on DAppSCAN (0.13) is a GOLD
INCOMPLETENESS effect (auditors report impact, the class is a mechanism), and the status tier is a
~0.99-precise label source by mechanism. This is the first class where a 98+ label tier is
supported by reading; it is not a claim about any other class.

### G57 correction (same day) - mechanism precision is not label precision

The project's labels are "co loi" (vulnerable), with the mechanism as a NECESSARY filter, and it
uses `neg_verified` hard negatives defined as "co co che nhung an toan" (PLAN_DATASET 190-200).
G55 applied exactly that to Reentrancy (a trusted callee is not a bug). G57 then counted every
discarded `transfer` bool as positive, including a project's own token that always reverts - the
opposite standard. So 0.99 is the tier's MECHANISM precision; its precision as a "vulnerable" label
is not established by G57. The context that decides it is the same as G55's: can the caller choose
the token (then it may return false without reverting), or is it fixed? Measured next (G58).

## G58 (2026-12-11) - DAppSCAN gold for a class exists only in audits that report the class

Two tests on the UnusedReturn status tier (`ext_tools/token_trust.py`, `ext_tools/scoped_dappscan.py`):

1. Token trust (the G55 context test applied to unchecked returns) does NOT separate gold:
   DAppSCAN arbitrary-token 3/29 (0.10) vs configured-token 21/150 (0.14). On Salzano and SmartBugs
   the UnusedReturn gold is low-level `.call`/`.send` ONLY: ERC20 transfers score 0/379 and 0/3 whoever
   chooses the token; the low-level group scores 173/215 (0.805) and 40/49 (0.816). Three benchmarks,
   three definitions of the class.
2. The audit decides DAppSCAN gold: tier rows in audits that annotated SWC-104 anywhere: 28/47 (0.596);
   in the 73 audits that never annotated it: 0/167. 90% of the DAppSCAN "FPs" sit where the gold has
   no information about the class.

Rule fixed before looking at other classes: on DAppSCAN, a function counts for class C only if its
audit has a gold C on ANOTHER function (leave-one-out). Result, rules OR (all -> scoped):
IntegerOU .062->.135, AccessControl .034->.135, Reentrancy .075->.096, UnusedReturn .072->.248,
Timestamp .039->.320, DoSGas .069->.175, TOD .034->.071, DoS .011->.125. Rules AND Slither, scoped:
UnusedReturn .548 (lift 25), Reentrancy .155, DoSGas .207, Timestamp .323.

What this changes: every DAppSCAN precision reported before G58 understates the detectors by 1.3-8x,
because the denominator included audits that never looked for the class. What it does not change:
inside scope, no class is near 0.98 against gold; remaining in-scope non-gold rows include instances
an auditor reported once as representative (partial annotation), which needs reading per class.

### G58 addendum - closing the G57 question

Within the audits that report SWC-104 (leave-one-out scope), the status tier's gold rate by token
trust: configured token 18/27 (0.67), arbitrary token 2/4, unresolved 3/10. Auditors who look for the
class annotate unchecked transfers on FIXED tokens at least as often as on caller-chosen ones; trust
is not what they decide on. So for UnusedReturn as this project defines it (ERC20 status + low-level,
PLAN_DATASET 119/125), the mechanism IS the label in auditor practice, and the in-scope non-gold rows
are the same pattern in other functions of the same audit (an instance reported as representative).
G57's ~0.99 (read) therefore stands as this class's label precision under the project's definition -
with two qualifiers kept: the read was the assistant's, and Salzano/SmartBugs define the class as
low-level only, so on them the tier is measured against a narrower class (0.805 / 0.816 low-level).

## G59 (2026-12-11) - on the mechanism-faithful benchmark the static tools are blind to both main classes

Slither 0.11.6 run on cve_v1 (1427 files, 1305 analysed, 116 with no matching solc, 6 failures).
cve_v1 gold: IntegerOU 562, AccessControl 133 functions analysed. Every Slither detector that fires on
a gold function: AccessControl - naming-convention 111, deprecated-standards 64, external-function 7,
tautology 5, missing-zero-check 3 (all lint); IntegerOU - deprecated-standards 29,
reentrancy-unlimited-gas 28, naming-convention 21 (all unrelated). Its AccessControl detectors
(arbitrary-send-eth 41, arbitrary-send-erc20 22, suicidal 1) fire only on non-gold functions: the tier
"rules AND Slither" is 0/64 on cve_v1.

Slither has no detector for an unprotected owner/mint setter (protected-vars needs developer
annotations) and none for pre-0.8 overflow. So for the two classes that make up 94% of cve_v1, the
project's own rules are the ONLY static detector (L1 1.00 / 0.89) and no consensus tier can be built
from Slither or Aderyn. The independent check for them has to be Mythril (SWC-101, SWC-105/106).

## G60 (2026-12-11) - Mythril on SmartBugs, final (139/143 analysed)

Rules AND Mythril (828 fns): IntegerOU P0.652 lcb0.45 R0.75 (n23) - the interim 0.833 on 60 files did
not hold on the full set. Reentrancy 0.318, UnusedReturn 0.889, AccessControl 0.263.
All four tools (614 fns every tool analysed), rules AND >=2 tools: Reentrancy P0.800 lcb0.58 R0.73
(n20), UnusedReturn 0.931 lcb0.84 R0.93 (n58), AccessControl 0.600 (n5); IntegerOU >=1 tool 0.750
lcb0.53 R0.75 (n20; Mythril is its only tool). Replication of the IntegerOU tier awaits the Salzano
and cve_v1 Mythril samples.

## G61 (2026-12-11) - the IntegerOU Mythril tier does NOT replicate on Salzano

Seeded Salzano sample (150 files; Mythril ok 111, solc failure 20, timeout 19). Rules AND Mythril
SWC-101: IntegerOU P0.364 lcb0.15 R0.05 (n11), against SmartBugs 0.652 R0.75. Not a run failure:
62 of the 81 gold IntegerOU functions sit in files Mythril analysed successfully and reported no
SWC-101 anywhere; 13 in files with a 101 elsewhere; 6 in failed files. Under the budget used
(--execution-timeout 90, --max-depth 22) bounded symbolic execution does not reach most of these
overflows, so Mythril cannot serve as the independent confirmer for IntegerOU labels. SmartBugs'
0.65 came from small single-purpose contracts it can explore.
Same sample, all four tools: Timestamp rules AND >=1 tool P0.594 R0.93 (replicates the full-Salzano
0.561); UnusedReturn and Reentrancy tiers have 4-6 positives in the sample - not informative.

## G62 (2026-12-11) - Mythril IntegerOU tier on cve_v1: precision partly replicates, recall does not

Seeded cve_v1 sample (75 vulnerable + 75 negative files; Mythril ok 123, no solc 15, timeout 12).
Rules AND Mythril SWC-101, IntegerOU: P0.704 lcb0.52 R0.31 (n27). Of 66 gold IntegerOU functions,
39 sit in files Mythril analysed and found no SWC-101; 7 of 53 analysed negative files get a 101.
Read all 8 non-gold tier rows: ~2 look like real overflows the negative set missed (POWHClone.sell
`payouts[msg.sender] -= payoutDiff` on int256 - the PoWH-clone underflow; TokenCoinExchanger.getToken
raw add on a balance), ~5 benign (constructor parameters, the ERC20-template previousBalances sum
with its assert, `now + 30 days`, owner/crowdfund-only mint and addTokens). Read precision ~0.8.

Across three benchmarks the IntegerOU Mythril tier: P 0.652 / 0.364 / 0.704, R 0.75 / 0.05 / 0.31.
Not a 98 tier and not a reliable confirmer. IntegerOU (most of cve_v1 and Salzano) remains the class
with no independent static confirmation; the candidates left are a dynamic PoC (the p5 entry another
session added to consensus_tier.py - unmeasured here) or human reading.

## G63 (2026-12-11) - learning from the tools: two rule bugs and one pipeline bug, found by reading what only they caught

Method (charter rule 8: take the tools' vocabulary, not their thresholds). `ext_tools/recall_gap.py`
lists gold functions where an external tool's declared detector fires and the project's rules do not.
The gap is small (DAppSCAN: Reentrancy 8, UnusedReturn 4, DoSGas 2, Timestamp 2, DoS 1, CallToUnknown 1;
Salzano / SmartBugs 0-2 per class) - the rules already cover almost everything the tools see. Every
DAppSCAN case was read.

1. Reentrancy, cast receivers (ree_v11, flag RULES_REE_CAST, default OFF). MUT_CALL needs an identifier
   right before `.method(`, so `IERC20(token).safeTransferFrom(` - the commonest call form in DeFi - never
   matched (LiquidityStaking.deposit, LPGauge.deposit). Slither treats any contract-typed expression as a
   call receiver. A/B at OR level (`ext_tools/ab_rule.py`): DAppSCAN +2 TP / +15 FP, Salzano 0/0,
   SmartBugs 0/0, cve 0/+2; new-hit lift ~20 = CEI_TOKEN's own. Both TPs are in the dev split and were
   read, so no out-of-sample TP: by the KEEP criterion it stays off until one appears.
2. Reentrancy, stale-read gate - REJECTED, code removed. Slither reports only a state variable read
   before the call and written after it. The text version left precision unchanged (DAppSCAN .093->.101,
   Salzano .007->.008) and lost 7 TP whose read is in an internal callee. 6 of the 8 Reentrancy golds only
   Slither caught are interprocedural as well (write via _burn / handlePayment / syncReserveBalance, call
   via _claimSTACK). The text layer cannot reach these; the pipeline's own CFG/DFG would have to.
3. UnusedReturn - the cause was BELOW the rule. ret_v12 fired on CurveAMO.giveCollatBack,
   InvestorAMO_V2.giveCollatBack and OVM_L1ERC20Gateway._handleInitiateDeposit when run on the body,
   yet the measured rows had no UnusedReturn. The analyzer emitted the finding with line 0:
   `statements()` set a statement's line on the first character after the delimiter (the newline), so a
   statement preceded by a blank or blanked-comment line was reported on that blank line, and FIX_V3 in
   anchor_slicing_integration drops an anchor on a blank line as "on a comment". acc_v12's ANY_W
   (`^\s*` under MULTILINE swallows blank lines) has the same defect. Findings lost to line 0 in v22:
   RET_V12_NAMED 345/1075 (32%) DAppSCAN, 267/863 (31%) Salzano, 79/84 (94%) SmartBugs (its
   `// <yes> <report>` line sits above every bug); ACC_V12_OPEN_INIT 4/10, ACC_V12_RECV_WRITES 13/76.
   Fixed at the source (ret_v12.statements: line of the first non-blank character) and once for every
   module in the `_detect_v11` hook (advance a reported blank line to the next non-blank line of the same
   body). Verified on CurveAMO: 13 RET_V12_NAMED findings, 0 on a blank line. Function-level effect,
   simulated exactly from the v22 caches (`ext_tools/sim_line0.py`): UnusedReturn recall DAppSCAN
   0.679 -> 0.780 (+11 TP, +86 FP, P .071 -> .075); Salzano 0.947 unchanged (+71 FP, P .348 -> .325 -
   Salzano's UnusedReturn is low-level only, G58); SmartBugs 1.000 unchanged (+1 FP). AccessControl +0 TP,
   +4/+1/+1 FP. Kept: RET_V12_NAMED's KEEP decision was measured on function bodies, i.e. assuming these
   anchors exist; the pipeline was silently discarding a third of them.
   Not fixed, recorded: TOD_DEFI_* (tod_t6) line-0 findings (23/226 DAppSCAN) come from mapping file-level
   hits to functions BY NAME - a same-named function in another contract of a flattened file receives a
   copy whose line falls outside it. Dropping those is correct.
4. Read, not yet acted on: RocketMinipool fallback(bytes calldata _input) delegatecall(_input) (caller-
   supplied data - CallToUnknown by the project's definition) is missed; AvalaunchSale
   `require(token.balanceOf(address(this)) == 0)` is Slither's incorrect-equality (strict balance
   equality = griefable DoS), a shape no project rule has.

## G64 (2026-12-11) - two shapes read from the tool-only golds: one rejected, one a definition mismatch

1. DoS by strict equality on the contract's own balance (`dos_v13.py`, Slither incorrect-equality
   vocabulary, balance case only; 8/8 cases). A/B at OR level: DAppSCAN +1 TP / +18 FP (the TP is
   AvalaunchSale.depositTokens, the case that suggested it), Salzano 0 / +58, SmartBugs 0 / +1,
   cve 0 / +12. No out-of-sample TP, lift ~41 < 50: NOT KEPT (KEEP empty, not wired into the analyzer).
   Recorded because several "FPs" are the real griefing shape the gold does not carry, e.g. the
   MasterChef `migrate` check `require(bal == newLpToken.balanceOf(address(this)))`, which anyone can
   break for good by sending the contract new-LP dust first.
2. CallToUnknown, RocketMinipool `fallback(bytes calldata _input) { delegateContract.delegatecall(_input) }`:
   a standard proxy forwarding the caller's calldata to a CONFIGURED implementation. The project's
   definition needs a caller-chosen target or caller-built call data for an arbitrary target; a rule that
   fires on every proxy fallback would flag all of them. Definition mismatch with the annotation - no rule.

## G65 (2026-12-11) - the Reentrancy bottleneck, accounted for: it is the annotation, not the call graph

Question asked: is the recall/precision bottleneck interprocedural (G63: 6 of 8 tool-only golds)?
Measured three ways on all four benchmarks, then every DAppSCAN miss classified and a sample read.

1. Naive inlining (`ext_tools/inline_ab.py`: callee bodies spliced in at call sites, depth 2, existing
   rules re-run): ree_v11 +2 TP / +205 FP on DAppSCAN, 0 TP / +209 / +17 / +54 on Salzano / SmartBugs /
   cve; ree_v12 0 TP everywhere. WHY it fails, read on 40 FPs: most callers are thin wrappers
   (Compound mintInternal -> mintFresh, repayBorrowBehalfInternal -> repayBorrowFresh) whose callee holds
   BOTH the call and the write; inlining copies the callee's evidence onto every wrapper. It counts the
   same pattern twice and adds no information.
2. Boundary-crossing only (`ext_tools/boundary_ab.py`: the window must open in one function and close
   in the other - callee calls, caller writes after the call site; or caller calls, then a callee
   writes): DAppSCAN 2 TP / 82 FP, and both TPs are nonReentrant-guarded functions; on unguarded
   functions 0 TP on all four benchmarks (57 / 57 / 5 / 17 FP). The FPs read are the G55 context again:
   MasterChef set/updatePool minting the farm's own reward token, Liquity openTrove minting LUSD.
3. Where the 68 missed DAppSCAN Reentrancy golds (of 136) actually are:
     27  no external call anywhere in the function text (setAllowance, liquidateBorrowAllowed,
         _setComptroller ...): annotation placed on a callback target / neighbour, not the mechanism
     ~25 external call present but every state write is BEFORE it - checks-effects-interactions is
         followed (BaseRewards.getReward and TokenDrop.claim zero the reward, then transfer; WETHGateway,
         yToken.withdrawETH have no write after the call). Auditors annotate "external token call" as
         potential reentrancy; the project's definition is "call, then a state write"
      8  nonReentrant-guarded (ve.withdraw, LPGauge.deposit ...)
      3  call then a state write the rule did not see: LiquidityStaking.deposit (cast receiver -> the
         G63 RULES_REE_CAST fix), yWETH.withdrawETH (only a local written), TokensRelayer (local)
      1  the pattern is in a MODIFIER (refundsAttachedEth: `_;` then msg.sender.transfer)
      1  view function (read-only reentrancy surface)
      ~3 other (Gearbox adapters' balance-delta around executeOrder; Pod.depositTo mints shares and
         only then pulls tokens)
   So at most ~5 of the 68 (7%) are the project's mechanism with a rule-visible fix; ~60 are annotations
   of something else. Gold recall on DAppSCAN Reentrancy is capped near 0.55 by the definition, and no
   rule change - text or interprocedural - can move it far without labelling CEI-compliant code as
   reentrant, which the definition forbids.

Why this matters for "improve the rules": a rule change raises a measured number for one of three
reasons - (a) it reaches the mechanism where the rule was blind (G63 anchor lines: real, +0.10 recall),
(b) it matches the annotator's broader notion (would raise DAppSCAN recall but labels CEI-compliant
code - against the definition), or (c) it fires more and the gold happens to be there. Only (a) is
kept. For Reentrancy the (a)-reachable remainder is ~5 functions; the real precision lever is callee
trust (G55), not structure.

## G66 (2026-12-11) - UnusedReturn and Timestamp misses accounted; the modifier gap measured

UnusedReturn, DAppSCAN (109 gold, 35 missed by the v22 rows):
  11  ret_v12 fires on the body - recovered by the G63 anchor-line fix
  16  no transfer / approve / low-level call in the annotated function: the annotation sits on a math
      helper (ECOPToken.pwr), a view (balanceOfy3CRVinWant), a token's OWN transfer/_transfer definition,
      or names a different mechanism - ChainlinkPriceFeed getPrice/_getLatestRoundData is "latestRoundData
      not validated for staleness", a data-validation finding, not a discarded success flag
   5  the return value IS checked or assigned (HyksosCyberkongz payErc20/depositErc20, Transfers.safeTransfer)
   3  other
  After G63 nothing rule-reachable is left in this class's DAppSCAN misses.

Timestamp, DAppSCAN (87 gold, 16 missed): 10 assign / do arithmetic with block.timestamp only (outside
the project's definition: block value in a condition, hash, % or blockhash); 3 have no block value at
all; 2 are MODIFIERS with `require(now ...)` (Crowdfund duringCrowdfund / onlyAfterCrowdfund); 1 via a
callee.

The modifier gap, all classes: gold on a modifier row and missed - DAppSCAN 8 (Timestamp 3, IntegerOU 4,
Reentrancy 1), Salzano 5, SmartBugs 0, cve 0. A Timestamp pass over modifiers with the project's own
definition: DAppSCAN +2 TP / +12 FP (P .143 vs .055 on functions), Salzano 0 TP / +32 FP (vs .391 on
functions). Does not replicate on the second benchmark: NOT KEPT. (Salzano is numbers-only, so why its
32 are all off-gold cannot be read.)

Across G65-G66 the pattern is the same for Reentrancy, UnusedReturn and Timestamp on DAppSCAN: after the
G63 fix, the remaining misses are annotations of a broader or different notion than the class's written
mechanism, plus a handful of structural gaps (cast receivers, modifiers) that are either small or do not
replicate. The measured recall there is capped by what the annotators meant, not by what the rules see.

## G67 (2026-12-11) - context: who chooses the callee. A Reentrancy label tier from the project's own rules

Question: G55's callee-trust split (untrusted / configured) did not replicate. Why, and is context the
lever? `ext_tools/provenance.py` classifies the code a call runs, fixed before measuring:
USER (msg.sender, a parameter, a local derived from one, a state variable some UNGUARDED function writes,
a collection element indexed by msg.sender / a parameter and written by an unguarded function, a hook-
capable ERC721/1155/777 transfer to a USER recipient), ADMIN (constant/immutable, a state variable written
only in constructor/initializer/guarded/internal code, a getter/registry result), INERT (one-argument ETH
.transfer/.send, 2300 gas), NONE (no external call). A function takes its most dangerous call.

1. G55's failure was below the measurement: the 0.4 syntax `x.call.value(v)()` was parsed with `value`
   as the method and `msg` as the receiver, so SmartBugs' textbook reentrancies landed in "configured".
   With that fixed, Reentrancy-rule firings by provenance (gold rate):
                 USER          ADMIN         INERT     NONE
     DAppSCAN    37/365 .101   22/433 .051   0/19      9/246 .037
     Salzano     62/519 .119   9/592  .015   0/300     1/508 .002
     SmartBugs   29/87  .333   0/17   .000   0/26      1/15  .067
   USER > ADMIN on all three; INERT is 0 TP in 345 firings everywhere. WHY: an attacker can only re-enter
   through code they choose; an admin-set callee is a trust assumption, and 2300 gas cannot re-enter and
   write state.
2. The project's own definition of the class (PLAN_DATASET: "`.call` co kem gia tri, theo sau la lenh
   ghi state") as two further context gates on the same firings:
                              DAppSCAN            Salzano               SmartBugs
     OR (today)               P.064 R.50 n1063    P.038 R.82 n1919      P.207 R.97 n145
     + callee USER            P.101 R.27          P.119 R.70            P.333 R.94
     + value-carrying .call   P.116 R.04 n43      P.390 R.60 n136       P.452 R.90 n62
     + state write after it   P.500 R.01 n4       P.649 lcb.52 R.42 n57 P.800 lcb.64 R.90 n35
   Read on DAppSCAN (the only readable one): the value-call FPs without a later write are ETH-send helpers
   (_safeTransferETH, _sendETHOrWETH, _withdrawEth) and executors (Timelock.executeTransaction, execute,
   _call) - the second half of the mechanism is absent. Salzano TPs lost to the write gate, counted only:
   5 write state only BEFORE the call (CEI-compliant in the text), 11 write no state in the function or
   in a callee after the call.
   The last tier, built only from the project's rules plus context, matches the all-tools consensus on
   SmartBugs (rules AND >=2 tools: P.800 R.73) at higher recall, and beats rules AND Slither reentrancy-eth
   on Salzano (P.298 R.44 -> P.649 R.42).
3. Not reached by this: DAppSCAN's Reentrancy is token-callback reentrancy (USER token/other .099; ADMIN
   token calls carry the ERC777 tokensToSend/tokensReceived hook - the Lendf.me / imBTC mechanism - whose
   presence depends on which token is deployed, not on the text).

Use: a LABEL tier (which firings become training positives), not an anchor filter - anchors stay OR so
the model still sees every candidate. Not yet wired into label emission (product decision).

## G68 (2026-12-11) - AccessControl context 1, "inconsistent guarding": REJECTED, and why

`ext_tools/acc_context.py`: an unguarded public function that is the ONLY unguarded writer of a state
variable whose every other writer is guarded or the constructor (the developers' own policy marks it
privileged). Two definition bugs found and fixed by reading before the final number: v1 counted a
variable as privileged if ANY writer was guarded - transfer() flagged because mint() is onlyOwner, but
that guard protects the ACTION, not the variable; and 0.4 constructors (function named like the
contract, `function Ownable()`) were treated as unguarded public writers - they became FPs AND broke the
"every other writer guarded" test, so IDXM.setOwner was missed. Final: alone P .020 / .006 / .182 / .045
(DAppSCAN / Salzano / SmartBugs / cve), recall .02-.10. Reading cve's AccessControl gold says why: it is
mostly transferFrom without an allowance check and transferProxy signature bugs - spending someone
else's funds, not a privileged setter. The context is real but it is not this class's mechanism here.
The 0.4-constructor fix is kept in provenance.FileCtx (it also feeds G67).

## G69 (2026-12-11) - AccessControl context 2: ACC_V11_PRIV_FUNDS measures the annotators' notion, not the class

Per-rule precision showed ACC_V11_PRIV_FUNDS is most of the class's FPs: cve 0/574 (533 as the only
AccessControl firing), DAppSCAN 25/917, Salzano 31/1514. It fires on any reachable function that moves the
contract's holdings out - guarded or not, to anyone. The class definition is "pay an outsider from a
function WITHOUT an access check". Gates measured on its firings (`ext_tools/acc_funds_context.py`):
unguarded, recipient USER-chosen, no debit of the caller's own ledger slot. Precision did not rise
(DAppSCAN .027 -> .019 -> .017 -> .018; Salzano .020 -> .025 -> .025 -> .023) - unguarded made DAppSCAN
WORSE. Reading the 25 DAppSCAN TPs says why: 15 are guarded - `reclaimBNB() external onlyOwner`,
`AniaLottery.withdraw() public payable onlyOwner`, LeadStake.adminWithdraw, CoinMama.withdraw onlyOwner,
Mooniswap.rescueFunds - all annotated "SWC-105 Unprotected Ether Withdrawal". By SWC-105 these are
protected; what the auditors record is centralization risk ("the owner can drain the contract"), close
to the opposite of a missing check.

So PRIV_FUNDS raises DAppSCAN/Salzano recall for reason (b) of G66 - it matches the annotators' broader
notion - and on the mechanism-faithful benchmark it contributes 0/574. Removing it from the AccessControl
LABEL (anchors unchanged):
                 precision        recall
  cve            .140 -> .409     .90 -> .90   (no TP lost)
  SmartBugs      .149 -> .341     .86 -> .67
  Salzano        .031 -> .063     .72 -> .36
  DAppSCAN       .031 -> .045     .58 -> .17
Proposed (not wired - a product decision, like G67): AccessControl labels without PRIV_FUNDS; guarded
fund movement emitted, if wanted, as its own "centralization" notion rather than AccessControl.

## G70 (2026-12-11) - wired into label emission: Reentrancy context gate SHIPPED, AccessControl vote change REVERTED

label_emit.py (the user approved wiring G67/G69). `ctx_provenance.py` now lives in rules_v11 (moved from
ext_tools, which keeps a re-export) so the measurements and the emitter share one definition. New:
`label_one(fired, func_text, file_ctx)`, `--src-root` (the classes that need context emit nothing without
the source), `--legacy` (old behaviour for A/B).

Reentrancy - SHIPPED (NEEDS_CONTEXT): a label needs a Reentrancy rule firing AND a value-carrying low-level
call to a USER-chosen callee AND a state write after it. `label_emit --report`, legacy -> new:
               TP/FP        prec           rec            F1
  Salzano      72/1847->37/20  .038 -> .649  .818 -> .420   .072 -> .510
  SmartBugs    30/115 -> 28/7  .207 -> .800  .968 -> .903   .341 -> .848
  DAppSCAN     68/995 -> 1/2   .064 -> .333  .500 -> .007   .113 -> .014
  cve          0/781  -> 0/9   (no Reentrancy gold; 772 fewer wrong labels)
DAppSCAN falls because its Reentrancy is token-callback reentrancy (G65/G67), which the project's own
definition ("a .call carrying value, then a state write") does not describe; the drop is the definition
being applied, not lost signal. Every other class is byte-identical between --legacy and new on all four.

AccessControl - REVERTED (CONTEXT_VOTE / NO_VOTE left empty, mechanism kept):
  PRIV_FUNDS no vote          cve P .752 -> .989 (R .647 kept); Salzano R .250 -> .045, SmartBugs .286 -> .190
  PRIV_FUNDS votes only if    cve unchanged; Salzano R .250 -> .091
  the function is unguarded
Read on cve: the FAMILY-2 FPs that PRIV_FUNDS creates are unguarded PUBLIC PAYOUT flows by design -
Marketplace/TulipsSaleAuction buy(), KittyCore/PuppiesCore giveBirth() paying the birth fee, token-sale
fallbacks, ShortOrder's ecrecover-signed order fills - plus one that looks like a real SWC-106 the cve gold
lacks (ZTRTokenSale `function suicide() public afterUnlock { selfdestruct(owner); }`). "Pays out without an
access check" is normal when the recipient paid for it; the class needs "an outsider takes what they are not
owed", which is not in the text. Salzano (counts only): 14 of the 16 golds the guard check removed carry a
`require(msg.sender == X)`-style check in the body. Open hypothesis, not tested: Rubixi-type ineffective
guards, where X is a state variable any caller can write (the G67 provenance test applied to the guard
variable instead of the callee).

## G71 (2026-12-11) - IntegerOU context: can the caller drive the raw operation past its bound? SHIPPED

The G67 question applied to arithmetic. `ctx_integer.py` (production; `ext_tools/int_context.py` measures with
it). An IntegerOU firing becomes a label only if a public/external, non-constructor function has a raw + - *
whose operand the CALLER controls (a parameter or a local derived from one) and that the code does not bound
or protect. Built in four measured steps, each read on cve before the next:
  v1 caller operand                      cve P .228 -> .269   rejected set P .017 (411 fns, 7 TP)
  v2 per-op protection (a>=b before a-b, a+b<a check, c/a==b)      .277  - ERC20 templates protect per op
  v3 reachability + boundedness          read 15 cve FPs: internal/pure helpers (params from own code);
     msg.value (< 2^87 wei exists); a param compared to a balance (bounded by supply); totalSupply -= v after
     balance >= v (supply invariant). Then fixed two errors of mine found by reading lost TPs: an operand that
     appears INSIDE a condition is not bounded by it (`require(this.balance >= amount * sellPrice)` is the
     overflowing product itself; `if (b[t] + m < b[t]) throw` protects that sum, not `totalSupply += m`) -
     bounded now means standing alone on one side of a comparison; and `bool ok = a >= b;` locals with aliases
     (`uint fromBalance = balances[_from]`) are conditions.
label_emit --report, legacy -> new (other classes byte-identical on all four):
               prec            rec             F1
  cve          .228 -> .570    .998 -> .965    .371 -> .716
  SmartBugs    .135 -> .465    1.00 -> .952    .237 -> .625
  Salzano      .326 -> .474    .967 -> .431    .487 -> .451
  DAppSCAN     .066 -> .090    .613 -> .110    .120 -> .099
Why the remaining cve "FPs" are not all false: 90 of the 421 are functions whose gold is AccessControl - the
inverted-check transferFrom template (`bool sufficientFunds = fromBalance <= _value; bool overflowed =
balances[_to] + _value > balances[_to]; if (sufficientFunds && !overflowed) { ... balances[_from] -= _value`,
in 75 cve files) really underflows; the gold files it under the other class. Precision on "the function is
vulnerable": (557 + 90) / 978 = .66.
Where Salzano's recall goes (counts only): of 639 lost golds, 117 compute with msg.value, 161 with state only,
72 are internal/private - the lint notion (any raw arithmetic) its labels follow; 247 have parameters that the
check judged bounded/protected, which cannot be read here and may include errors of the check.
Measured, NOT applied: the access check splits the benchmarks the other way - cve's IntegerOU gold sits on
GUARDED functions (v3 guarded-only P .767 R .873: the 2018 CVE wave counted onlyOwner mintToken overflows),
SmartBugs guarded 0/6, Salzano guarded .338 vs unguarded .509.

## G72 (2026-12-11) - AccessControl, Rubixi-type guards: REJECTED as a label source; two FileCtx fixes kept

Hypothesis (from G70's Salzano golds that carry a sender check): the guard is ineffective because the variable
it compares msg.sender to can be written by anyone (Rubixi: the renamed constructor `DynamicPyramid()` sets
`creator` for any caller). `ext_tools/guard_provenance.py`, three measured forms:
1. The GUARDED function, when a guard variable is caller-writable: P .017 / .005 / 0 / 0 (DAppSCAN / Salzano /
   SmartBugs / cve). Reading the Rubixi model case said why: the bug is the WRITER, not the guarded function.
2. The unguarded public WRITER of a guard variable (the variable is privileged because the code compares the
   sender with it - not because of its name, unlike G68). First cut P .017 / .021 / .222 / .082; reading cve
   FPs found two errors of mine: LOCALS compared with msg.sender (`address owner = ownerOf(id)`, `prevOwner`,
   storage pointers `sub`/`offer`) were taken as guard variables, and custom-named modifiers (`only(newOwner)`,
   `only_owner`) were not seen as guards.
3. Fixed (guard variables = state variables; a modifier whose body compares the sender is a guard, whatever its
   name): P .000 / .043 / .261 / .235, recall .000 / .068 / .286 / .059, and 0 golds that no existing rule
   already fires on any benchmark. It adds nothing; rejected.

Kept, because they are correct by definition and shared by every context check: ctx_provenance.FileCtx now
recognizes `modifier onlyowner {` (0.4, no parameter list), the 0.4 check `if (msg.sender != owner) throw;`,
and sender-comparing modifiers of any name (`guard_mods`, also used by access_checked). Effect on the shipped
G67 Reentrancy label: Salzano P .649 -> .635, R .420 -> .375 (37 -> 33 TP; callees set only behind an
`if (msg.sender != owner) throw` are now ADMIN, as the definition says), SmartBugs unchanged (.800 / .903),
DAppSCAN 1 -> 0 TP of 136. IntegerOU (G71) unchanged on all four.

## G73 (2026-12-11) - Timestamp: one class, two mechanisms, and the benchmarks disagree on which. Not shipped

SWC-116's own criterion ("if the scale of the time-dependent event can vary by 15 seconds and maintain
integrity, it is safe") as context. `ext_tools/time_context.py` classifies how the block value is USED in the
fired function (strongest wins, fixed before measuring): RANDOM (hash / % / blockhash / difficulty, coinbase),
EQUALITY (== / != against it), DEADLINE (< <= > >=), OTHER (assignment / arithmetic). Gold rate:
               RANDOM          DEADLINE        OTHER           OR
  SmartBugs    .444 (R .706)   .037            .095            .200
  Salzano      .198            .428            .395            .397
  DAppSCAN     .250 (R .069)   .070            .039            .059
SmartBugs' Timestamp gold is bad randomness (SWC-120); Salzano's follows any use of a block value, deadlines
included (the lint reading of SWC-116); DAppSCAN mixes both. A RANDOM-only label would double SmartBugs'
precision and halve Salzano's: it does not replicate, so nothing is shipped. The project's definition
(PLAN_DATASET: "block value in a condition, or in a hash, % or blockhash") is itself the union - CL10 merges
SWC-116 and SWC-120, which are different mechanisms with different exploitability. Recommendation (a taxonomy
decision, not taken here): split Timestamp into BadRandomness (block value -> hash/%/blockhash -> winner or
amount) and TimeDependence, and label each against its own definition.

## G74 (2026-12-11) - DoS context rejected; the benchmarks split into two label semantics; combined tiers

1. DoS by the project's own definition (`ext_tools/dos_context.py`: a revert-on-failure payment to a STATE
   address an unguarded function installs - King of the Ether - or to an element iterated in a loop):
   P .091 / .029 / .222 / 0 (DAppSCAN / Salzano / SmartBugs / cve), recall <= .033 except SmartBugs. Counting
   Salzano's 242 DoS golds said why: 232 contain a loop, 161 loop over .length - its DoS is the block-gas-limit
   kind (it pools DoS with DoSGas). So:
2. SWC-128's own criterion ("an array that can be artificially inflated by users", `ext_tools/gas_context.py`):
   loops over a state array that an unguarded function grows vs one only guarded code grows. USER-GROWABLE
   P .043 / .110 / 0, ADMIN-GROWN .114 / .202 / .500 - the admin-grown group is HIGHER. The golds flag any loop
   over dynamic data, whoever grows it. Rejected.
3. The pattern across G58-G74, now explicit. Exploitability context (who controls the callee, the operand,
   the array) RAISES precision where the gold is a mechanism - SmartBugs-curated (curated per mechanism) and
   cve_v1 (one CVE per function) - and LOWERS recall where the gold is a lint (Salzano: any raw arithmetic,
   any loop, any `now`) or an auditor's broader notion (DAppSCAN: CEI-compliant token calls as reentrancy,
   onlyOwner withdrawals as SWC-105). One label set cannot score high on both semantics. The project's labels
   are "vulnerable" with mechanism-present-but-safe hard negatives and a T1-EXPLOIT tier, i.e. the mechanism
   semantics; the primary yardstick is therefore SmartBugs-curated + cve_v1 (+ dfhl for reach), with Salzano
   and DAppSCAN reported as agreement with a lint / auditor notion, not as the target.
4. Context AND external tool, on the functions every tool analysed:
                                     SmartBugs (614 fns)       cve sample (Mythril)     Salzano sample
     Reentrancy context              P .913 lcb .73 R .95      -                        n 2
     IntegerOU context               P .731 R .95              P .638 R .97             P .532 R .33
     IntegerOU context AND Mythril   P 1.000 (14/14) lcb .78   P .864 lcb .67 R .31     P .750 n 4
                                     R .70
   Read the 3 cve FPs of the last tier: TokenCoinExchanger.getToken (anyone mints to themselves with a raw
   add - a real overflow, gold filed under AccessControl), MainstreetToken.addTokens (fromCrowdfund) and
   LinkToken.mint (onlyOwner) in cve's NEGATIVE files - while cve's positive files count onlyOwner mintToken
   overflows as vulnerable. Within cve, an admin-only overflow is positive exactly where someone filed a CVE;
   that is not a property of the code, and no rule can learn it.

## G75 (2026-12-11) - the shipped context gates fail the real-exploit check; they now GRADE labels (tier A/B)

The yardstick decision (YARDSTICK_2026-12-11.md) adds DeFiHackLabs < 2025 as a veto for any gate that removes
labels. `ext_tools/dfhl_context_recall.py`. Caution found first: the `classes` of dfhl_px_full.json are the
classes the RULES fired on the exploited entry function, not gold (DeFiHackLabs has no classes).
- Rule-fired classes on exploited functions: Reentrancy gate keeps 0 of 43, IntegerOU gate 13 of 28.
- Real reentrancy exploits, picked where the PoC itself names reentrancy (7 incidents 2022-12..2023-12, 15
  entry functions): the Reentrancy gate keeps 0. One has a value-carrying .call; the rest are modern DeFi
  reentrancy - read-only (the exploited entry is a view: getUserAccountData, balanceOf), cross-function
  (deposit/withdraw), token hooks. G67's gate describes 2016-style `.call.value` then a write, which is most
  of SmartBugs/Salzano and not what gets exploited in DeFi.
Decision: a gate that drops real exploits cannot decide whether a label exists. label_emit now emits the label
whenever the policy is met and grades it - tier 'A' when the context holds, 'B' otherwise - and scores the
A subset separately. Full labels return to the legacy recall (Reentrancy SmartBugs R .968, Salzano .818;
IntegerOU cve R .998); tier A keeps the precise subset (Reentrancy[A] SmartBugs P .800 R .903, Salzano P .635;
IntegerOU[A] cve P .570 R .965, SmartBugs P .465 R .952). Training can weight by tier.

Timestamp split (G73's recommendation), in label_emit as `mechanism` on every Timestamp label, without changing
the CL10 head: BadRandomness (block value into hash / % / blockhash) vs TimeDependence. Scored against
SmartBugs' own category directories (bad_randomness / time_manipulation), the only mechanism gold available:
  Timestamp as one class    P .200 R .882 F1 .326
  BadRandomness             P .370 R .909 F1 .526
  TimeDependence            P .062 R .500 F1 .111   (SmartBugs labels a contract with one category only)

## G76 (2026-12-11) - external tools on the training corpus that is on this machine

The project's training set (picks_v1_gated3 / trainset_v1) is not on this machine (only a 132-row test
fixture is); its positives come from verified sources (fix pairs, exploits, CVEs, audits), not from label_emit.
The two trainable sources that ARE here were used: T2-CVE (cve_sources) and T1-EXPLOIT (DeFiHackLabs < 2025).
- Slither on cve_v1: done in G59 (1305 / 1427 files). Mythril on the 483 cve files holding IntegerOU gold not
  in the earlier sample: running in the background (3 workers; hours).
- Slither on the files holding the exploited entry functions of DeFiHackLabs < 2025 (`dfhl_tag`: 124 bodies,
  70 files, 63 victims; 47 files analysed, 23 failed on imports). Of 92 exploited functions analysed: any
  Slither finding 63, a pre-declared strong detector 40 (Reentrancy 28, Timestamp 17, UnusedReturn 13, DoS 7,
  DoSGas 3, AccessControl 1). The project's tier-A context: Reentrancy 1, IntegerOU 15.
  Slither's reentrancy checks reach 28 exploited functions where the Reentrancy context reaches 1: they follow
  state writes through internal calls on SlithIR and do not require the call to carry ETH - the shape of
  modern DeFi reentrancy that G75 found the context gate misses. For REACH on real exploits the tool is the
  better signal; for PRECISION on the curated mechanism benchmark the context tier is (SmartBugs .80 vs
  rules AND Slither >=2 tools .80 at lower recall, G60). Consistent with G75: context grades, it does not filter.

## G77 (2026-12-14) - IntegerOU tier A v4: early-exit checks, index-only parameters, constant functions, products

Read 22 of the 331 cve negative-file FPs of v3 (each with the flagged operation and the conditions before it).
Three errors of mine: (1) 0.4 early-exit checks `if (balanceOf[msg.sender] < _value) throw;` protect exactly like
require(... >= _value) and were not seen (burn / burnFrom / destroyOldCoins); (2) in `balances[_to] += _value` the
parameter `_to` is only an INDEX - the caller does not control the value of balances[_to] (transfer /
transferFrom); (3) 0.4 `constant` functions write no state (getTokensForEther, getTransactionIds).
`ctx_integer.exploitable_ops_v4`: conditions carry a POLARITY (require/assert/plain if = holds; `if (...) throw |
revert | return` = negated) and an upper bound keeps its direction - require(_value > 0) bounds nothing, which is
exactly batchTransfer's CVE; identifiers inside [ ] do not make an operand caller-controlled; `constant` excluded.
First measurement lost 27 cve golds; all 27 were the same CVE, `sell(amount)` with `msg.sender.send(amount *
sellPrice)`: a bound on one factor does not bound a product (sellPrice is owner-set). Fixed: a product with a
caller-controlled factor is safe only if the other factor is a constant expression (literal, 10**decimals, a
constant / UPPER_CASE name) or the product is checked (c / a == b).
label_emit IntegerOU[A], v3 -> v4:
               prec            rec             F1
  cve          .570 -> .682    .965 -> .967    .716 -> .800     (lcb .649)
  SmartBugs    .465 -> .655    .952 -> .905    .625 -> .760
  dfhl         exploited functions kept 13 -> 15 of 28 (tier A only grades, G75)
  Salzano      .474 -> .281    .431 -> .092    (secondary; counted: all 384 lost golds are operations bounded or
                                                checked before use - mostly ERC20 transfer with a balance check -
                                                which Salzano's lint labels positive)
  DAppSCAN     .090 -> .117    .110 -> .098

## G78 (2026-12-14) - AccessControl: single-mechanism rules as tier B; the ecrecover() == 0 context

Read the 48 cve AccessControl golds FAMILY-2 misses: 14 have no rule at all - mostly golds placed on bodiless
interface declarations (`function transferFrom(...) public returns (bool);`), unreachable by any rule; 34 have
exactly one family, and those rules each name one exploitable mechanism (reversed check, spend without allowance,
credit for nothing, misnamed 0.4 constructor, tx.origin auth, unchecked ecrecover). FAMILY-2 exists because the
BROAD structural rules (funds move, a setter) are noisy; asking a second family of a mechanism-specific rule is
the wrong test. The set was declared from the rules' definitions before measuring.
As declared, ACC_V12_ECRECOVER_ZERO fired 20/80 on cve, 0/8 Salzano, 0/6 DAppSCAN. Read, not dropped: every
cve TP is `if (_from != ecrecover(h, v, r, s)) revert(); ... balances[_from] -= ...` with `_from` a PARAMETER -
_from = address(0) plus a junk signature spends what address(0) holds (the transferProxy / approveProxy CVEs);
the FPs are `constant` functions (EtherDelta-family availableVolume) and comparisons whose address has nothing
to lose (ShortOrder order fills). `ctx_provenance.ecrecover_zero_exploitable`: not view/constant, compared with
a parameter, and state keyed by that parameter written. cve: kept 20 of 28 firings with all 20 golds, dropped 52
with 0 golds; Salzano dropped 6 of 8, DAppSCAN 5 of 6; no gold lost on any benchmark.
label_emit AccessControl (POLICY still FAMILY-2; mechanism-solo rules add tier-B labels):
               full labels (A+B)              tier A (= before)
  cve          P .727 R .824 F1 .772           P .752 R .647 F1 .696
  SmartBugs    P .333 R .286 F1 .308           P .353 R .286 F1 .316   (+1 FP: tx.origin)
  Salzano      P .248 R .295 F1 .269           P .324 R .250 F1 .282
  DAppSCAN     P .152 R .117 F1 .132           P .077 R .033 F1 .047
Tier B rather than a new policy because SmartBugs moved the wrong way by one firing (YARDSTICK rule 1).

## G79 (2026-12-14) - UnusedReturn tier A: a discarded low-level call; BadRandomness payout gate rejected

Declared before measuring, from SWC-104: tier A = a low-level .call / .send / .delegatecall whose result is a
statement of its own (not in require/assert/if/return, not assigned) - a failed low-level call does not revert,
so execution continues as if it paid. Discarded ERC20 bools stay tier B (mechanism-true by G57, token-dependent).
label_emit UnusedReturn, full -> tier A:
               full (OR)                    tier A
  SmartBugs    P .779 R 1.00 F1 .876        P .851 R .940 F1 .894
  Salzano      P .348 R .947 F1 .509        P .774 R .921 F1 .841   (lcb .733)
  DAppSCAN     P .071 R .679                P .103 R .028           (its gold is mostly ERC20 transfers, G58)
  cve          no UnusedReturn gold; 345 -> 25 labels in tier A
Both benchmarks whose gold is SWC-104 move the same way - the first context tier that also raises Salzano.
Rejected: BadRandomness AND the function pays out or writes state (the random value decides something):
SmartBugs .444 -> .421, R .706 -> .471.

## G80 (2026-12-14) - what is left on the primary benchmarks, counted

1. cve IntegerOU tier A, 260 FPs after v4: 85 are functions whose cve gold is AccessControl (the inverted-check
   transferFrom / transferProxy underflows read in G71 - real underflows filed under the other class), 135 are
   GUARDED functions in negative files (preallocate 60, issue 11, mint 5, mintToken 3, ...), 40 unguarded in
   negative files. cve's IntegerOU gold itself is mostly guarded (the 2018 onlyOwner mintToken CVEs, G71), so
   guarded negatives cannot be separated from guarded golds by code. "Function is vulnerable" precision, counting
   the 85: (558 + 85) / 818 = .79. What remains is which template someone filed a CVE for.
2. SmartBugs (numbers only), by the category directory of the FP's file: BadRandomness 17 FPs - 4 in a
   bad_randomness file next to a gold (sibling functions; SmartBugs labels one mechanism per contract), 11 in
   files of other categories; DoS 47 FPs across other categories with only 6 DoS golds in the benchmark - too few
   for any DoS tier to be measured with a useful bound.
3. Third, readable check of the tiers: DAppSCAN scoped to audits that report the class (G58, leave-one-out):
   IntegerOU full P .151 R .64 -> tier A P .262 R .11 (same direction as cve / SmartBugs); Reentrancy,
   UnusedReturn and AccessControl tier A barely fire there (1 / 2 / 8): modern DeFi code has almost no value
   `.call` and no discarded low-level call, so those tiers have nothing to grade on that corpus.

## G81 (2026-12-14) - a mechanism-labelled DeFi exploit benchmark, and what it exposed in AccessControl

pick_by_class/dfhl_mech_v1/ (README there): the 63 pre-2025 DeFiHackLabs incidents whose exploited entry functions
are located in verified source, each labelled with the attack mechanism by reading the PoC (attacker code; 21 from
the PoC author's own words, 42 from what the PoC does; 11 Unclear, 1 Excluded). Assistant-read, not human-verified.
The production pipeline was run on the 70 victim files (run_rules.py) and label_emit scored per incident (measure.py):
               n   full recall   tier-A recall
  AccessControl 11   2 (.18)       2 (.18)
  Reentrancy     7   4 (.57)       0            (G75: modern reentrancy is not the value-call shape)
  CallToUnknown  5   2 (.40)       2
  IntegerOU      2   2             2
  Timestamp      1   1             1
  OtherLogic 25 exploited functions (price manipulation / business logic) carry Reentrancy 16, IntegerOU 12,
  Timestamp 12, UnusedReturn 11 labels - wrong-class labels on exploited code (or co-present mechanisms).
AccessControl was the gap no earlier benchmark showed. Read every missed function:
  (a) a mechanism-specific rule fired ALONE and FAMILY-2 dropped it - ROI transferOwnership with no onlyOwner
      (ACC_OWN), Shezmu `mint(address,uint) public { _mint(...) }` (ACC_MINT), Moonhacker executeOperation callback
      (ACC_V10_CALLBACK);
  (b) no rule: Leetswap `_transferFeesSupportingTaxTokens(...) public` (underscore name, internal intent, public),
      NGFS setProxySync (an unguarded setter of the address a sender check uses - G72's shape), Pledge swapTokenU
      (contract funds to a caller-chosen target), Templedao migrateStake (calls a caller-supplied contract, then
      credits the caller);
  (c) the gold function is the entry point, not the defect (EFLeverVault: the callback; SwarmMarkets: another
      contract's mint).
Fix for (a), declared from acc_v2.DESC (each names one unprotected privileged action), added to MECHANISM_SOLO as
tier B: ACC_OWN, ACC_MINT, ACC_SD, ACC_DLG, ACC_UPG, ACC_MODNOP, ACC_MODINV, ACC_INITLIB, ACC_V10_CALLBACK
(flag LABEL_ACC_SOLO_V2, default on). AccessControl full labels, before -> after:
  SmartBugs   P .333 -> .500   R .286 -> .619   F1 .308 -> .553      (out of sample)
  cve         P .727 -> .685   R .824 -> .846   F1 .772 -> .757      (out of sample; read below)
  Salzano     F1 .269 -> .281          DAppSCAN F1 .132 -> .108
  DeFi bench  recall .18 -> .45        (in sample: the benchmark prompted the change)
The 11 new cve non-gold labels, read: 5 are `mintToken(...) public { balanceOf[target] += ...; totalSupply += ...}`
with NO access check (anyone mints - cve files them under IntegerOU only), ERC20Token.changeOwner (`require(state
== true); owner = _addr;` - anyone), KAI `function EGC() { owner = msg.sender; ... }` (a misnamed constructor, the
Rubixi shape); ~3-4 are real FPs (two onlyOwner mintToken, HCHToken minting only to owner, x32323 unclear). The cve
F1 dip is unlabeled real bugs, so the change is kept. Tier A (FAMILY-2) is unchanged.
(b) is new vocabulary for rules, not done here.

## G82 (2026-12-14) - the four AccessControl shapes from the DeFi benchmark: written, measured, NOT kept

`acc_v13.py` (10/10 cases, flag RULES_ACC_V13, not wired into the analyzer): ACC_V13_UNDERSCORE_PUBLIC (an `_x`
function left public / default-public, effectful), ACC_V13_GUARDVAR_SETTER (unguarded setter of a variable a sender
check uses), ACC_V13_PAYOUT_TO_ARG (unguarded payout / router swap of the contract's funds to a parameter recipient,
no ledger debit), ACC_V13_CREDIT_FROM_ARG_CALL (call into a caller-supplied contract, then credit msg.sender).
`ext_tools/acc_v13_measure.py`:
  in sample   DeFi mechanism benchmark: 8 of 11 AccessControl incidents reached (ROI, Templedao, Leetswap,
              SwarmMarkets, DN404, NGFS, YodlRouter, Pledge) - the cases that prompted the rules
  out of sample, AccessControl golds added beyond the current labels / new FPs:
              cve 0 / +80 (PAYOUT_TO_ARG alone 0 of 69), SmartBugs 0 / +12, Salzano 1 / +275, DAppSCAN 4 / +146
Read the FPs: PAYOUT_TO_ARG fires on `super.transfer(_to, _value)` token overrides and router swaps - the CALLER's
funds going where the caller says - and on Merkle-proof claims; CREDIT_FROM_ARG_CALL on functions whose contract
parameter is whitelisted (isUsedToken(token), registered pools). The four shapes are everyday safe code; whether they
are a defect depends on whose funds move and whether the address is validated, which the text does not carry.
Refining them would cut FPs but has no out-of-sample gold to gain (0 on cve and SmartBugs). Not kept: four rules fit
to the eight cases that suggested them is exactly what the dev/hold protocol exists to refuse.
The DeFi benchmark keeps its use: it found the G81 gap, and G81's definition-based fix did generalise (SmartBugs F1
.308 -> .553); these do not.

## G83 (2026-12-14) - AccessControl by data flow on the solc AST: built, improved by reading, not yet a label

Asked for after G82: decide WHOSE funds move, to WHOM, and whether the caller-supplied address was VALIDATED, which
text cannot. Two pieces:
- `ctx_ast.py`: a solc AST for any file WITHOUT compiling (multi-file DeFi sources do not compile here: imports).
  `--stop-after parsing` for >= 0.8; 0.6 / 0.7 through the newest 0.8 parser with the version pragma blanked (some of
  those binaries lack the flag, and the pragma is enforced even when only parsing); < 0.6 with --ast-json and import
  lines blanked. Coverage on 40-file samples: dfhl 40, SmartBugs 40, cve 36, DAppSCAN 22.
- `ctx_dataflow_acc.py`: per reachable, state-changing, non-constructor function, an order-preserving forward taint
  pass over the AST (both formats, through solidity_cfg_dfg_builder's accessors; a legacy-AST name bug of mine found
  and fixed on the first 0.4 test): sources PARAM / SENDER / VALUE; events: conditions (with storage-lookup
  validation), modifier arguments, value moves (recipient, funds owner), payments, debits, entitlements, untrusted
  calls, credits. Detectors DF_UNAUTH_PAYOUT, DF_UNTRUSTED_CREDIT, DF_THIRDPARTY_SPEND (definitions in the module).
  12/12 cases (0.8 AST) plus a 0.4 AST check.
Three rounds of reading FPs, each fix a missing piece of the data-flow model, not a threshold:
  1 `super.transfer/transferFrom` is an inherited call moving the user ledger; a hash-preimage check authorises; an
    internal `_transfer(msg.sender, ...)` debits the caller; a sender-keyed lookup in a condition is an entitlement;
    a credit keyed by the untrusted address itself (tokens[token][msg.sender]) is that token's own namespace
  2 PoWH dividend accounting (`payouts[msg.sender] += ...` before `to.transfer(balance)`), a recipient-keyed
    entitlement (`require(shares[_recipient] > 0)`), an ownership call (`require(_owns(msg.sender, id))`), msg.sender
    as the `from` argument of the move
Firings beyond the current AccessControl labels (new golds / new FPs), text rules G82 -> data flow after the fixes:
  cve        0 / 80   ->  0 / 32
  SmartBugs  0 / 12   ->  2 / 12
  Salzano    1 / 275  ->  4 / 68
  DAppSCAN   4 / 146  ->  2 / 123
  DeFi bench AccessControl incidents reached 4 of 11 (Templedao, SwarmMarkets, YodlRouter, Pledge)
Better than the text rules on every out-of-sample benchmark, but precision when it fires is still .25 / .088 /
.035 / 0 (SmartBugs / Salzano / DAppSCAN / cve): NOT shipped as labels. What remains, read: unguarded airdrops and
token retrievals (real AccessControl bugs the cve gold files elsewhere or not at all), arbitrary-`from`
transferFrom in vesting / lock contracts (Slither's arbitrary-send-erc20 shape - mechanism-true, not in the gold),
faucets by design, and DAppSCAN exchanges / vaults depositing arbitrary tokens (DF_UNTRUSTED_CREDIT 42). cve's
AccessControl gold is a different mechanism family (allowance-less transferFrom, signature proxies), so 0 there is
expected rather than diagnostic.
Kept as a module (and the parse-only AST as infrastructure) for the next step: an interprocedural pass (the EFLever
callback, ROI's missing onlyOwner on an inherited Ownable, Shezmu's token mint in another contract are outside one
function's body).

## G84 (2026-12-14) - AccessControl across functions and contracts

`ctx_interproc_acc.py` (5/5 positive and 6 negative cases across an Ownable / ERC20 hierarchy): a Project parses every
file of a project (a victim's verified sources, a DAppSCAN repository, or one file) with the parse-only AST, indexes
contracts, linearises inheritance (both AST formats), and runs one event visitor for public functions and internal
callees alike - a callee's summary (formal parameters as ARG:i) is applied at `f(...)` / `super.f(...)` with the actual
arguments' taints. Guard variables are state variables compared with msg.sender anywhere in the hierarchy (a getter
`owner()` resolves to `_owner`). Detectors: DF_UNAUTH_MINT, DF_GUARDVAR_WRITE, DF_UNVALIDATED_CALLBACK (definitions in
the module); DF_UNAUTH_PAYOUT stays G83's. Fixes found by reading before the final numbers: a lender address compared
with msg.sender is not a "started the loan" flag (the lender is exactly who the attacker makes call the victim);
`totalSupply = totalSupply.sub(v)` (burn) is not a mint; a callback's effect includes any external call (Moonhacker
drives mToken.mint / redeem from attacker-supplied params).
DeFi mechanism benchmark, AccessControl incidents reached at the exploited entry function: G83 4 -> 9 of 11 (ROI,
DN404, NGFS by DF_GUARDVAR_WRITE through the inherited Ownable / another function's sender check; Shezmu by
DF_UNAUTH_MINT through the inherited _mint; Moonhacker by DF_UNVALIDATED_CALLBACK); EFLeverVault's defect, its
receiveFlashLoan, is flagged too, but the benchmark's gold is the entry point `withdraw` (README caveat c) - 10 of 11
counting it. Only Leetswap (an `_`-named function left public) is missed.
Out of sample (new interprocedural detectors; P when firing, AccessControl golds added beyond the current labels):
  DF_GUARDVAR_WRITE   SmartBugs .500 (6/12), cve .471 (8/17), Salzano .113, DAppSCAN 0/27   - adds 0 golds
  DF_UNAUTH_MINT      cve 0/17, Salzano 0/13, DAppSCAN 0/15                                - adds 0 golds
  DF_UNVALIDATED_CALLBACK  Salzano 0/3, DAppSCAN 0/4
Read the 14 non-AccessControl cve DF_UNAUTH_MINT firings: 4 are real (Code47 / MessageToken `mintToken` with no access
check - cve files them under IntegerOU; WanToken `function MintableToken()` and COSHATokenSGD `function TokenERC20(...)`
- misnamed constructors anyone can call), ~10 are FPs (token migration / conversion against an old balance,
proof-of-work rewards, and transfer / transferFrom where the minted account is attributed too coarsely - the account
is any balance credited in the same body).
Conclusion: across functions and contracts the analysis now REACHES real DeFi AccessControl exploits (9-10 of 11), and
DF_GUARDVAR_WRITE is precise on the primary benchmarks (~.5) but only re-finds golds the labels already have. Not added
to labels (no out-of-sample gold to gain, FPs to pay). Its place is the ANCHOR layer (candidates for the model), where
reach on real exploits is the measure - that needs the analyzer to run per project, not per function; not wired yet.

## G85 (2026-12-14) - the analysis across functions and contracts in the ANCHOR layer

`acc_interproc_anchor.py` builds, per analysed file, the project the analyzer cannot see: the file's own (cleaned) text
plus every file it imports, followed through relative paths, the nearest node_modules / lib, and the flattened names
verified sources are saved under (`@openzeppelin/contracts/x/Y.sol` -> `_openzeppelin_contracts_x_Y.sol`; without it
Shezmu's inherited `_mint` was not found). It answers, per function, the defects of G84 (DF_UNAUTH_MINT,
DF_GUARDVAR_WRITE, DF_UNVALIDATED_CALLBACK) and G83 (DF_UNAUTH_PAYOUT, DF_THIRDPARTY_SPEND, DF_UNTRUSTED_CREDIT), each on
the line of the statement that makes it (events now carry the statement offset; an effect in an internal callee is
anchored at the call site). `vulnerability_analyzer._detect_acc_interproc` (RULES_ACC_INTERPROC, now in env_prod.sh)
emits them as tier-C WeakAccessMod anchors, LAST, so that `_dedupe_vulns` keeps any other rule's anchor on the same
line; `ext_measure` takes ANCHOR_ORIGIN_ROOT because it hands the analyzer a temporary copy with no neighbours.

Two regressions caught before shipping:
  * appended before the line rules, the DF anchors displaced ACC_OWN / ACC_MINT / ACC_V10_ACVAR on the same line (dedupe
    keeps the first) - label rules key on the pid, so Shezmu / NGFS / ROI labels would have changed. Moved last.
  * label_one counts families: ACC_OWN + DF_GUARDVAR_WRITE made a tier-A AccessControl label out of a tier-B one.
    label_emit.ANCHOR_ONLY: the six DF pids never vote. Labels are identical with the flag on or off.

FPs read (cve all 8 non-mint; DAppSCAN dev half, 35 of 58 - the hold half was not read) and fixed at their cause:
  `require(isOwner())` (callee returns the sender check), `AbstractToken.transfer(..)` (a base's code, like super),
  `isVersioned(msg.sender)` / `auth(ROLE)` -> `require(acl.has(role, msg.sender))` (a call handed msg.sender that IS the
  condition checks the caller; value moves excluded), `ecrecover(hash, ..) == msg.sender` (`hash` is data, not a guard
  variable: guard operands no longer descend into call arguments), what is taken from `from` and credited to `from`,
  `_amount.mul(price)` (a library call on a uint parameter is not a call into a caller-supplied contract - the single
  largest DF_UNTRUSTED_CREDIT cause), OpenZeppelin `initializer` / `reinitializer` / `onlyInitializing` modifiers (13 of
  35), minting against `balanceOf(address(this))` (tokens already received), a body ending in an unconditional revert
  (1inch simulateCalls), and - the one that is about contracts - a public `mint` in a base reaching `_mint`, which the
  DEPLOYED child overrides `internal override onlyOwner` (Akt.io): functions are now analysed in the context of the
  project's LEAF contracts (what gets deployed), with calls resolved as the EVM resolves them in that instance and
  `super` resolved after the defining contract; a callee behind a guard modifier guards the call.
  Refuted and narrowed: "a function whose condition reads a variable it writes runs once, so it is an initializer"
  exempted NGFS's `delegateCallReserves` (`!uniswapV2Dele`; `_uniswapV2Proxy = sender`) - the real exploit, lost 9 -> 8.
  A one-shot is now an initializer only when NAMED one or when the caller PAYS for the role; a free one-shot that hands
  the role to the first caller is the backdoor (positive case added).
Cases: ctx_interproc_acc 5/5 + 13 negatives clean (one per cause, re-written shapes, verified to fire on the G84 code)
+ the free one-shot positive; ctx_dataflow_acc 15/15.

Measured (anchor_interproc_measure.py, function level; "new" = a function with no AccessControl anchor that now has one):
  dfhl_mech_v1 AccessControl, anchor at the exploited entry function: production pipeline 7 -> 9 of 11 (+Templedao
    DF_UNAUTH_MINT/DF_UNTRUSTED_CREDIT, +Pledge DF_UNAUTH_PAYOUT); 0 anchors of any class lost; other-mechanism
    incidents gaining an AccessControl anchor: 1 (CallToUnknown). Missed: Leetswap (`_`-named public function),
    EFLeverVault (defect in receiveFlashLoan, entry point `withdraw`).
  AC-gold functions with an AC anchor: SmartBugs 18 -> 19, Salzano 63 -> 65, cve 122 -> 122, DAppSCAN 35 -> 35
  new anchors on non-gold functions, per 1k functions: cve 13 (0.5; all DF_UNAUTH_MINT, G84 read 4 real: unguarded
    mintToken, misnamed constructors), Salzano 38 (0.9), DAppSCAN 17 (0.7; dev 35 -> 7, hold 23 -> 10 unread),
    SmartBugs 11 (10.4; DF_UNAUTH_PAYOUT, numbers only)
Shipped as anchors (env_prod.sh RULES_ACC_INTERPROC=1): the yardstick of this layer is reach on real exploits, which
rises by 2 of 11 at a cost of under one candidate function per thousand on three of four benchmarks. Not labels (G84).

## G86 (2026-12-14) - CallToUnknown by data flow: the arbitrary call, and the mechanism moved to its class

Where the label layer stands, read before choosing: cve CallToUnknown labels P .105 R .222, but its function-level gold
is ONE contract (ATN, 9 functions) - not a benchmark to tune on (as G1x already said). Reading it still found a miss
below the rules: ATN's real defect, `transferFrom(.., string _custom_fallback)` ->
`receiver.call.value(0)(bytes4(keccak256(_custom_fallback)), ..)`, had no CallToUnknown anchor - CTU_007 needs
`.call(` (the 0.4 `.call.value(x)(..)` spelling escapes it) and CTU_008 needs the parameter itself as the callee (here
it goes through a local `receiver`). On dfhl_mech_v1, ChaingeFinance (2024) is the same mechanism in 0.8:
`swap(.., address target, .., bytes callData)` -> `target.functionCall(callData)`, target checked only != this / 0.

DF_ARBITRARY_CALL (ctx_interproc_acc), declared before measuring, vocabulary from Slither (controlled-delegatecall,
arbitrary-send), sec-bit A16 custom-call-abuse and Atzei et al.'s "call to the unknown": an unguarded reachable
function makes a low-level call in any spelling (call, .call.value()(), .call{value:}, delegatecall, Address.functionCall*
as library or `using for`, through internal helpers by summary) whose CALLEE comes from a caller-chosen parameter
(through locals and casts) and is not whitelisted against state (`allowed[t]`, `t == stored`, a one-argument lookup
that reads state - not isContract(t), not a hook receiving t among others), AND whose SELECTOR / calldata the caller also
chooses (the 0.4 first argument, the encoder's first argument, or a bare bytes value) or which is a delegatecall.
approveAndCall (fixed receiveApproval selector), multicall on address(this), encodeWithSelector(FIXED, ..) do not fire.
Cases ctx_arbcall_cases.py: 5/5 positives (ATN through super, ATN-ish, a forwarding helper, Chainge, delegatecall),
5 negatives clean.

DF_UNTRUSTED_CREDIT (G83) moves from AccessControl to CallToUnknown: "a caller-supplied contract called by the victim,
whose answer the victim then trusts" is dfhl_mech_v1's definition of CallToUnknown (OlympusDao: redeem(fakeToken) burns
on the fake token and pays `token_.underlying()`), not a missing caller check. acc_interproc_anchor.VULN_TYPE maps
both pids to the CallToUnknown anchor type; label_emit.ANCHOR_ONLY gains DF_ARBITRARY_CALL.

Fixes found by reading (cve and DAppSCAN dev; DAppSCAN hold not read):
  * below every G83/G84 detector: a sender comparison that only CHOOSES A PATH guards nothing - DSToken's
    `if (src != msg.sender) { _approvals[src][msg.sender] -= wad; }` reached through `require(super.transferFrom(..))`
    marked ATN's custom-fallback transferFrom as guarded. Now an `if` whose condition compares the sender with != only
    and whose branches do not stop the call is not a guard (require / `if (..) throw` / `if (msg.sender == owner) {..}`
    still are). Effect on AccessControl anchors: Salzano +2 new on non-gold functions, others unchanged.
  * a credit that lands in the untrusted token's OWN namespace is harmless (depositing a fake token credits only the
    fake token): keys now follow internal helpers (`balanceAdd(token, msg.sender, v)`) and storage pointers
    (`TokenInfo storage t = tokenInfo[erc20]; t.balances[msg.sender]`), and paying out the untrusted token itself
    (`erc20.safeTransfer(msg.sender, ..)`) is not trusting it - OlympusDao still fires (it pays a different token).
  * `_amount.mul(price)` style library calls on uint parameters were already excluded (G85).

Measured (anchor_interproc_measure.py; production pipeline for dfhl):
  dfhl_mech_v1 CallToUnknown, anchor at the exploited entry function: 2 -> 3 of 5 (+OlympusDao; Chainge's existing
    CTU_002 now joined by DF_ARBITRARY_CALL on the call line). Missed: BabySwap (defect in the router that accepts a fake
    factory, entry is takerWithdraw), GYMNET (caller token persisted into a state set, used elsewhere), MintoFinance.
  dfhl_mech_v1 AccessControl: 7 -> 9 of 11 (unchanged by the move); 0 anchors of any class lost.
  cve CallToUnknown: anchor recall 2 -> 3 of 9 (ATN's defect function); DF fires on 1 function, the gold one.
  new CallToUnknown anchors on non-gold functions per 1k: cve 0, Salzano 8 (0.2, numbers only), DAppSCAN 6 (0.3: dev
    Kashi liquidate (open liquidation with a caller swapper; unclear), PoolTogether LootBox executeCalls (anyone may make
    the box call anything - plausibly real); hold 4, Tempus, unread), SmartBugs 0.
Shipped with the G85 family (RULES_ACC_INTERPROC, anchors only).

## G87 (2026-12-15) - the data-flow family at the label layer; two cross-contract mechanisms from dfhl_mech_v2

Label policies for the DF pids measured on every benchmark (ext_tools/df_label_policy.py): VOTE (a DF pid counts as a
family) cost cve AccessControl F1 .757 -> .714 and gained no real exploit; SOLO for all pids cost SmartBugs .553 -> .492
and cve -> .687. Per pid: DF_ARBITRARY_CALL labels CallToUnknown at zero cost on the primaries (cve CTU F1 .143 -> .207,
+1 TP: ATN's custom_fallback defect) - SHIPPED (out of label_emit.ANCHOR_ONLY). DF_UNAUTH_MINT alone would lift DeFi v2
AccessControl labels 1 -> 4 of 13 but lowers F1 on cve (.726), Salzano (.272), DAppSCAN (.101) - left to the user.

dfhl_mech_v2 AccessControl misses read: HPAY `setToken(address)` writes `configuration.stakingToken`, a struct declared
in a base in ANOTHER file - acc_v2's ACC_V10_SETTER only knows the file's own state variables; Bazaar
`exitPool(poolId, sender, recipient, ..)` acts for a caller-chosen `sender` with no sender / relayer check.
  DF_UNGUARDED_SETTER  ACC_V10_SETTER's vocabulary over the whole hierarchy and pure struct-member writes, value from an
                       address / contract parameter, unguarded, not initializer, unpaid; yields to DF_GUARDVAR_WRITE
  DF_ACT_FOR_PARAM     an identity parameter (sender/from/owner/account/user/holder, address) handed to an external call,
                       contract funds moved to ANOTHER caller-chosen recipient, no sender comparison of it, no
                       allowance / approval / operator / relayer vocabulary in the function
First cut cost DAppSCAN +26 and Salzano +27 new anchors; read 28 (cve, DAppSCAN dev) - all FPs, four causes fixed:
member writes through an index are ledger slots, not configuration (this also inflated DF_GUARDVAR_WRITE);
guard modifiers whose body is not in the project are recognised by name (`requiresAuth`, `auth`, `isAllowed`, ...);
the setter must write an ADDRESS (uint setters are not the HPAY mechanism); `initialize() { _initialize(..); }`.
Cases ctx_g87_cases.py 2/2 + 9 negatives; all earlier case files unchanged.
Result: dfhl_mech_v2 AccessControl anchor reach 7 -> 9 of 13 (in-sample: both found by reading those incidents);
new non-gold anchors vs G86: cve 13 -> 13, SmartBugs 11 -> 11, Salzano 42 -> 43, DAppSCAN 14 -> 19; production run on v2
loses 0 anchors. Still missed: PLN (approve/transferFrom), ETHFIN (public buyback), Leetswap, XaveFinance (governance).

## G87 note (2026-12-15) - DAppSCAN overlaps a protected set; deciding benchmark changed

LOCAL_RESULTS_FOR_CLOUD_2026-12-15.md (from the local sessions) says sealed_test_v2 = 85 DAppSCAN + 22 ACV projects is
PROTECTED and that SmartBugs / Salzano / cve_v1 are in-sample dev sets. The sealed_test_v2 file list
(external_benchmarks/_runs/sealtest/...) is not on this machine, so the overlap with the DAppSCAN files this session
measured (944) and read (G83-G87 "dev half" FPs, ~100 functions) cannot be checked here. From now on DAppSCAN is not used;
the overlap check belongs to the dataset machine. Deciding benchmark: dfhl_mech_v2. Their model result (C-view v2: AUC 0.27
on GATE98, inverted) and its cause (training positives mostly not the named mechanism) are recorded there, not here.

## G88 (2026-12-15) - Reentrancy by provenance: control handed to the caller, stale state written after

From the local agent-gold result (LOCAL_RESULTS §2): 30 of 41 Reentrancy SAFE verdicts were "fixed or trusted callee", the
two VULN items "control goes to the caller (mint hook / ETH refund to msg.sender) before a flag or balance update".
DF_REENTRANT_HOOK (ctx_interproc_acc), declared before measuring: an unguarded, unlocked (nonReentrant / lock* / mutex)
function hands control to msg.sender or a caller-chosen receiver - value call with gas (`.call{value:}`, 0.4
`.call.value()()`, sendValue, safeTransferETH; not transfer/send), or an ERC721 / ERC1155 / ERC777 receiver hook
(onERC721Received ... through _safeMint / safeTransferFrom / _safeTransfer, by summary when the library is in the
project, by vocabulary when not) - and afterwards writes state that it READ before the hook, the hook call's own
arguments included (Securify's read-before / write-after: the re-entrant call acts on the stale value).
Two bugs below every interprocedural detector found on the way: the visitor never entered an `if` CONDITION (calls in
`if (!(msg.sender.call.value(x)())) throw;` were invisible to all G84-G88 detectors), and a callee modifier handed
msg.sender (Gnosis MultiSig `ownerExists(msg.sender)`) did not guard the call - both fixed; the first made
DF_ARBITRARY_CALL fire on 4 MultiSig submitTransaction in cve until the second was fixed (back to 1 / 1).
Read: cve firings ArtexToken x2 / OpenLongevityPresale (excess-ETH refund to msg.sender with 3M gas, then the cap state
read in the condition is written - the raters' VULN shape), IzubrToken (caller's slot zeroed first, only totalSupply
after - re-entry gains nothing; removed by the read-before rule). Cases ctx_reen_hook_cases.py 4/4 + 7 negatives.
Measured (dev sets): SmartBugs fires 23, 21 gold (P .913, lcb .77); Salzano 30, 24 gold (P .800, lcb .66); no new
anchors (the old rules already anchor these functions). Label: Reentrancy tier A = old A (G67 lowval_user) OR the hook:
F1 SmartBugs .848 -> .866, Salzano .471 -> .490 - both up. dfhl_mech_v2 Reentrancy reach 7 / 12 unchanged; its misses
are read-only (Conic), cross-contract through a controller (EarningFram) or defects in another contract (Predy, unicly).
The hook tier alone is the Reentrancy candidate to send to the local agent-gold gate.

## G89 (2026-12-15) - a second real-exploit benchmark, and what it says; TOD by provenance; 0.5 projects were invisible

dfhl_mech_v2b (dfhl_mech_v2/build_v2b.py): the 2016-2024 README incidents whose PoC has no `Vulnerable Contract` header;
victim inferred from the PoC code. Validated BEFORE use against v2's header victims: "most PoC-called functions" agreed
45 / 120 (refuted - flash pools and pairs win it); rare addresses (<= 2 of 596 PoCs) and no pair / flash / router
vocabulary: 61 same / 19 different / 54 none, precision .76, on CL10 mechanisms 22 / 23. 145 incidents (Reentrancy 19,
AccessControl 13, CallToUnknown 5, TOD 3, IntegerOU 2, DoS 1, OtherLogic 102).
Out-of-sample verdict on the data-flow family: AccessControl anchors v2b 7 -> 7 of 13 with RULES_ACC_INTERPROC on
(v2: 3 -> 9, but those incidents were read while building G85-G87). Reentrancy v2b 5 / 19 either way.
Read the v2b Reentrancy misses: Compound forks (Cream, Rari/Fei, Paribus, Hundred) - their 0.5 multi-file sources did
not even PARSE: ctx_ast ran `solc --ast-json` with the imports blanked, and 0.5 resolves names there. Fixed (fallback:
newest 0.8 parser, parse-only, pragma blanked, `function (` -> `fallback (`, same length). With the code visible, the
borrow paths carry `nonReentrant`: those exploits are CROSS-CONTRACT (another market or the Comptroller re-entered while
each market holds its own lock) - a different mechanism than any single-contract detector here; recorded as a limit.
Hundred's entry function is a proxy stub (CErc20Delegator; Sourcify does not resolve that custom proxy and RPC hosts are
not reachable) - 1 of 49 CL10 incidents, flagged proxy_stub in the benchmark files.
DF_REENTRANT_TOKEN (ERC20 transfer to the caller / a chosen receiver, stale state written after; kept apart from the hook
tier) and ERC667 transferAndCall / ERC777 send(to, amount, data) added to the hook vocabulary: no real-exploit gain;
SmartBugs 0, Salzano +2 / cve +1 new anchors.
DF_SANDWICHABLE_SWAP (TOD; local recommendation "price / amount from manipulable on-chain state, untrusted caller"):
an unguarded router swap / liquidity call whose minimum is literal 0 or computed from a same-transaction quote
(getAmountsOut, getReserves, quote, slot0 ...), not from the caller. Cases ctx_tod_cases.py 5/5 + 2 negatives. Fires 0
times on SmartBugs / cve / Salzano (no DeFi routers there - zero cost, zero evidence); on incidents the maintainers typed
slippage / sandwich / front-run: v2 3 of 5, v2b 0 of 5. Anchor only.

## G90 (2026-12-15) - cross-contract reentrancy: stale state an outsider can read; four bugs below the detectors

DF_STALE_EXPOSED (Reentrancy), declared before measuring, vocabulary from Pessimistic slitherin `pess-readonly-reentrancy`:
a LOCKED function (its own modifier or a callee's) hands control to the caller (strong hook or an ERC20 transfer to the
caller / a chosen receiver), then writes state it read before, and that state is readable from outside the lock - a
public variable, or read by a public / external view or an unlocked public function (through internal callees). The
Compound-fork exploits: market A's borrow is nonReentrant, transfers first and books accountBorrows after; the attacker
re-enters market B / the Comptroller, which read A's stale borrow balance through borrowBalanceStored.
Getting there exposed four faults under every interprocedural detector:
  1. callee locks and callee reads were invisible: new summary events `lock` (callee holds a lock modifier) and `sread`
     (ordered state reads); DF_REENTRANT_HOOK / _TOKEN now treat a callee's lock as a lock
  2. `accountBorrows[b].principal = x` produced NO event since G87b (member write through an index): now a keyed credit
  3. summaries were computed in the DEFINING contract's context: CToken.borrowFresh -> virtual doTransferOut resolved to
     nothing (only CErc20 implements it); summaries are now keyed and resolved per leaf instance
  4. a token transfer ENCODED for a low-level call (SafeERC20 internals; Rari's doTransferOut:
     _callOptionalReturn(abi.encodeWithSelector(T.transfer.selector, to, amount))) was not a transfer: now hook_tok
Cases ctx_stale_cases.py 1/1 + 2 negatives (CEI order; state nobody outside reads); all earlier case files unchanged.
Measured: dfhl_mech_v2b Reentrancy anchors 5 -> 8 / 19 (XSURGE - not read; Rari/Fei, Paribus - read while diagnosing);
v2 7 / 12 unchanged; production run loses 0 anchors. DF_STALE_EXPOSED also fires on 4 Compound forks exploited by price
manipulation (Zenterest, CompoundUni, kTAF, InverseFinance): the transfer-before-booking order is present in every Compound
v2 fork - a latent mechanism, not theirs. Dev sets: SmartBugs / Salzano 0 STALE firings (0.4-era code has no locks);
DF_REENTRANT_TOKEN has cost on cve (6 new non-gold anchors) - anchor only. Still missed: Cream (CEther.sol does not parse),
read-only reentrancy into another protocol (Conic), defects in contracts the benchmark does not hold.

## G91 (2026-12-15) - Reentrancy, next mechanisms: two refuted and removed, one parser fix kept

dfhl_mech_v2b / v2 Reentrancy misses after G90, grouped by mechanism: caller-chosen callee (Orion, BurgerSwap, Penpie),
ERC777 sender hook (N00d), unparsable source (Cream CEther.sol: `byte(..)`), defect in a contract the benchmark does not
hold (SMOOFS, Omni, Hundred proxy, EarningFram, Predy, unicly), read-only into another protocol / flash callbacks (Conic,
Peapods, Barley, CAROL).
  * KEPT ctx_ast 0.5 fallback: `byte` -> `byt_` (same length; the 0.8 parser has no `byte` type). Correctness fix.
  * REFUTED DF_REENTRANT_CHOSEN (an unguarded, unlocked call INTO a caller-chosen contract no state whitelist checks, then
    stale state written). Broad form: v2b 8 -> 9 / 19 at +1085 new non-gold anchors on Salzano (24.9 per 1k) and +221 on
    cve - every `_to.transfer(v)` to a parameter and every interface view counted as handing over control. Narrowed (only
    state-changing calls into a contract-TYPED caller-chosen address, interface mutability looked up, no ETH transfer/send):
    Salzano +1, but v2b 8 -> 8 - Orion, BurgerSwap, Penpie still missed. No gain -> removed.
  * REFUTED the ERC777 sender hook (transferFrom(msg.sender, ..) hands control to `from` through tokensToSend): N00d still
    missed, cve +2 new non-gold anchors. Removed.
v2b Reentrancy stays 8 / 19 (G90); all case files back to their G90 state.

## G92 (2026-12-15) - the remaining Reentrancy misses are outside the entry function; a system-level measure with a control

Read: Orion `createPair` and Penpie `createYieldContract` are the attacker's SETUP steps (the re-entered code is Orion's
exchange / Penpie's staking); BurgerSwap's entry is a stateless router (the broken invariant is in DemaxPair.swap). With
SMOOFS / Omni (hook receivers), Hundred (proxy), EarningFram (controller), Predy, unicly, nearly every remaining v2/v2b
Reentrancy miss has its defect in ANOTHER contract than the entry function - the entry-function unit cannot score them.
dfhl_mech_v2/system_reach.py: unit = every verified contract at the PoC's rare addresses (build_v2b's validated filter,
Sourcify cache); a detector reaches an incident when it fires anywhere in that system. Control: the 203 OtherLogic incidents
measured the same way - bigger systems carry more anchors by chance, so only the LIFT counts.
  DF_ARBITRARY_CALL 6.2 (7/11), DF_ACT_FOR_PARAM 3.9, DF_STALE_EXPOSED 3.5 (7/31), DF_THIRDPARTY_SPEND 2.6,
  DF_UNAUTH_MINT 2.3, DF_GUARDVAR_WRITE 2.2, DF_REENTRANT_HOOK 2.2, DF_UNGUARDED_SETTER 2.0, DF_UNTRUSTED_CREDIT 2.3,
  DF_UNAUTH_PAYOUT 0.5, DF_REENTRANT_TOKEN 0.4, DF_UNVALIDATED_CALLBACK 0 (its incidents are typed input validation).
Removed from the anchors: DF_REENTRANT_TOKEN (lift 0.4, no real reentrancy entry reached, cve cost). DF_UNAUTH_PAYOUT stays
despite 0.5 - it alone reaches Pledge, YodlRouter and SwarmMarkets at the entry (the yardstick's reach veto); it is the
first candidate to grade rather than keep flat. The class-level union adds little (Reentrancy 1.3, AccessControl 1.4):
signal lives in the specific provenance detectors, not in "any data-flow anchor".

## G93 (2026-12-15) - read-only reentrancy into another protocol

DF_READONLY_PRICE (Reentrancy), declared before measuring, vocabulary from ChainSecurity's Curve read-only reentrancy
advisory (2022) and Balancer's disclosure (2023): a public / external function - views included, the price is usually
read in an oracle's view - reads a pool view that is inconsistent while the pool is inside a callback (Curve
get_virtual_price / calc_withdraw_one_coin, Balancer getRate / getPoolTokens, at the protocol's own arity) from another
contract, and nothing in the hierarchy trips the pool's lock first (withdraw_admin_fees, claim_admin_fees,
remove_liquidity, ensureNotInVaultContext, manageUserBalance, checkReentrancy). Built in Project.readonly_price (views are
outside analyse_contract's state-changing pass). Cases ctx_readonly_cases.py 2/2 + 3 negatives.
First cut fired on 4 cve crowdsales: `exchangeRate.getRate("ETH")`, a custom one-argument oracle, is not Balancer's
zero-argument getRate() - fixed by checking the arity: cve 4 -> 0 new anchors, Salzano 1 -> 0.
Measured at the system level (system_reach.py; the 6 incidents the DeFiHackLabs maintainers typed read-only reentrancy -
Conic, Sturdy, Sentiment, dForce, MidasCapital, Market - most of them lack a header victim, so they are added here as a
separate group): 2 / 6 read-only systems, 1 / 203 OtherLogic control systems, 0 / 31 ordinary Reentrancy systems - a
specific detector for its own mechanism. With DF_REENTRANT_TOKEN removed (G92) the Reentrancy family's lift over the
control rose from 1.3 to 2.8 (control 51 -> 23 systems).

## G93 note (2026-12-15) - the four read-only misses are missing oracle source, not detector misses

Read per incident (system contracts at the PoC's rare addresses, Sourcify): Sturdy and Sentiment - the oracle code reading
Balancer getPoolTokens / getRate is present and DF_READONLY_PRICE fires; Conic (3 of 5 addresses without source), dForce
(the wstETH-CRV oracle address has no source), MidasCapital (6 of 8 without source, only Comptroller / Delegator held),
Market (5 of 8 without source) - the contract that reads the Curve / Balancer view is not available, so no detector can
see it. On every system where the oracle code is available: 2 / 2. Etherscan is not reachable from this environment;
completing these systems belongs to the dataset machine. `get_dy` (present in Conic's code) was not added to the view
vocabulary: every router quotes with it, and it would trade the control group's 1 / 203 for noise.

## G94 (2026-12-15) - the remaining Reentrancy systems, read; ERC777 sender hook kept at the system level

System-level triage of all 31 Reentrancy incidents (dfhl_mech_v2/system_reach.py data): 10 reached; of the 21 others,
3 have no usable source (Bizness none, Predy / Hundred proxy only) and the rest were read for mechanism:
  Revest - FNFTHandler.mint is onlyRevestController; the re-entered code is the Revest controller (not held).
  JAY - attacker NFT contract in buyJay, price from address(this).balance (no stale state variable) - other mechanism.
  LendfMe (imBTC), Cream (AMP), N00d - ERC777 tokensToSend on `from` = the caller during transferFrom, balances booked after.
  SpankChain - the token was STORED by the attacker in an earlier transaction (createChannel(.., _token)), then called.
Two detectors, declared before measuring:
  DF_ERC777_SENDER  transferFrom / safeTransferFrom(from = msg.sender or a parameter, ..) hands control to `from`
                    (ERC777 tokensToSend), state read before is written after, no lock (own or callee).
                    G91 rejected the same idea at the ENTRY level (N00d's bar is not held); at the system level:
                    5 / 31 Reentrancy systems, 11 / 203 control (lift 3.0); dev cost cve +3, Salzano 0. KEPT.
  DF_REENTRANT_STORED  a call into a storage field (`token`, `Channels[id].token`) that an unguarded public function
                    assigns from a parameter. 3 / 31 vs 16 / 203 (lift 1.2), +466 Salzano / +51 cve anchors. REMOVED.
Cases ctx_g94_cases.py (LendfMe shape + 2 negatives). Reentrancy family over systems: 10 -> 14 / 31 (.45) vs control .16
(lift 2.8); read-only group 3 / 6.

## G95-G96 (2026-12-15) - unlocked flash loans; storage pointers were invisible

Per-incident system reading after G94: DF_ERC777_SENDER's 5 systems were CloberDEX, SpankChain, Peapods, Barley, NBLGAME -
NOT the ERC777 incidents themselves (LendfMe, N00d, Cream): part of its lift was coincidence. PoC authors' own comments:
Peapods / Barley re-enter bond() from flash()'s callback; NFTTrader / Game hand control to a STORED counterpart / bidder
(the stored-callee idea was refuted in G94); SumerMoney / Omni / SMOOFS sit behind proxies or in contracts not held.
G95 DF_FLASH_UNLOCKED (Reentrancy): an unlocked function calls a flash / swap callback (callback, onFlashLoan,
executeOperation, receiveFlashLoan, uniswapV2Call, pancakeCall, uniswapV3FlashCallback) on a caller-chosen receiver while
another unlocked public function prices / mints against address(this)'s balance. Systems: 2 / 31 (Peapods, Barley),
0 / 203 control. The callback selectors were first added to the shared hook vocabulary and made DF_STALE_EXPOSED fire on
every UniswapV2Pair.swap (locked, uniswapV2Call to `to`, reserves public): control 13 -> 85 / 203 - kept to FLASH_SEL,
used by DF_FLASH_UNLOCKED only.
G96 (below every detector): LendfMe's supply writes through `Balance storage balance = supplyBalances[u][a];
balance.principal = ..` - a storage-POINTER local; writes and reads through it produced no event. Aliases are now tracked
(declaration with storage location `storage` whose initialiser names a state variable): reads are `sread` of the target,
member / index writes are keyed credits of it. Effect: DF_ERC777_SENDER 5 -> 7 / 31 (lift 3.0 -> 3.8); DF_STALE_EXPOSED
control 13 -> 19 (lift 3.5 -> 2.4) - it now also sees pointer writes in other systems. Reentrancy family over systems
14 -> 16 / 31 (.52) vs control .19, lift 2.8. Dev sets and entry-level reach unchanged. Cases ctx_g94_cases.py 3/3
(incl. the pointer shape) + 4 negatives.

## 2026-12-15 - ungated candidates no longer emit labels

Per the user / Codex constraint ("candidates emit no label / train until the local gate"), DF_ARBITRARY_CALL (labelled
CallToUnknown since G87) and DF_REENTRANT_HOOK (lifted Reentrancy to tier A since G88) are back in label_emit.ANCHOR_ONLY.
Labels return to their pre-G87/G88 values: cve CallToUnknown F1 .143, SmartBugs Reentrancy[A] .848, Salzano .471. Both stay
anchors and are in CLOUD_CANDIDATES_T1_FOR_LOCAL_2026-12-15.md.

## G98 (2026-12-15) - Reentrancy precision is decided by who controls the called contract (measured; no rule changed)

Question (local session's gate notes: the multi-tool agreement rule failed 2/25, "what decides is who controls the called
contract"): split every function where a Reentrancy finding fires (production run v17) by the provenance of its call targets.
Numbers only, SmartBugs and Salzano being numbers-only sets; Salzano without its smartbugs_curated partition (duplicate).
Function level, TP = gold Reentrancy.
- The rules' own provenance suffix (REEN_V10_R1@<target>):
  - call.user (ETH-forwarding call to the user): SmartBugs 27 / 28 (.96).
  - admin callee (typed.admin, typed.admin.via, call.admin*): SmartBugs 0 / 24; Salzano 7 / 1,041 (.007), about 64% of
    Salzano's Reentrancy firings.
  - 2300-gas / LATELOCK / CEI_TOKEN (REE_V12_TWO_XFER, REEN_V10_LATELOCK, REE_V11_CEI_TOKEN): SmartBugs 1 / 31; Salzano 4 / 539.
  - CALLONLY: SmartBugs 0 / 53 (37 of its firings sit in unchecked_low_level_calls files, which carry no Reentrancy label);
    Salzano 22 / 184.
- An independent AST classifier (scratchpad reen_prov.py; intraprocedural: target = msg.sender / parameter / user list /
  anyone-settable state / admin-set state / constant, and forwarding call vs send/transfer):
  - SmartBugs gold: 27 / 31 are a forwarding call to msg.sender (cell precision .90). Every other cell: 3 TP / 113 firings.
  - send/transfer to msg.sender: SmartBugs 0 / 24, Salzano 0 / 128.
- Real exploits (dfhl v2 + v2b, 31 Reentrancy incidents, runs v2_on12 / v2b_on10): none is reached only by admin-callee
  pids. One (SumerMoney) is reached only by REE_V11_CEI_TOKEN, so CEI_TOKEN cannot go without a replacement.
- Salzano's Reentrancy label is broader than DEF: 9 / 47 of its gold functions call out only through 2300-gas
  send/transfer, which DEF (build_kit) excludes. Salzano is therefore not a DEF-consistent precision check for this class.
- Not shown here: 16 / 31 real exploits have no v10 Reentrancy anchor at all. Provenance speaks to precision, not recall.
- Hypothesis (not verified): the 1,067 Salzano firings in functions with no direct external call are calls through
  internal helpers (the rules' `.via` suffix says so for 553+); the AST classifier is intraprocedural.
Candidate change (NOT applied; needs a fresh test): take the admin-callee pids out of the Reentrancy anchor set, or put them in
their own tier. Expected: -24 SmartBugs / about -1,000 Salzano anchors, at most -7 Salzano gold (broader definition),
0 real exploits. Fresh test: the wave-2 agent labels' `trusted_callee` tag (PREREG_agent_labels_v1 A9). Prediction written
before wave 2 is rated: CLOUD_PREDICTION_REEN_TRUSTED_CALLEE_2026-12-15.md.

## G99 (2026-12-15) - Reentrancy "no direct call" firings; DoS gold on Salzano is mostly caller-supplied loops (measured; no rule, label, model or threshold changed)

Numbers only (SmartBugs / Salzano are numbers-only sets); Salzano without its smartbugs_curated partition. Scratchpad scripts:
reen_prov2.py (G98's classifier plus internal calls followed 3 levels, a helper's parameter taking the caller's argument
provenance) and dos_prov.py (loop bound class and in-loop recipient), unit-checked on a hand-written contract (6 / 6 bounds).

Reentrancy (G98's open hypothesis: the firings in functions with no direct external call are calls through internal helpers):
- After internal calls are followed 3 levels, 938 of the 1,067 Salzano firings still have no external call (849 of them from
  admin-callee pids). The helper hypothesis explains at most 129 / 1,067. Mostly refuted.
- 540 of the 938 contain a high-level call on a contract-typed state variable, which the classifier does not type:
  `transfer` on a token 267, `getPrice` and oracle configuration calls about 150. These are token / oracle addresses
  (the G98 admin-callee picture). Whole block: 2 TP / 1,067.
- 389 of the 938 are not explained.

DoS (loop bound: who can grow it; DEF: VULN if someone can make the function unusable for OTHERS; reverts that only hurt the
caller are not DoS). Salzano, 225 gold DoS functions among the resolved ones:
| loop bound | functions | gold | gold rate | rule P |
|---|---|---|---|---|
| a parameter of the function (caller-supplied) | 465 | 136 (60% of gold) | .29 | .32 |
| admin-grown state array | 148 | 28 | .19 | .19 |
| anyone-grown state array (DEF's core case) | 42 | 5 | .12 | .12 |
| constant | 134 | 12 | .09 | .11 |
In-loop call that reverts on a parameter-array element: 28 / 43 gold (.65). Rules firing most in the parameter cell: GAS_002 308
(112 gold), DOS_005 108 (53). SmartBugs has 6 gold DoS functions, too few to read.
- Reading (limited): Salzano's DoS label is mostly batch / airdrop loops over a caller-supplied array, which DEF does not count
  when only the caller's own transaction fails. Like Reentrancy (G98, 9 / 47 send-only gold), Salzano is not a
  DEF-consistent DoS check.
- Hypothesis (not checked here, trainset not in this container): many of the 363 old DoS positives are such loops, and they
  may hold part of the 71 known not-real DoS labels.
- For wave 2 (A9): tag `param_bounded_loop` held as its own sub-label, not merged into DoS or DoSGas.
  - Rater definition: CLOUD_DOS_PARAM_BOUNDED_LOOP_DEFINITION_2026-12-15.md.
  - Prediction: CLOUD_PREDICTION_DOS_PARAM_BOUNDED_2026-12-15.md. Like CLOUD_PREDICTION_REEN_TRUSTED_CALLEE_2026-12-15.md, it is
    NOT given to raters (anchoring).

## G100 (2026-12-15) - why G70's "PRIV_FUNDS only if unguarded" lost 14 Salzano golds: an EOA check read as an access check (measured; no rule changed)

G70 reverted "ACC_V11_PRIV_FUNDS votes only if unguarded" because Salzano lost 14 golds "that carry a require(msg.sender == ...)
check". Re-running G69's own gate (ext_tools/acc_funds_context.gates, G1) on the v17 PRIV_FUNDS firings (Salzano without its
smartbugs_curated partition; numbers only):

| G1 verdict | `tx.origin` in function | gold | non-gold |
|---|---|---|---|
| guarded | no | 2 | 916 |
| guarded | yes | 14 | 3 |
| unguarded | - | 10 | 485 |

All 14 tx.origin golds have exactly one tx.origin comparison shape, `msg.sender == tx.origin`: AST, 15 / 15 comparisons, in 14
distinct files. That is an "only externally-owned accounts" check, not a comparison with stored authority. GUARD_BODY matches
`require(msg.sender ==` and counts it as an access check. Root cause of the revert: the guard regex, not the idea.
- With an EOA-aware guard, so that `msg.sender == tx.origin` is not a guard:
  - PRIV_FUNDS on really guarded functions: Salzano 2 / 918, SmartBugs 0 / 40.
  - "Vote only if unguarded" keeps 24 of 26 Salzano TPs; the rule's own precision goes from .018 (26 / 1,430) to about .047
    (24 / 512). These are dev-set estimates, not a fresh test.
- Salzano's AccessControl label is not DEF-consistent (scratchpad ac_prov.py, an AST guard x action classifier, unit-checked on a
  hand-written contract):
  - unguarded owner/admin write (DEF's core case): 0 / 209 gold;
  - real tx.origin authorization (SWC-115, VULN under DEF): 0 / 14 gold, while EOA-check-only payouts are gold.
  - Without reading, I cannot tell how much of the 0 / 209 is a classifier miss.
- SmartBugs agrees with DEF:
  - unguarded owner write 7 / 21; unguarded delegatecall / upgrade 3 / 3; unguarded selfdestruct 2 / 2;
  - tx.origin authorization 2 / 2; guarded functions 1 / 241 gold.
- Candidate change (NOT applied; needs a fresh test):
  1. GUARD_BODY / G1 must not count `msg.sender == tx.origin`.
  2. Re-measure G70's unguarded vote on cve, SmartBugs and Salzano; DAppSCAN is suspended.
  - Fresh-test prediction (not for raters): CLOUD_PREDICTION_ACC_PRIV_FUNDS_GUARDED_2026-12-15.md.

Notes on G98 / G99 (process, recorded against myself):
- G98 overlaps G70: the Reentrancy LABEL already needs a value-carrying call to a USER-chosen callee plus a later state write
  (G70, SmartBugs .848). G98 adds only the anchor-level picture (admin-callee anchors) and the dfhl check. I measured before
  reading G69/G70, against the charter's "read before fixing".
- The `trusted_callee` prediction (CLOUD_PREDICTION_REEN_TRUSTED_CALLEE, commit 119a0a6, 13:52 UTC) was written AFTER the wave-2
  labels were committed (A10–A12 13:08 UTC, A13 13:16 UTC), blind to them but not before rating. A13 counts:
  - `trusted_callee` 4 VULN / 150 (.027, one-sided CP 95% upper bound .060);
  - `caller_control_before_update` 6 / 19 (.316); Fisher one-sided p = .00014.
  - This is a blind check, not a preregistered confirmation, and it is partly definitional (DEF excludes trusted callees).
- `param_bounded_loop` (G99) reached the branch after wave 2 was rated. It can only lock the taxonomy of later DoS kits.

## G101 (2026-12-15) - CoinFabrik solidity-rnd ingested as a candidate natural audit source; gross 81 collapses to 1 TARGET_MATCH candidate (0 trainable yet)

Scope change: project owner authorized downloading/ingesting data. Ingested CoinFabrik/solidity-rnd (commit efd7094, repo MIT) as a
NATURAL, function-level, human-audit source. No third-party source committed (upstream licenses are mixed and include BUSL-1.1 and
UNLICENSED); only derived metadata + fn hashes + provenance, under pick_by_class/ext_datasets_v1/coinfabrik/. Rules run in this
container; neural TRAIN does NOT (no torch/GPU and the real trainset_v1/splits are not here - a 132-row fixture only). No rule changed.

Gross -> usable (the charter's "do not count findings as function labels"):
- logic.json: 81 findings. CL10 raw map: AccessControl 28, IntegerOU 9, DoS 7, TOD 1, OtherLogic 36.
- With full function localization (file + function + line span + patched counterpart): 19 fix-pairs.
- Anchor smoke on the 19 (rules only): AccessControl 1 FIRE_SAMECLASS (DF_UNAUTH_PAYOUT) / rest MISS; IntegerOU 5 MISS (1 cross-class
  DF_UNAUTH_PAYOUT fire); DoS 1 cross-class fire; OtherLogic 11 MISS. (An earlier 3/8 PARSE_FAIL was my harness bug: glob matched an
  `abi/contracts/X.sol/` artifact directory; fixed by excluding abi/artifacts/node_modules/test and requiring isfile.)
- Derived status (raw labels kept immutable; derived fields separate; NEEDS_HUMAN_REVIEW is never SAFE and never trained):
  TARGET_MATCH 1 (CANDIDATE, train_eligible=false: rule-agreement is not independent gold, overlap vs train/protected UNKNOWN, no human adjudication), OUT_OF_SCOPE_ADMIN_RISK 5, NEEDS_HUMAN_REVIEW 75.
  Correction (after bridge review): derived_train_eligible was set true for the lone TARGET_MATCH; that contradicted "overlap UNKNOWN + no human adjudication" and treated the project rule firing as gold. Set to false; it is a candidate, not trainable, until the formal dedup and a human pass.

Root cause of the low AccessControl yield (definition mismatch, not a rule bug; cf. G69/G100): of 28 "Access control"-family findings,
15 are "Excessive Privilege / Highly Permissive Owner / Coarse-grained" = CENTRALIZATION, which DEF excludes ("the admin could rug").
Five of those parsed with a FULL fix-pair carry an owner/role guard IN CODE (onlyOwner/onlyRole/hasRole on the flagged function) -
code-proven admin-only -> OUT_OF_SCOPE_ADMIN_RISK with evidence (file/fn/line/guard). The remaining access-family entries are
NEEDS_HUMAN_REVIEW; not auto-marked negative. The one rule-confirmed missing-check (no guard, DF_UNAUTH_PAYOUT fires) is the lone
TARGET_MATCH.

Worked case - FunnelFactory::deployFunnelForToken (generic.json, raw Reentrancy, lines 36-38; funnel-contracts is MIT):
call chain deployFunnelForToken -> _deployFunnel -> Funnel.initialize -> computeDomainSeparator -> name() -> _baseToken.staticcall("name()").
The audit's Reentrancy label is CEI-based (external call before the deployments[] write). But the external call is a STATICCALL
(Funnel.sol:73, read-only; a stateful reentry would revert), initialize is one-shot (Funnel.sol:60 `initializer`), and double-deploy
is blocked by CREATE2 cloneDeterministic + the mapping check (test testDeployFunnelForTokenRevertsIfAlreadyDeployed). No PoC exists;
the patch only reorders write-before-initialize (CEI hardening), which does not prove the original was exploitable. Verdict: keep source
label Reentrancy, DEF label NEEDS_HUMAN_REVIEW / UNCONFIRMED, not trained. The project's Reentrancy rule does NOT fire here, which is
CORRECT abstention (G70/G98 require a value call to a user-chosen callee + later state write + no lock; a staticcall name() does not
qualify) - NOT a rule defect; DF_UNAUTH_PAYOUT and the Reentrancy rule are left unchanged. Full case:
pick_by_class/ext_datasets_v1/coinfabrik/case_FunnelFactory_reentrancy.json.

Open follow-ups (not done, logged not to over-claim): read the 5 IntegerOU and 1 DoS full-fix-pair MISSes case-by-case to split
rule-miss vs label-mismatch vs parser-unsupported; adjudicate the 11 access-family NEEDS_HUMAN_REVIEW with a human; run the formal
dedup of the 19 fn hashes against hashes_v1 + protected sets (not possible in this container).

## G101 addendum (2026-12-16) - read each IntegerOU/DoS full-fix-pair MISS; all label-mismatch, no rule bug; handoff to local

Per owner request, read each IntegerOU (5) and DoS (1) full fix-pair that MISSed the anchor smoke:
- IntegerOU idx20 (LITTVesting _executeVesting, 0.8.17), idx21 (PreStaking _calculateVestingTokens, 0.8.17 view), idx23
  (XARDMStaking deposit, 0.8.19 - first-depositor/inflation share attack), idx25 (DeedzCoin _transferSupplierRole, 0.8.18, safeAdd),
  idx55 (BasicMarket withdrawVerificationReward, ^0.8.7 - MarketLib math): all are >=0.8 CHECKED arithmetic (reverts, not wraps);
  the findings are logic/precision/inflation errors, NOT DEF IntegerOU wraps. label-mismatch, not a rule miss. The IntegerOU rule
  correctly abstains. DEF IntegerOU positives from CoinFabrik full fix-pairs = 0.
- DoS idx73 (same BasicMarket function): DoS mechanism not confirmable from the body (needs MarketLib + audit rationale); the anchor
  fired DF_UNAUTH_PAYOUT (AccessControl), not DoS. NEEDS_HUMAN_REVIEW, not a confirmed DoS rule miss.
- Data-quality (span-field): logic.json `lines` is audit-report numbering, not source lines; 2/19 full fix-pairs (idx20, idx21) have
  spans past EOF, so their smoke MISS was spurious. Manifest now carries `resolved_lines` (function-name localization) and
  `lines_reliable`. No rule changed (IntegerOU/DoS rules abstain correctly on non-DEF findings).
Handoff: pick_by_class/ext_datasets_v1/coinfabrik/HANDOFF_LOCAL.md states CoinFabrik yields 0 train-eligible rows; the local/formal
agent must pass formal dedup (vs hashes_v1 + protected) and human adjudication before any row trains. Cloud cannot train (no
torch/GPU/trainset).

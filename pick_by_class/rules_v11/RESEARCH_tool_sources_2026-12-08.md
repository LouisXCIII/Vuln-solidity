# Nghiên cứu mã nguồn bộ rule của 7 công cụ — cái gì dùng được, cho lớp nào

Ngày: 2026-12-08. Đọc **mã nguồn detector thật**, không phải paper.
Clone depth-1 vào `/home/user/<owner>/<repo>` (ngoài repo này, không commit theo).

---

## 0. Giấy phép — đọc phần này trước khi dùng bất cứ gì

| nguồn | giấy phép | dùng được tới đâu |
|---|---|---|
| crytic/slither | **AGPL-3.0** | **chỉ đọc predicate.** Copy code ⇒ dự án của anh phải mở mã *cho cả người dùng qua mạng* |
| Cyfrin/aderyn | **GPL-3.0** | chỉ đọc predicate |
| Picodes/4naly3er | **GPL-3.0** | chỉ đọc predicate |
| trailofbits/semgrep-rules | **AGPL-3.0** | chỉ đọc predicate |
| **Ackee-Blockchain/wake** | **ISC** | **adapt code được**, chỉ cần giữ dòng bản quyền |
| **Consensys/mythril** | **MIT** | **adapt code được** |
| **eth-sri/securify2** | **Apache-2.0** | **adapt code được** (cần ghi NOTICE) |

Bốn trong bảy là copyleft. **Ba nguồn permissive (Wake / Mythril / Securify2) lại
đúng là ba nguồn chứa thứ cần nhất** — nên may mắn là ràng buộc này không cản việc chính.

Nguyên tắc tôi áp dụng: với nguồn copyleft chỉ lấy **sự kiện kỹ thuật** ("SWC-104 phải
tính cả boolean của ERC-20") rồi tự viết lại; với nguồn permissive có thể chuyển thể
trực tiếp, ghi nguồn.

---

## 1. TOD (lớp yếu nhất: L1 0.315) — Securify2, Apache-2.0

Đây là phát hiện giá trị nhất. Securify2 định nghĩa TOD **bằng dataflow**, và định
nghĩa đó cài được trên DFG mà pipeline đã dựng.

`patterns/abstract-tod-pattern.dl` + `tod-amount.dl`, rút gọn:

```
applicable(call)  :- externalCall(call), callValue(call, amount), amount != 0
violation(call)   :- applicable(call), dependency(call, dep), mustDependOnState(dep)
maybeViolation(c) :- applicable(c), dependency(c, dep), mayDependOnState(dep)

mustDependOnState(x) :- dataflow.isDerivedFrom(x, load),
                        storageAnalysis.mustDependOnPrecedingTransaction(load)
mustDependOnState(x) :- dataflow.isDerivedFrom(x, balance)
```

và primitive cốt lõi, `analysis-storage.dl:44`:

```
mustDependOnPrecedingTransaction(load) :- accessPrecedingStore(load, _),
                                          !mayNotDependOnPrecedingTransaction(load)
mayNotDependOnPrecedingTransaction(load) :- accessPrecedingStore(load, store),
                                            programFlow.mayPrecede(store, load)
```

**Diễn giải:** TOD là *một external call mà giá trị (hoặc việc có thực thi hay không)
được dẫn xuất từ một storage load mà một giao dịch TRƯỚC có thể đã ghi* — tức ô storage
đó có người ghi ngoài đường thực thi hiện tại.

Ba điều này khớp đúng với kiến trúc của anh:

1. **Cần DFG, không cần regex.** Đây là xác nhận độc lập cho kết luận đã đo của chúng ta:
   hai luật TOD text tổng quát hoá được cho **+0 ca** trên cả ba split
   (`RESULTS_tod_reentrancy_v11`, §2). Không phải làm chưa đủ — sai công cụ.
2. **Có sẵn hai tầng `must` / `may`** → ánh xạ trực tiếp sang tier B / tier C của anh.
3. **Primitive cần dựng chỉ có một**: với mỗi biến storage, tập các hàm **public/external
   ghi được** nó. Pipeline đã có AST + DFG nên dựng được; đó là một bảng
   `storage_var -> {public writers}` ở cấp contract.

**Việc cần làm:** `TOD_V12_DFG` — anchor tại external call có `value != 0` (hoặc có điều
kiện thực thi) mà toán hạng dẫn xuất từ một storage load thuộc bảng trên. Tier B nếu
`must`, C nếu `may`.

---

## 2. UnusedReturn / `EXC_007` (recall 0.761 → **0.010** trên DAppSCAN) — Wake, ISC

Gap này có nguyên nhân cấu trúc, không phải thiếu từ khoá.

`wake_detectors/unchecked_return_value.py` làm **ngược** cách của anh:

```
có_giá_trị_trả_về = not (type là Tuple rỗng)
bị_bỏ_qua = leo chuỗi parent tới ExpressionStatement mà KHÔNG đi qua:
    Assignment | FunctionCall bao ngoài (truyền làm tham số) | FunctionCallOptions
  | điều kiện của Conditional | index của IndexAccess | biên của IndexRangeAccess
  | UnaryOperation ++/--/delete
  | (TryStatement có clause thành công KHÔNG khai báo parameters ⇒ vẫn là bỏ qua)
=> cảnh báo
```

rồi mới **phân hạng theo loại call**:
- selector `a9059cbb` (`transfer(address,uint256)`), `23b872dd` (`transferFrom(...)`)
  → impact **HIGH**
- `.call` / `.send` / `.transfer` / `.delegatecall` / `.staticcall` → impact **MEDIUM**

**Vì sao cái này chữa đúng chỗ:** `EXC_007` của anh **liệt kê danh sách call**
(`.send/.call/.delegatecall/.callcode`) nên bỏ sót hoàn toàn boolean của ERC-20 — đúng
dạng SWC-104 phổ biến trong mã hiện đại. Wake bắt **mọi** call có giá trị trả về bị bỏ,
rồi phân hạng. Điều này cũng giải thích sự đảo vai đã đo: `RET_001` (làm theo kiểu
"giá trị bị bỏ") được 49 TP trên DAppSCAN còn `EXC_007` chỉ 1 TP.

Bản Apache-2.0 tương đương, `securify2/patterns/unhandled-exception.dl`, thêm một điều
kiện mà Wake không có và nên lấy:

```
compliant(call) :- successFlag(flag, call), branchingCondition(cond, branching),
                   programFlow.mustFollow(branching, call),
                   dataflow.isDerivedFrom(cond, flag)
```

tức: **chỉ coi là đã kiểm tra nếu cờ thành công thực sự chảy vào một điều kiện rẽ nhánh
đứng sau call.** Gán vào biến rồi không dùng thì **vẫn là lỗi** — `EXC_007` và `RET_001`
hiện không phân biệt được chuyện này.

**Việc cần làm:** viết lại `EXC_007` theo cấu trúc "có return value + bị bỏ" (AST thuần,
**không cần DFG**), phân hạng ERC-20 → B, low-level → C. Đây là **thay đổi rẻ nhất và
giá trị cao nhất** trong cả file này.

---

## 3. AccessControl (L1 0.566 sau v11) — Securify2 `unrestricted-write.dl`, Apache-2.0

```
applicable(store)  :- storageMutation(store), !inConstructor(store)
compliant(store)   :- ( storeIndex(store, i), dataflow.isDerivedFrom(i, msgSender) )
                    ; infoflow.instrMustDependOn(store, msgSender)
violation(store)   :- applicable(store), !maybeCompliant(store)
```

**Diễn giải:** một ghi storage là *có kiểm soát truy cập* khi và chỉ khi nó được **khoá
bằng** `msg.sender` (ghi vào `balances[msg.sender]`) **hoặc** phụ thuộc điều khiển vào
một phép kiểm `msg.sender`. Mọi ghi khác là vi phạm.

So với `acc_v11.is_guarded` của anh (tìm modifier `only*` và so sánh `msg.sender` bằng
text): định nghĩa này **đúng chiều** và không cần đoán tên modifier. Nó cũng giải thích
vì sao `ACC_V11_ACCT_WRITE` thất bại (0 TP / 1,357 FP): nó bắt "key là address parameter",
còn điều kiện đúng là "**không** phụ thuộc `msg.sender`" — hai cái không tương đương, và
cái sau cần infoflow chứ không phải khớp chữ.

**Việc cần làm:** `ACC_V12_UNRESTRICTED_WRITE` dựa trên DFG: ghi storage ngoài constructor,
không phụ thuộc điều khiển vào phép kiểm `msg.sender`, không keyed bằng `msg.sender`.
`must` → B, `may` → C.

---

## 4. Read-only reentrancy — không công cụ nào làm

Grep `read.only.reentran|readonly.reentran` trên Slither, Wake, Aderyn, 4naly3er:
**không khớp một kết quả nào.** Slither có `reentrancy_read_before_write.py` nhưng đó là
chuyện khác (đọc trước ghi trong cùng hàm).

Nên việc `REE_V11_RO_VIEW` thất bại ở lift **1.1** (`RESULTS_tod_reentrancy_v11` §1d)
**đúng bằng mức state-of-the-art**, không phải làm kém. Bỏ tham vọng này khỏi vòng hiện
tại; nó cần phân tích liên hàm (ai gọi hàm view đó) mà chưa tool nào triển khai.

---

## 5. Từ vựng 0.8.x còn thiếu — danh mục detector của Aderyn (GPL, chỉ lấy tên)

Aderyn viết cho Solidity hiện đại; danh sách high-severity của nó là **bản đồ từ vựng**
mà bộ rule 0.4.x của anh đang thiếu. Những cái ánh xạ vào CL10:

| detector Aderyn | lớp CL10 | anh đã có? |
|---|---|---|
| `arbitrary_transfer_from` | AccessControl | **không** |
| `eth_send_unchecked_address` | AccessControl | một phần (`PRIV_FUNDS`) |
| `delegate_call_unchecked_address` | AccessControl / CallToUnknown | **không** |
| `unprotected_initializer` | AccessControl | `TOD_V11_FIRST_INIT` (đã bỏ) |
| `tx_origin_used_for_auth` | AccessControl | có (`ACC_013`, `ACC_V11_TXORIGIN`) |
| `selfdestruct` | AccessControl | có (`PRIV_FUNDS`) |
| `reentrancy_state_change` | Reentrancy | có (`REE_V11_CEI_*`) |
| `unchecked_low_level_call`, `unchecked_send` | UnusedReturn | có (`EXC_*`) nhưng hẹp — xem §2 |
| `incorrect_erc20_interface`, `incorrect_erc721_interface` | UnusedReturn | **không** |
| `msg_value_in_loops`, `contract_locks_ether` | DoS / DoSGas | **không** |
| `strict_equality_contract_balance` | DoS | **không** |
| `weak_randomness` | Timestamp | có (`RAND_001`) |
| `const_func_changes_state` | — | ngoài CL10 |

Bốn cái "**không**" đáng nhất: `arbitrary_transfer_from`,
`delegate_call_unchecked_address`, `msg_value_in_loops`, `strict_equality_contract_balance`.

---

## 6. Cảnh báo về kỳ vọng — hai điều phải nhớ

**6a. Các công cụ này mạnh về TỪ VỰNG, không mạnh về ĐỘ CHÍNH XÁC.** Trên cùng bộ 60
contract có nhãn người (Oss & Budde, xem `rules_v10/RESEARCH_tools_part2` §0):
Slither/Mythril/Remix đạt precision **.19/.22/.19** cho unchecked-return-value và
**.05/.07/.03** cho reentrancy; 92% flag của chúng là FP. **Lấy từ vựng của chúng, đừng
lấy ngưỡng của chúng.**

**6b. Nghiên cứu này chỉ chữa được 44% vấn đề.** Phân rã đã đo: **56% miss của anh là
SAI LỚP**, không phải không tìm thấy (`RESULTS_rules_v11_full` §9, L2 0.807 vs L1 0.560).
Thêm detector chỉ chữa 44% "không có anchor nào". Phần 56% kia là bài toán **phân biệt
lớp trong vùng đã tìm được** — việc của model trên slice, không công cụ nào ở trên giải
hộ được. **Đừng kỳ vọng file này đưa DAppSCAN L1 từ 0.56 lên 0.9.**

---

## 7. Thứ tự nên làm, theo tỉ lệ giá trị / công sức

| # | việc | lớp | cần gì | giấy phép | giá trị |
|---|---|---|---|---|---|
| 1 | Viết lại `EXC_007` theo cấu trúc "có return value + bị bỏ" + phân hạng ERC-20/low-level | UnusedReturn | **AST thuần** | Wake ISC, Securify2 Apache | **cao nhất, rẻ nhất** |
| 2 | `TOD_V12_DFG` theo định nghĩa Securify2 | TOD (0.315) | DFG + bảng `storage_var → {public writers}` | Apache-2.0 | cao, trung bình công |
| 3 | `ACC_V12_UNRESTRICTED_WRITE` | AccessControl | DFG/infoflow `msg.sender` | Apache-2.0 | cao, trung bình công |
| 4 | Thêm 4 detector từ vựng còn thiếu ở §5 | AccessControl, DoS | text/AST | GPL — **phải tự viết lại** | trung bình |
| 5 | Bỏ `REE_V11_RO_VIEW` khỏi tham vọng vòng này | Reentrancy | — | — | tiết kiệm công |

Mọi mục đều phải đo theo đúng giao thức đã dùng: dev/hold tách theo thư mục audit, chỉ
soi nửa dev, báo cả recall **và** fpr trên negative pool.

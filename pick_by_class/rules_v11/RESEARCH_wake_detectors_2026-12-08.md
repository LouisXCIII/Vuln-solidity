# Wake (Ackee Blockchain) — đọc mã detector, ba cơ chế precision chuyển được

Nguồn: `/home/user/Ackee-Blockchain/wake`, giấy phép **ISC** → **adapt code được**, chỉ cần giữ dòng bản quyền.
Đọc: `wake_detectors/{reentrancy,balance_relied_on,unchecked_return_value}.py`.

Wake chạy trên IR đã resolve (`wake.ir`) có kiểu, CFG và danh sách reference. Bộ rule của anh chạy trên
AST solc thô. Phần dưới chỉ ghi những cơ chế mà **AST solc đã có đủ dữ liệu để làm**, đã kiểm từng cái.

---

## 1. Phép kiểm external call phải theo KIỂU CỦA CALLEE, không theo tên, cũng không theo kiểu receiver

`reentrancy.py:245` — toàn bộ cửa vào của detector:

```python
t = node.type
if (not isinstance(t, types.Function)
    or t.kind not in {BARE_CALL, EXTERNAL}
    or t.state_mutability in {PURE, VIEW}):
    return
```

Ba điều kiện, không có danh sách tên nào:
1. member access phải có **kiểu function**,
2. kind là **EXTERNAL** hoặc **BARE_CALL**,
3. **không** `view`/`pure`.

### Vì sao điều này quan trọng với bộ rule của anh — đã đo

`solidity_cfg_dfg_builder._looks_external_call` nhận một member call khi tên thuộc
`call/send/transfer/delegatecall/staticcall`, hoặc base là `FunctionCall` (ép kiểu). Hệ quả đã đo:
`router.swapExactTokensForTokens(...)` **không được nhận là external call**, nên `TOD_V12_ARG` chỉ được
1 TP / 102 FP và `TOD_V12_CALLVALUE` không nổ lần nào.

Tôi sửa bằng cách đọc kiểu của **receiver** (`typeString` bắt đầu bằng `contract `). **Bản sửa đó vẫn quá rộng**:
nó nổ cả trên `token.balanceOf(x)` — một call chỉ đọc, không thể reentrancy và không liên quan TOD.

Dữ liệu cần để làm đúng **có sẵn trong AST solc**. `typeDescriptions.typeString` của chính node MemberAccess
là kiểu của callee; đã kiểm trên contract tự dựng:

| callee | typeString | |
|---|---|---|
| `balanceOf` | `function (address) **view** external returns (uint256)` | **loại** |
| `swapExactTokensForTokens` | `function (...) **external** returns (...)` | nhận |
| `transfer` | `function (address,uint256) **external** returns (bool)` | nhận |

→ predicate: `typeString` bắt đầu bằng `function`, chứa ` external`, **không** chứa ` view ` / ` pure `.
Không cần danh sách tên nào, và **tự động loại mọi call chỉ đọc**.

Đây là cơ chế đáng giá nhất trong file này: nó vừa chữa bỏ sót (`swapExact...`) vừa chữa bắt sai
(`balanceOf`), bằng **một** phép kiểm.

---

## 2. Neo ở HỆ QUẢ, không neo ở NGUỒN

`balance_relied_on.py` **không** báo "có dùng `address.balance`". Nó lan truyền giá trị đó xuôi theo cây
(`Assignment`, `VariableDeclarationStatement`), rồi **chỉ báo khi giá trị tới một hệ quả**:

```python
elif isinstance(stmt, ir.BinaryOperation):
    if stmt.operator in {EQ, NEQ}:
        ret.append(Detection(stmt, "In strict comparison here"))
...
if segment.is_state_variable:
    ret.append(Detection(statement, "In state variable assignment here"))
```

Nếu balance chỉ được return hoặc emit thì **không báo gì**.

### Đối chiếu với bộ rule của anh

`ACC_V11_PRIV_FUNDS` nổ khi "hàm có đường chuyển quỹ ra" — một trigger kiểu **nguồn**. Precision đo được:
**0.025** trên DAppSCAN, 0.034 trên Salzano. Đó là lớp luật precision thấp nhất trong cả bộ.

Thiết kế của Wake nói: trigger ở nguồn thì phải lan tới hệ quả rồi mới neo. Với AccessControl, "hệ quả"
là *ai quyết định người nhận và số tiền*, không phải *có transfer hay không*.

---

## 3. Phân hạng theo LOẠI thay đổi state sau call, không phải có/không

`reentrancy.py:150` dùng `analysis.ModifiesStateFlag`:

| flag | hạng |
|---|---|
| `MODIFIES_STATE_VAR`, `SENDS_ETHER`, `PERFORMS_CALL`, `CALLS_UNIMPLEMENTED_*` | **HIGH** |
| `EMITS`, `DEPLOYS_CONTRACT`, `SELFDESTRUCTS`, `PERFORMS_DELEGATECALL` | WARNING |

Tức **emit một event sau external call không cùng hạng với ghi một state variable**.

### Đối chiếu

`REE_V11_CEI_TOKEN` coi **mọi** gán member/index sau call là "ghi state" — kể cả ghi vào struct trong
`memory`, vốn không phải state. Đó là một nguồn FP xác định được, và `is_state_variable` của AST solc
(`stateVariable: true` trên `VariableDeclaration`) đủ để phân biệt.

---

## 4. Cơ chế thứ tư, cần nhiều công hơn: tới được từ hàm public

`reentrancy.py:181` đệ quy qua `function_definition.get_all_references(False)` để tìm **caller**, và chỉ báo
khi lên tới một hàm `visibility in {PUBLIC, EXTERNAL}` có ghi state sau call — thông báo là
*"Exploitable from `<tên hàm public>`"*.

Đây đúng là xấp xỉ mà `tod_v12` đang thiếu và tôi đã ghi là thiếu: bảng writers chỉ đếm hàm public/external,
nên hàm internal gọi được từ public bị bỏ sót.

AST solc có đủ dữ liệu: mỗi `Identifier` có **`referencedDeclaration`** trỏ tới `id` của declaration. Đã kiểm:
`slippage` → 23, `router` → 21, `amtIn` → 38; builtin ra id âm (`msg` → -15) nên bỏ qua số âm. Dựng **index
nghịch** `declaration id → [node tham chiếu]` là làm được, và nó thay cho việc khớp theo **tên** mà `tod_v12`
đang dùng — đồng thời sửa luôn lỗi trùng tên giữa các scope mà cách khớp tên hiện tại gộp sai.

---

## 5. Thứ tự nên làm, theo công sức

| # | cơ chế | chữa gì | công | dữ liệu AST cần |
|---|---|---|---|---|
| 1 | kiểm external call theo kiểu callee (§1) | bỏ sót `swapExact*` **và** bắt sai `balanceOf` | thấp | `typeDescriptions.typeString` của MemberAccess |
| 2 | `stateVariable: true` để lọc ghi state thật (§3) | FP của `REE_V11_CEI_TOKEN` | thấp | `VariableDeclaration.stateVariable` |
| 3 | def→use index theo `referencedDeclaration` (§4) | xấp xỉ khớp-theo-tên của `tod_v12` | trung bình | `Identifier.referencedDeclaration` |
| 4 | neo ở hệ quả cho AccessControl (§2) | precision 0.025 của `PRIV_FUNDS` | cao | cần định nghĩa lại "hệ quả" cho lớp này |

## 6. Một điều Wake KHÔNG có

Không có detector read-only reentrancy, cũng như Slither, Aderyn, 4naly3er (đã grep cả bốn).
Việc `REE_V11_RO_VIEW` thất bại ở lift 1.1 vẫn đúng mức state-of-the-art.

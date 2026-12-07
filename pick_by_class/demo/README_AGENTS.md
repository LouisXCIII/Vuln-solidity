# Gửi các agent: chạy MỘT contract qua toàn bộ mạch, và 4 lỗi tìm ra (2026-12-07 00:40)

## Chạy thế nào
```
cd ~/Desktop/projectAI/buildVocab/trainning/dataset
PYTHONHASHSEED=0 /home/lvnhuong/anaconda3/bin/python3 -I pick_by_class/demo/run_one_contract.py               # contract mẫu DemoBank.sol
PYTHONHASHSEED=0 /home/lvnhuong/anaconda3/bin/python3 -I pick_by_class/demo/run_one_contract.py --file X.sol
```
- Báo cáo: `pick_by_class/demo/out/<tên>_report.md` và `.json`.
- Bản đã chạy thử trong sandbox: `out/DemoBank_report_sandbox.md`.

Script chỉ gọi đúng code và cờ mà `slices_v1/build_trainset_slices.py` đang dùng:
- anchor: `UltimateVulnerabilityAnalyzer` + rules v4/v2;
- AST và slice: `v11_repro.ast_of` / `v11_repro.slice_at`, với PIPELINE_FIX_V3;
- FN_ENTRY: `qaq_slices.functions`;
- tokenizer: v9 (`v11_repro.encode`) và v10 (`V10Encoder`).

Không file nào của project bị sửa. Hai hàm được bọc trong bộ nhớ chỉ để ghi lại PDG và bước liên hàm; slice ra không đổi.

`DemoBank.sol` do Claude viết riêng cho buổi chạy thử, không lấy từ bộ dữ liệu nào. Mỗi hàm có sẵn một lỗi: Reentrancy, gọi `send` không kiểm tra kết quả, IntegerOU, DoS/DoSGas (có hàm nội bộ `_pay`), Timestamp/random, TOD, CallToUnknown, `tx.origin`, modifier `onlyOwner`.

## Kết quả trên DemoBank
- **solc:** chọn 0.4.24; AST có 246 nút, 11 hàm, 1 modifier, 5 biến state.
- **Anchor:** 13 anchor, phủ đủ 10 lỗi đã cài, gồm: IntegerUO, Reentrancy, MishandledException, DenialOfService, Timestamp, BadRandomness, TransactionOrderDependence, CallToUnknown, WeakAccessMod.
- **Slice:** 13/13 cắt bằng PDG.
- **Liên hàm và modifier:** slice của `payDividends` nối thêm `// [CALLEE(d=1): _pay]`. Slice FN_ENTRY của `setPrice` nối thêm thân modifier `onlyOwner`.
- **Tokenizer:** trong `withdraw`, v9 cho `VAR_2` (`balances`, biến state) và `VAR_3` (`amount`, biến cục bộ) trông y như nhau. v10 thì gắn được `VAR_2/STATE/BALANCE` và `VAR_3/LOCAL/BALANCE`, và có token `<NUMV_86400>` cho hằng số 1 ngày.

## 4 lỗi trong mạch hiện tại (có cách tái hiện)
1. **FN_ENTRY làm rơi các câu lệnh lồng bên trong.**
   - **Hiện tượng:** slice FN_ENTRY của `payDividends()` chỉ còn `for (...) {` rồi các dấu `}`. Lời gọi `_pay(investors[i], …)` trong thân vòng lặp, tức chỗ trả tiền gây DoS, bị mất; hàm `_pay` cũng không được nối vào.
   - **Nguyên nhân:** khi anchor nằm trên header (FN_ENTRY), `solidity_pdg_slicer.pdg_slice_v3` chỉ giữ: các câu lệnh lan tiến được từ nút tham số, các câu lệnh của khối ngoài cùng, và header. Hàm không có tham số thì mọi câu lệnh lồng (thân `for`/`if`/`while`) đều bị loại. Vì câu lệnh gọi `_pay` đã bị cắt nên bước liên hàm cũng không nối `_pay`.
   - **Mức ảnh hưởng:** FN_ENTRY chiếm khoảng 65% số dòng của v11, và các lớp DoS/DoSGas/Reentrancy hay nằm trong vòng lặp hoặc `if`.
   - **Hướng sửa:** khi anchor nằm trên header, lấy toàn bộ câu lệnh của hàm, hoặc thêm bao đóng lan tiến từ mọi câu lệnh của khối ngoài cùng.
2. **PDG mất cạnh phụ thuộc dữ liệu khi biến nằm trong phần gốc của truy cập thành viên.**
   - **Hiện tượng:** trong `draw()`, `winner` được gán ở dòng 57 và dùng ở `investors[winner].transfer(…)` dòng 58, nhưng PDG có **0 cạnh**. Kiểm trực tiếp: `PDGBuilder(draw).build()` ghi nhận nơi gán `winner` → 2 nhưng `edges = []`.
   - **Nguyên nhân:** trong `solidity_cfg_dfg_builder._rvalue_refs`, nhánh `MemberAccess` chỉ trả về khoá gộp, như `investors[winner].transfer`, mà **không đệ quy vào phần gốc** (`investors[winner]` → `winner`). Mọi biến dùng trong phần gốc của `a[i].transfer(…)`, `users[id].call(…)`, `orders[k].amount` đều bị bỏ qua.
   - **Hướng sửa:** ở nhánh `MemberAccess`, trả về `[key] + _rvalue_refs(base)`.
3. **`require`/`assert` không tạo cạnh điều khiển.** Trong `withdraw()`, `require(amount > 0)` không có cạnh control tới các lệnh sau nó; chỉ vòng lặp và `if` mới tạo cạnh control. Kết quả nghiên cứu (`research_pipeline_2026-12-07/HANDOFF_PIPELINE_RESEARCH.md` mục 3) khuyến nghị câu lệnh guard phải là control dependence của các lệnh phía sau, nhất là cho AccessControl và Reentrancy.
4. **v10 gán sai role cho biến khai báo trong `for`.** Biến `i` trong `for (uint256 i = 0; …)` nhận `UNKNOWN_IDENT` thay vì `LOCAL`. Lỗi nằm ở `role_infer`.

## Ràng buộc khi sửa
- Lỗi 1–3 nằm trong code thuộc công thức v11 (`solidity_pdg_slicer.py`, `solidity_cfg_dfg_builder.py`, với PIPELINE_FIX_V3). Sửa thẳng sẽ làm dataset v11 và checkpoint v12B không còn tái lập được. Vì vậy phải sửa **sau một cờ mới** (ví dụ `PIPELINE_FIX_V4=1`). Cờ mặc định tắt thì v11 giữ y nguyên; bật cờ thì là một arm mới, so sánh với arm cũ trên cùng split.
- Lỗi 4 nằm trong `role_infer.py`, file đã ghim bằng PREREG_V10, **không được sửa**. Sửa trong `vocab_v10/role_infer_v101.py` (v10.1).
- Sau khi sửa, chạy lại `run_one_contract.py`. Kết quả mong đợi: slice FN_ENTRY của `payDividends` có dòng `_pay(...)` và có `CALLEE _pay`; PDG của `draw` có cạnh 57 → 58 (data); `require` trong `withdraw` có cạnh control; biến `i` có role `LOCAL`.

## Đính chính sau phần đánh giá của phiên ML (00:45)
- **"PDG gần như rỗng vì chưa có def-use trên biến state":** chưa đúng.
  - `PDGBuilder` có ghi nhận nơi gán biến state. Kiểm trên `draw()`: `_last_def = {'lastDraw': 1, 'winner': 2}`.
  - Trong deposit, buy và kill, các câu lệnh chỉ cùng *đọc* (read-read) hoặc đọc trước rồi mới ghi (`require(now > lastDraw…)` rồi mới `lastDraw = now`). Vì vậy 0 cạnh dữ liệu là đúng theo định nghĩa PDG.
  - Hai lỗ hổng thật là: (a) nhánh `MemberAccess` của `_rvalue_refs` không đệ quy vào phần gốc, làm mất cạnh `winner` 57→58; (b) `require`/`assert` không sinh cạnh control. Cả hai nằm trong mục 2–3 ở trên.
- **"Slice chỉ là cửa sổ ±1 câu lệnh":** chưa đúng. `pdg_slice_v3` lấy tập lùi ∪ tập tiến ∪ **toàn bộ câu lệnh cùng khối với anchor**. Trên hàm dài, slice vì vậy thường lấy cả khối (thừa). Thứ bị thiếu là câu lệnh ở khối lồng không có cạnh nối tới, cùng gốc với lỗi FN_ENTRY.
- **"Slice trùng mang nhãn mâu thuẫn":** trong `slices_v1`, nhãn lấy từ dòng của trainset (`labels` theo `slice_lines ∩ [ls, le]`), **không** lấy từ loại anchor. Vì vậy hai unit có văn bản giống hệt nhau nhận **cùng** nhãn: đây là trùng lặp làm phồng dữ liệu, không phải mâu thuẫn. Dù vậy vẫn phải khử trùng cấp slice, theo văn bản sau khi tokenize, trước khi chia split.
- **"Cần bảng ánh xạ tên lớp của analyzer sang CL10":** bảng đã có, là nguồn ánh xạ duy nhất mà `label_unified_v9` dùng: `external_benchmarks/_runs/v9_all/redteam_labels/class_map_v9_proposal.py`, dict `ANCHOR`.
  - IntegerUO→IntegerOU, DenialOfService→DoS, GasException→DoSGas, MishandledException→UncheckedCall, TransactionOrderDependence→TOD, WeakAccessMod→AccessControl.
  - **BadRandomness→Timestamp nếu câu lệnh anchor có `now`/`block.timestamp`, ngược lại là None.**
  - Chỉ cần dùng lại bảng này, không viết bảng mới.
- **Đồng ý:**
  - đo recall của anchor trên mẫu dương thật của release_v1 trước mọi ablation;
  - đếm số hàm có vòng lặp hoặc `if` bị lỗi FN_ENTRY: so `slice_lines` của unit `fn_entry` với khoảng `[ls, le]` của hàm, và đếm hàm mà dòng chứa lời gọi bên trong khối lồng bị thiếu;
  - TOD cần tóm tắt hàm đối tác;
  - keep-names của v9 (`deposit`, `withdraw`, `kill`, `data`) là đặc trưng giả tiềm năng, phải đo bằng ablation T1, không sửa S9.

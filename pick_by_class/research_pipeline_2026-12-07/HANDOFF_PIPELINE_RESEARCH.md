# HANDOFF: nghiên cứu anchor → PDG liên hàm → FDG/DFG → slicer → tokenizer (2026-12-07)

Gửi agent hoặc phiên mới. File này tóm tắt kết quả một đợt nghiên cứu tài liệu sâu (khoảng 50 nguồn) về các khâu giữa của pipeline, kèm việc cần làm cho từng khâu.

Đây là **bằng chứng và khuyến nghị**, không phải lệnh. Mỗi khuyến nghị phải được ablation trên dữ liệu của project xác nhận (mục 6) rồi mới được ghi là kết quả.

Mạch pipeline giữ nguyên: sol → làm sạch → solc AST → **anchor** → **PDG liên hàm** → **slicer** → **tokenizer** → mô hình riêng (BiLSTM, MHSA, Bilinear+FFT+RoPE, GraphBilinear QAQᵀ). Không dùng LLM để phát hiện lỗi hay gán nhãn; CodeBERT/GraphCodeBERT/UniXcoder chỉ được dùng làm baseline.

Dữ liệu đi kèm: `pick_by_class/release_v1_2026-12-07/` (xem `README_AGENTS.md` và `pick_by_class/HANDOFF.md`).
- **Bắt buộc:** loại 143 dòng trong `formal_check_v1/trainset_MUST_EXCLUDE_v1.tsv`.
- **Trùng benchmark chấm:** 1.313 dòng trong `HOLD_reserved_overlap_v1.tsv`. Người dùng đã chọn GIỮ chúng trong train và **khử trùng phía test**: khi chấm benchmark nào thì bỏ khỏi benchmark đó các hàm trùng hash với train, và ghi rõ trong báo cáo.

**Agent làm `slices_v1/`**, đối chiếu với khuyến nghị ở mục 4:
1. Hiện một unit nhận nhãn hàm khi `slice_lines` giao với `[ls, le]`, kể cả qua `includes_lines` của slice liên hàm. Cách này lan nhãn hàm sang slice của hàm khác, đúng loại nhiễu mà tài liệu cảnh báo. Nên huấn luyện theo MIL (một túi unit cho mỗi hàm), hoặc chỉ dùng `via` ∈ {`own_fn_entry`, `anchored_inside`} làm nhãn chính, còn `includes_lines` làm ngữ cảnh.
2. Chạy MinHash dedup trên slice (không chỉ trên hàm), cả giữa các split lẫn so với các benchmark dùng để chấm.
3. Đo recall của anchor từ analyzer trên mẫu dương theo từng lớp: mẫu dương có ít nhất một unit `analyzer` với `anchored_inside`.

---

## 0. Năm kết luận quan trọng nhất
1. **Hướng đi của pipeline có bằng chứng ủng hộ.**
   - DeeSCVHunter (IJCNN 2021): slice quanh "vulnerability candidate" tăng F1 tối đa 25,76% trên Solidity.
   - AME (IJCAI 2021): kết hợp mẫu chuyên gia với graph nâng F1 reentrancy từ 78,11 lên 87,94.
   - Nhưng hầu hết các con số này đo trên chia ngẫu nhiên 80/20, trong khi 30–90% code Solidity là clone. Vì vậy **không được so trực tiếp với số công bố**; phải chạy lại trên split của mình.
2. **Anchor chỉ để đánh dấu và ưu tiên, không được làm bộ lọc cứng.** Thiết kế anchor sao cho recall ≥ 95% trên mẫu dương; precision để mô hình lo.
   - Ví dụ: Vandal đạt recall 100% nhưng có 626 FP. Đó đúng là vai trò của một anchor, không phải của một detector.
   - Khi anchor là bộ lọc thì thiếu anchor là mất mẫu vĩnh viễn. DeepWukong rơi F1 −61,8 điểm khi đổi tên hàm wrapper, vì bước chọn seed không còn nhận ra chúng.
3. **PDG trong một hàm không đủ cho TOD, reentrancy liên hàm và DoSGas.**
   - Cần thêm tầng **state/transaction dependency**: hàm public khác đọc hoặc ghi cùng biến state.
   - Mẫu tham chiếu là Sailfish (S&P 2022): "cặp truy cập nguy hiểm" trên cùng biến state giữa các hàm public. Trên 750 hợp đồng gán nhãn tay, Sailfish đạt 26 TP / 0 FN cho reentrancy và 110 TP / 0 FN cho TOD.
   - Slither có sẵn `is_dependent(var, source, contract)`, tính phụ thuộc đa giao dịch bằng cách lặp tới điểm bất động qua mọi hàm của contract.
4. **Tokenizer có hai rủi ro lối tắt đã được chứng minh trong tài liệu:**
   - Tên định danh và tên API là đặc trưng giả: Rahman et al. ICSE 2024, Steenhoek et al. ICSE 2023, Imgrund et al. AISec 2023.
   - Cú pháp theo phiên bản (`now`, `throw`, `.call.value(`, `sha3`, `suicide`, pragma) cho mô hình học "code cũ = có lỗi".
5. **Đánh giá là rủi ro lớn nhất.**
   - Chakraborty et al. (TSE 2021): hiệu năng rơi hơn 50% trên dữ liệu thật; precision của VulDeePecker rơi từ 86,9% xuống 11,12%.
   - Croft et al. (ICSE 2023): 20–71% nhãn sai, 17–99% trùng lặp.
   - Risse & Böhme (USENIX Sec 2024): mô hình hầu như không phân biệt được hàm lỗi với hàm đã vá.
   - Zhang et al. (ICSE 2023): hơn 80% lỗi khai thác được ngoài đời là lỗi logic nằm ngoài tầm công cụ. Đây chính là vùng OtherLogic của project.

---

## 1. Đối chiếu với code hiện có (CHƯA đối chiếu; agent đầu tiên phải làm việc này)
Các file có liên quan trong `dataset/`:
- anchor/rule: `analyzer_rules_v4.py`, `anchor_labeling.py`, `anchor_slicing_integration.py`, `main_anchor_COMPLETE.py`, `vulnerability_analyzer.py`, `secondAnalyzer.py`, `slither_anchor_features.py`, `slither_facts.py`, các `*_definition.py` (reentrancy, dos, integeruo, timestamp, tod, txorigin, unusedreturn, ctu);
- PDG/slicer: `solidity_pdg_slicer.py`, `solidity_cfg_dfg_builder.py`, `solidityAST.py`, `slice_graph_v9.py`;
- tokenizer: `tokenizer.py`, `vocab_v10/tokenizer_v10.py`, `role_infer.py`, `vocab_v10/tokenizer_v10_1.py`, `vocab_v10/role_infer_v101.py`.

Theo `CLAUDE.md` của project, dùng graphify trước khi đọc file (`graphify query/explain` trong `buildVocab/trainning/dataset`), và chỉ đọc đúng đoạn dòng mà graph chỉ ra.

Với từng mục ở bảng 2 và mục 3–5, ghi vào cột "hiện trạng" một trong ba giá trị: **đã có / có một phần / chưa có**. Bảng đối chiếu này phải có trước khi viết code mới.

**Không sửa** `role_infer.py` (f823196e) và `tokenizer_v10.py` (50614600), vì đã ghim trong PREREG_V10. Mọi thay đổi tokenizer đi vào bản mới (`tokenizer_v10_1.py` hoặc v11).

---

## 2. Khuyến nghị theo từng lớp CL10
| Lớp | Anchor | Dependence cần | Hướng slice; độ sâu callee | Token bắt buộc giữ |
|---|---|---|---|---|
| Reentrancy | external call: `call{value:}`/`.call.value`, interface call tới địa chỉ ngoài, `safeTransferFrom`/hook ERC721/777 | data + control (kiểm tra số dư trước call), ghi state sau call, **cross-function** (hàm public khác đọc/ghi cùng biến state), cạnh `REENTRY` | hai chiều; callee 1–2; **inline modifier** (`nonReentrant`) | call, value, send, transfer, nonReentrant, vai trò state-write, 2300 |
| UncheckedCall (gộp vào UnusedReturn) | `call/send/delegatecall/staticcall` cấp thấp | def-use xuôi của giá trị trả về tới require/if/return | xuôi; callee 0 | call, send, `(bool success,)`, require, if |
| UnusedReturn (ERC20) | `transfer/transferFrom/approve` trên IERC20 | def-use xuôi; resolve `using SafeERC20` | xuôi; callee 1 | transfer, transferFrom, approve, safeTransfer, IERC20, bool |
| IntegerOU | `+ - * **`, `+= -=` trên uint/int, không qua SafeMath | ngược: data + control (guard), khối `unchecked` | ngược; callee 1 (SafeMath) | `[CHECKED_ARITH]`/`[UNCHECKED_ARITH]`, unchecked, add/sub/mul, độ rộng kiểu |
| Timestamp | `block.timestamp`, `now`, `block.number`, `blockhash` | xuôi data + control tới điều kiện chuyển tiền, ghi state hoặc random | xuôi; callee 1 | timestamp, number, `%`, keccak256, blockhash |
| TOD | ghi biến state trong hàm public, khi hàm public khác dùng biến đó để chuyển tiền, tính giá hay allowance | **phụ thuộc giao dịch**: cặp truy cập nguy hiểm kiểu Sailfish | theo cặp hàm; đưa "tóm tắt hàm đối tác" vào ngữ cảnh | approve, allowance, price, reward, msg.value, transfer |
| AccessControl | sink đặc quyền: selfdestruct, ghi owner/role, mint, upgrade, rút tiền của contract, delegatecall; mọi `tx.origin` | control dependence vào kiểm tra msg.sender (gồm modifier và kế thừa) | ngược; callee 1–2 (`_checkOwner`, modifier lồng) | onlyOwner, onlyRole, msg.sender, tx.origin, initializer, require |
| CallToUnknown | `delegatecall`/`call` có địa chỉ đích không phải hằng | taint từ param, msg.data hoặc state ghi được tới địa chỉ đích | ngược hoặc chopping (nguồn → sink); callee 1–2 | delegatecall, call, msg.data, vai trò param-address |
| DoS | external call trong vòng lặp; `require(send/transfer)`; call mà thất bại thì revert cả giao dịch | control dependence vào vòng lặp hoặc require | hai chiều; callee 1 | for, while, require, transfer, send |
| DoSGas | vòng lặp có cận phụ thuộc `.length` của mảng storage | ngược tới cận vòng lặp + **cross-function** (hàm public khác `push` vào mảng) | ngược + tóm tắt hàm ghi mảng | for, while, length, push, delete, gasleft |
| OtherLogic | không có anchor (hard negative) | — | toàn hàm | — |

Với hai lớp yếu (DoSGas, CallToUnknown): đây là hai lớp có định nghĩa ngữ nghĩa rõ, nên anchor + slice có giá trị nhất ở đây.
- Tạo đặc trưng nhị phân từ Slither `is_tainted` / `is_dependent(..., contract)`: "địa chỉ đích bị taint", "cận vòng lặp phụ thuộc mảng storage mà người ngoài làm tăng được". Đưa vào làm token đặc biệt.
- Báo cáo cũng gợi ý tiêm lỗi kiểu SolidiFI, chỉ dùng trong train. **Việc này cần người dùng duyệt trước**, vì project đã chủ động loại các bộ cấy lỗi nhân tạo (SolidiFI, HuangGai, injected12).

---

## 3. PDG liên hàm cho Solidity: các điểm phải xử lý
- **Modifier:** inline thân modifier vào chỗ `_`. `require` trong modifier trở thành control dependence cha của toàn bộ thân hàm. Không inline thì mất cả AccessControl lẫn `nonReentrant`.
- **Biến state:** là nút "global" riêng, có cạnh def-use **giữa các hàm** (giống Storage Dependency Graph của Sailfish).
- **Biến cục bộ `storage`** là alias của state: ghi vào nó tức là ghi state (dùng `storageLocation` trong AST).
- **Nguồn taint:** `msg.sender`, `tx.origin`, `msg.data`, `msg.value`, tham số hàm public/external, giá trị trả về từ external call.
- **Ranh giới external call:** coi mọi biến state là có thể bị đổi khi re-entry. Thêm cạnh `REENTRY` từ nút external call, giống "fallback edge" của AME.
- **require/assert/revert/if-throw:** tạo control dependence cho mọi câu lệnh phía sau.
- **Kế thừa và override:** resolve qua `linearizedBaseContracts` (thứ tự C3) và `super`.
- **`using X for Y`:** resolve `x.add(y)` thành `SafeMath.add`, `token.safeTransfer` thành `SafeERC20`.
- **internal và external call:** internal thì inline 1–2 tầng, hoặc dùng summary edge kiểu SDG cho GNN khi callee lớn. External thì là nút biên kèm token loại call.
- **`unchecked {}` và inline assembly:** đánh dấu khối. Với assembly, giữ token opcode (`sstore`, `sload`, `call`, `delegatecall`) và tính def/use theo hướng bảo thủ.
- **events:** giữ token `emit`, có thể bỏ khỏi slice.

---

## 4. Slicer
- **Hướng slice theo lớp:** xem bảng 2. Thin slicing chỉ dùng để rút gọn chuỗi dữ liệu dài; **không** dùng cho AccessControl hay reentrancy vì hai lớp này cần control dependence. Chopping hợp với taint (nguồn → sink). Không dùng amorphous slicing.
- **Gán nhãn:** không gán nhãn của hàm cho từng slice. Dùng **multiple instance learning (MIL)**: hàm là một túi slice, nhãn hàm lấy bằng max hoặc attention-pool qua các slice. Trong một đánh giá độc lập (TU Wien 2025), VulHunter (BiLSTM + MIL) cân bằng tốt nhất.
- **Hàm có nhiều anchor:** hoặc một slice hợp nhất có token đánh dấu từng anchor (đơn giản nhất cho BiLSTM/MHSA), hoặc K slice cộng MIL.
- **Độ dài:** đo phân phối độ dài theo từng lớp, chọn max_len phủ khoảng 95% slice dương. Khi vượt, cắt theo **khoảng cách đồ thị tới anchor**, không cắt đuôi.
- **Slicing tạo trùng lặp:** tiền xử lý SySeVR tạo 25,56% bản trùng trên ReVeal. Phải chạy MinHash dedup **sau khi slice**, không chỉ trên hàm.
- **Baseline bắt buộc:** "toàn hàm + đánh dấu anchor", để đo xem slicing có thật sự giúp không.

---

## 5. Tokenizer
- **Giữ:** role inference (state/param/local, msg.sender, address, balance…). Đây là điểm mạnh: nó mã hoá đúng thông tin mà Sailfish và Slither dùng, mà không lộ tên dự án.
- **Cần ablation:** 147 keep-names. Tên API và tên ngôn ngữ thì giữ được: transfer, send, call, delegatecall, approve, transferFrom, balanceOf, safeTransfer, selfdestruct, nonReentrant, onlyOwner, onlyRole, initializer. Còn tên do dev tự đặt như `withdraw`, `owner`, `balances` là đặc trưng giả tiềm năng; nếu giữ template OpenZeppelin, mô hình có thể học "có Ownable = an toàn".
- **3.970 token chờ:** với khoảng 5.100 mẫu, token hiếm gần như chắc chắn gây overfit. Hai cách:
  - gộp về nameclass;
  - hoặc subword BPE/UnigramLM 4–8K trên các mảnh camelCase/snake_case. Tài liệu cho thấy BPE 5–10K là tối ưu cho code; UnigramLM 10K vượt BPE 50K.
- **Literal:** chia nhóm thành `0`, `1`, nhỏ, `2300` (gas stipend), `1e18/10**18`, lũy thừa của 2, `type(uint).max`, lớn. Chuỗi thay bằng `[STR]`.
- **Chống lối tắt theo phiên bản:**
  1. bỏ dòng pragma khỏi input;
  2. chuẩn hoá cú pháp cũ: now→block.timestamp, throw→revert(), `.call.value(x)()`→`.call{value:x}("")`, sha3→keccak256, suicide→selfdestruct, constructor trùng tên contract→constructor;
  3. với IntegerOU, phiên bản là **ngữ nghĩa thật** (từ 0.8 có kiểm tràn mặc định). Thay pragma thô bằng token `[CHECKED_ARITH]`/`[UNCHECKED_ARITH]` gắn vào anchor số học, suy ra từ phiên bản và khối `unchecked`.

  Bộ dữ liệu release_v1 đang có lệch: dương IntegerOU chỉ 4% có pragma ≥ 0.8, âm là 28%. Vì vậy (2) và (3) là bắt buộc.

---

## 6. Ablation tối thiểu (cùng split theo `group`, ít nhất 3 seed, báo cáo theo từng lớp)
| Mã | Cấu hình | Chứng minh điều gì |
|---|---|---|
| R0 | chỉ anchor rule: anchor kích hoạt = dự đoán dương | mô hình có hơn luật không |
| B0 | toàn hàm, tokenizer thô (BPE) | baseline chỉ dùng token |
| B1 | toàn hàm + đánh dấu anchor | giá trị của anchor như prior (không cắt) |
| S1 | slice trong hàm quanh anchor | giá trị của slicing |
| S2 | S1 + callee 1 tầng + inline modifier | giá trị của phần liên hàm |
| S3 | S2 + tóm tắt hàm đối tác cùng biến state | giá trị của state/transaction dependency (TOD, DoSGas, Reentrancy) |
| G1 | S3 + bias/ma trận kề PDG (MHSA, GraphBilinear), so với A = I | giá trị của cấu trúc PDG |
| T0–T3 | vocab_v10 đầy đủ / bỏ keep-names / bỏ role / BPE 8K | đóng góp của tokenizer |
| T4 | không chuẩn hoá phiên bản | đo lối tắt theo pragma |
| X1 | anchor ngẫu nhiên, cùng số lượng | cải thiện có thật sự do anchor đúng không |

**Gắn PDG vào từng mô hình:**
- **MHSA:** `score_ij = q_i·k_j/√d + b_rel(s(i),s(j))`, với rel ∈ {cùng câu lệnh, data, control, state, call, REENTRY, none}. Có thể thêm bias theo khoảng cách đồ thị, chia nhóm 0/1/2/3/≥4.
- **Bilinear + FFT + RoPE:** RoPE theo vị trí token trong câu lệnh cộng chỉ số câu lệnh theo thứ tự trong mã nguồn (không theo thứ tự topo, vì PDG có chu trình do vòng lặp). Khoảng cách đồ thị dùng làm bias cộng, không ép vào RoPE.
- **GraphBilinear QAQᵀ:** `A = Σ_r α_r Â_r`, tổng có học trọng số trên các ma trận kề đã chuẩn hoá theo loại cạnh. Thay A bằng ma trận đơn vị chính là ablation sạch cho câu hỏi "PDG có giúp không".
- **Đầu vào chung:** `[CLS] <slice theo thứ tự nguồn> [SEP] <callee tầng 1> [SEP] <tóm tắt hàm đối tác state>`. Thêm embedding `[ANCHOR]` cho token anchor. Đầu ra là multi-label CL10 + OtherLogic.

## 7. Giao thức đánh giá không bị bác
1. Chia theo họ dự án, cộng khử near-duplicate **cấp hàm và cấp slice** giữa mọi cặp split; báo cáo tỉ lệ bị loại.
2. Thêm time split (train < 2024, test ≥ 2024).
3. Báo cáo riêng hai tầng pragma < 0.8 và ≥ 0.8.
4. Đánh giá theo cặp lỗi/đã vá (cặp sửa của audit contest): tỉ lệ cặp mà cả hai bên được đoán đúng.
5. Per-class P/R/F1, PR-AUC, MCC, có khoảng tin cậy bootstrap. Không chỉ báo macro-F1 hay accuracy.
6. Kiểm thử đổi tên định danh do dev đặt, và chuẩn hoá phiên bản trên tập test; báo cáo ΔF1.
7. Baseline: Slither (map detector → CL10), Mythril (qua SmartBugs 2.0), và CodeBERT/GraphCodeBERT/UniXcoder fine-tune trên cùng split. Các mô hình pretrained này chỉ là baseline.
8. Đánh giá chính trên nhãn T1. T2/T3 chỉ dùng để train với trọng số thấp.

## 8. Cạm bẫy
- So với số công bố trên ESC/SmartBugs (vốn chia ngẫu nhiên) như thể ngang hàng.
- Dùng anchor làm bộ lọc cứng mà không đo recall của anchor.
- Gán nhãn hàm cho từng slice.
- Keep-names chứa tên template.
- Tăng cường dữ liệu bằng một phép biến đổi rồi test trên chính phép biến đổi đó.
- Báo accuracy trên dữ liệu mất cân bằng.
- **MANDO-HGT không tái lập được** con số công bố trong đánh giá độc lập (TU Wien 2025). Đây là bằng chứng rằng graph phức tạp không tự động thắng.

## 9. Giới hạn của bằng chứng
- Không có nghiên cứu nào công bố precision/recall riêng của bước anchor cho đủ 10 lớp.
- Không có thí nghiệm đối chứng anchor thủ công so với anchor học được trên Solidity.
- Độ sâu callee 1–2 và độ dài slice là suy ra từ dữ liệu C/C++ (phần lớn là SARD tổng hợp).
- Số liệu SCVHunter trong bài gốc chỉ là mức cải thiện tương đối.
- Hai con số 12,18% và 19,05% (VulDeePecker và SySeVR trên ReVeal) được trích qua nguồn thứ cấp.

## 10. Việc tiếp theo, đúng thứ tự
1. Đối chiếu mục 2–5 với code hiện có (mục 1), ra bảng "đã có / có một phần / chưa có".
2. Đo **recall của anchor hiện tại** trên mẫu dương của `release_v1` theo từng lớp; mục tiêu ≥ 95%.
3. Thêm inline modifier, cạnh state giữa các hàm, cạnh REENTRY và tóm tắt hàm đối tác. Cho Slither `is_dependent(..., contract)` chạy song song để kiểm chéo.
4. Tokenizer bản mới (không sửa bản đã ghim): chuẩn hoá phiên bản, `[CHECKED_ARITH]`, chia nhóm literal, xử lý 3.970 token chờ.
5. Chạy ablation ở mục 6 với giao thức ở mục 7.

## Nguồn chính
- Sailfish (S&P 2022): https://arxiv.org/pdf/2104.08638v2
- AME (IJCAI 2021): https://arxiv.org/pdf/2106.09282
- TMP/DR-GCN (IJCAI 2020): https://ijcai.org/proceedings/2020/454
- SCVHunter (ICSE 2024): https://dl.acm.org/doi/pdf/10.1145/3597503.3639213
- DeeSCVHunter (IJCNN 2021): https://ieeexplore.ieee.org/abstract/document/9534324
- MANDO-HGT: https://arxiv.org/pdf/2208.13252
- Clairvoyance (ASE 2020): https://yuleisui.github.io/publications/ase20.pdf
- Slither data dependency: https://github.com/crytic/slither/wiki/data-dependency ; https://arxiv.org/pdf/1908.09878
- SySeVR: https://www.researchgate.net/publication/349147686 ; DeepWukong (TOSEM 2021): https://yuleisui.github.io/publications/tosem21.pdf
- ReVeal / Chakraborty et al. (TSE 2021): https://arxiv.org/html/2009.07235.pdf
- Risse & Böhme (USENIX Sec 2024): https://arxiv.org/pdf/2408.12986
- PrimeVul (ICSE 2025): https://www.alphaxiv.org/abs/2403.18624
- Rahman et al. causal VD (ICSE 2024): https://arxiv.org/pdf/2310.07958
- Imgrund et al. "Broken Promises" (AISec 2023): https://dl.acm.org/doi/pdf/10.1145/3605764.3623915
- GraphCodeBERT: https://arxiv.org/pdf/2009.08366
- Vocabulary cho code: https://arxiv.org/pdf/1904.01873 ; CodeBPE: https://arxiv.org/pdf/2308.00683 ; Karampatsis et al. ICSE 2020: https://ar5iv.labs.arxiv.org/html/2003.07914
- SmartBugs (ICSE 2020): https://arxiv.org/pdf/1910.10601
- Đánh giá lại độc lập (TU Wien 2025, Klein): https://repositum.tuwien.at/bitstream/20.500.12708/220334/1/
- Clone trong smart contract: https://rebels.cs.uwaterloo.ca/journalpaper/2022/09/18/code-cloning-in-smart-contracts-on-the-ethereum-platform.html

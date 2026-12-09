# Kiến trúc: train signature của lỗ hổng để gắn nhãn

Ngày 2026-12-09. Mỗi quyết định dưới đây **đi kèm phép đo đã có** trong `ROOTCAUSE_LEDGER.md`
và các `RESULTS_*.md`. Không có quyết định nào dựa trên phỏng đoán.

## 0. Vấn đề, phát biểu đúng

Sản phẩm của bộ rule **không phải** anchor recall — mà là **nhãn để train**. Và:

> `RESULTS_label_model_2026-12-08`: OR-vote trên mã DApp thật đã audit cho **precision 0.003–0.087**.

Nhãn đưa vào train phần lớn là sai. Đó là chặn trên thật của mục tiêu 99%, không phải model hay
tokenizer. Mọi thứ dưới đây tối ưu **precision ở độ phủ nêu rõ**, không tối ưu recall.

## 1. Ba cách đã thử và thất bại — kiến trúc phải giải thích được tại sao nó khác

| cách | kết quả đo được | nguyên nhân thất bại |
|---|---|---|
| **OR-vote** (đang dùng) | precision 0.003–0.087 trên DAppSCAN | mọi rule đều được một phiếu, rule precision 0.006 ngang rule precision 0.6 |
| **Dawid-Skene** (bước 5) | **thua cả BEST**; ước sai độ nhạy rule **3–17×** | **rule tương quan** — nhiều rule nổ cùng một dòng, phá độc lập có điều kiện |
| **Classifier văn bản** (`discriminate_v3`) | macro-recall 0.430 trong DAppSCAN (sàn 0.125) nhưng **0.180 trên Salzano** (sàn 0.143) | đặc trưng **từ vựng**: n-gram ký tự/từ gắn với thời kỳ và phong cách viết, không chuyển được |
| **Chính sách per-class cố định** (`label_emit.py`) | đáng giá **1 trong 9 lớp** | một quyết định cố định cho cả lớp không bắt được việc quyết định đúng phụ thuộc *từng hàm* |

**Kiến trúc này khác ở ba điểm, mỗi điểm nhằm đúng một nguyên nhân trên:**

1. Đầu vào rule là **họ cơ chế**, không phải pattern id → nhằm vào tương quan.
2. Đặc trưng là **ngữ nghĩa, bất biến thời kỳ**, không phải từ vựng → nhằm vào không-chuyển-được.
3. Quyết định ở **mức từng hàm**, có **quyền từ chối gắn nhãn** → nhằm vào giới hạn của chính sách cố định.

## 2. Đơn vị và nhãn

- **Đơn vị: một hàm.** Vì metric và nhãn đều ở mức hàm (charter rule 2: quyết định trong đơn vị mà
  metric dùng).
- **Nhãn: nhị phân cho từng lớp** — "hàm này có lỗ hổng lớp C hay không" — chứ không phải phân loại
  9 lớp. Lý do đo được: trong **cả 175** ca "sai lớp", lớp đúng **chưa từng nổ** (G14), nên bài toán
  không phải chọn-trong-các-lớp-đã-nổ.

## 3. Đặc trưng — phần quan trọng nhất

Câu hỏi then chốt: cái gì **đã** chuyển được giữa các corpus trong dự án này? Câu trả lời: **bản thân
các rule**, vì chúng mã hoá *cấu trúc*. Cái không chuyển được: n-gram văn bản.

Nên tập đặc trưng **không** chứa token. Nó gồm ba nhóm:

### 3a. Vị từ ngữ nghĩa (đã viết và đã dùng trong G14)

Chính các vị từ tôi dùng để đo trần đạt được — chúng bất biến theo thời kỳ **do xây dựng**:

| vị từ | ví dụ |
|---|---|
| `has_hazard_call` | `.call` / `.delegatecall` / `.transfer` / `.send` / `safeTransfer*` |
| `state_write_after_call` | ghi state sau call nguy hiểm đầu tiên → vi phạm CEI |
| `reen_guard` | `nonReentrant`, `ReentrancyGuard`, cờ `locked` |
| `ac_guard` | `onlyOwner`, `require(msg.sender == …)`, `hasRole` |
| `arith_unprotected` | có `+ - * /` **và** (pragma < 0.8 **hoặc** trong `unchecked`/`assembly`) |
| `safemath_present` | `.add/.sub/.mul/.div` — đã revert sẵn |
| `loop_with_call_or_write` | vòng lặp mà thân có call hoặc ghi storage |
| `block_meta_in_compare` | `block.timestamp`/`now` nằm trong một phép so sánh |
| `dropped_call_result` | câu lệnh gọi mà bỏ giá trị trả về |
| `allowance_absolute_write` | ghi allowance bằng giá trị tuyệt đối (race của `approve`) |
| `era_pre08`, `era_pre05` | từ pragma |

Những vị từ này **chính là nguyên nhân** kết luận G14 đứng được: chúng tách 1 ca Reentrancy thật
khỏi 68 ca còn lại trong tập miss. Chúng là tập đặc trưng, không phải tập rule.

### 3b. Phiếu của **họ cơ chế**, không phải pattern id

22 rule là biến thể `REEN_V10_*` của **một** cơ chế. Đếm pid thô cho một cơ chế tự đồng ý với chính
nó — đó là lý do Dawid-Skene ước sai độ nhạy 3–17×, và việc gộp họ là thứ làm AccessControl tăng
precision **11×** (G15). Nên đặc trưng là:

- số **họ** khác nhau của lớp C đã nổ (0, 1, 2, 3+)
- precision của họ mạnh nhất đã nổ, **đo trên split fit**
- số họ của **các lớp khác** đã nổ (ngữ cảnh: hàm bị nhiều rule rộng quét)

### 3c. Hình dạng hàm

Số dòng, số tham số, visibility, `payable`, số modifier, có `assembly`. Rẻ và bất biến.

**Những gì bị cấm trong tập đặc trưng:** mọi token, định danh, tên hàm, chuỗi ký tự, n-gram. Lý do
đã đo: chúng cho 0.430 trong corpus và 0.180 (dưới sàn 0.143) ngoài corpus.

## 4. Dữ liệu train, và cái gì không được train

| corpus | vai trò | căn cứ |
|---|---|---|
| **DAppSCAN** | **train** (chia theo thư mục audit) | không nằm trong danh sách cấm `HANDOFF.md:85` |
| **Salzano** | **chỉ cổng kiểm**, không bao giờ fit | `HANDOFF.md:85` — chỉ đọc số |
| **SmartBugs-curated** | **chỉ cổng kiểm** | như trên |
| **`dfhl_v1`** (248 hợp đồng bị khai thác thật) | train thứ hai, **đang chờ quyền tải** | DeFiHackLabs trước 2025 là T1-EXPLOIT, `HANDOFF.md:99` |

`dfhl_v1` là nguồn duy nhất có nhãn **chắc chắn** (khai thác thật on-chain, không phải ý kiến
auditor). Khi mở được, nó là tập train thứ hai và là cổng kiểm thứ ba.

## 5. Luồng

```
sol → làm sạch → compiler → AST/CFG/DFG → anchor (rule hiện có)
                                            │
                    ┌───────────────────────┴───────────────────────┐
                    │  tầng 1  vị từ ngữ nghĩa  (3a)                │
                    │  tầng 2  phiếu theo HỌ cơ chế (3b)            │
                    │  tầng 3  hình dạng hàm (3c)                   │
                    └───────────────────────┬───────────────────────┘
                                            │
                              model nhị phân cho TỪNG LỚP
                                            │
                        ┌───────────────────┴──────────────────┐
                        │  p(lớp C | hàm)  +  ngưỡng theo lớp  │
                        └───────────────────┬──────────────────┘
                                            │
                     p ≥ τ_C → gắn nhãn C          p < τ_C → TỪ CHỐI
                                            │
                                    slice → tokenizer → train
```

Giữ nguyên đường ống đã chốt (`sol → làm sạch → compiler → AST/CFG/DFG → anchor → slice →
tokenizer → train`). Model chèn vào **giữa anchor và slice**, thay chỗ của OR-vote. Không bỏ rule
nào: rule trở thành đặc trưng.

## 6. Ngưỡng và quyền từ chối

Với mỗi lớp C, chọn τ_C trên split fit sao cho **precision ≥ sàn** (mặc định 0.10, như
`label_policy.py --floor`). Lớp nào không có τ nào đạt sàn thì **từ chối gắn nhãn cả lớp**.

Vì sao bắt buộc: nhãn thiếu làm mất recall, nhãn sai **dạy model sai** — và trên DAppSCAN F1 tốt
nhất của mọi chính sách là 0.247, nên ở corpus đó phần lớn lớp *phải* từ chối.

## 7. Cổng chấp nhận — điều kiện để thay OR-vote

Một lớp chỉ được chuyển sang model khi **tất cả** điều sau đúng:

1. Trên DAppSCAN **hold** (không fit): precision ≥ precision của chính sách hiện tại cho lớp đó.
2. Trên **Salzano**: precision **không thấp hơn** chính sách hiện tại. Mọi cách tiếp cận trước đều
   chết ở đây — G9, discriminator, chính sách cố định — nên đây là cổng cứng.
3. Trên **SmartBugs-curated**: như trên.
4. Độ phủ (tỉ lệ hàm được gắn nhãn) được báo kèm, không được che.

Không đạt một điều nào → lớp đó **giữ chính sách cũ**. Baseline phải vượt đã có số:
AccessControl F1 0.291 / Salzano, 0.316 / SmartBugs; IntegerOU 0.486 / Salzano; UnusedReturn 0.509 /
Salzano và 0.876 / SmartBugs.

## 8. Những gì kiến trúc này **không** hứa

- **Không nâng được L1 trên DAppSCAN.** G14: L1 0.593 đã là 85% của trần 0.699, và 248/335 ca miss
  nằm trên hàm không chứa điều kiện ngữ nghĩa của lớp đó. Model gắn nhãn không tạo ra detector mới.
- **Không cứu được nhãn DAppSCAN.** Precision tốt nhất mọi chính sách ở đó là 0.17–0.25. Kỳ vọng
  đúng là *từ chối* phần lớn lớp trên loại mã đó, và nói rõ điều đó.
- **Không thay được corpus thứ ba.** Hai benchmark thì mỗi candidate chỉ có một con số ngoài phân
  phối để phán xử (G9). `dfhl_v1` vẫn là đòn mạnh nhất còn lại.

## 9. Thứ tự thực hiện

| bước | việc | trạng thái |
|---|---|---|
| 1 | `signature_features.py` — tầng 1+2+3, không token | **đã viết** |
| 2 | Đo: model nhị phân từng lớp, fit DAppSCAN dev → DAppSCAN hold | **đã đo, §10** |
| 3 | Cổng Salzano + SmartBugs cho từng lớp | tiếp theo |
| 4 | Chỉ chuyển những lớp qua đủ 4 cổng ở §7 | tiếp theo |
| 5 | Mở `dfhl_v1` làm tập train thứ hai | chờ quyền tải |

## 10. Số đo đầu tiên

Xem `RESULTS_signature_model_2026-12-09.md`. Kết quả được ghi ở đó dù thắng hay thua: nếu model
không vượt được cổng §7, điều đó được ghi là một kết quả âm có số, không im lặng bỏ qua.

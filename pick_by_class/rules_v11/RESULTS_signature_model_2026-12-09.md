# RESULTS: signature model, lần đo đầu — 1 trong 9 lớp qua cổng

Ngày 2026-12-09. Kiến trúc: `ARCHITECTURE_signature_model.md`.
Mã: `signature_features.py`, `signature_model.py`, baseline `label_emit.py`.

## 1. Thiết lập

Fit trên DAppSCAN dev (13 084 hàm, chia theo thư mục audit), đánh giá trên DAppSCAN hold (9 686),
rồi **cổng** trên Salzano (43 579) và SmartBugs-curated (1 062) — hai bộ này **không bao giờ fit**.

Đặc trưng: **không có token nào**. Vị từ ngữ nghĩa (CEI, guard, arith chưa chặn, loop, block
metadata, …) + phiếu theo **họ cơ chế** + hình dạng hàm. Lý do bỏ token đã đo:
`discriminate_v3` đạt 0.430 trong DAppSCAN và **0.180 trên Salzano, dưới sàn 0.143**.

Ngưỡng chọn trên **split fit**, F1 cao nhất với precision ≥ 0.10.
Cổng chấp nhận (§7 kiến trúc): precision của model ≥ precision của chính sách hiện tại trên **cả
ba** bộ. Hỏng một bộ → lớp đó giữ chính sách cũ.

## 2. Kết quả

| lớp | fit p | DAppSCAN hold | Salzano | SmartBugs | phán quyết |
|---|---:|---|---|---|---|
| **UnusedReturn** | 0.931 | 0.084 → **0.222** | 0.348 → **0.467** | 0.779 → **0.852** | **MODEL** |
| DoSGas | 0.641 | 0.053 → 0.068 | — (0 ca) | — (0 ca) | *qua rỗng* |
| AccessControl | 0.697 | 0.182 → 0.091 | 0.344 → 0.294 | 0.353 → **0.000** | giữ chính sách |
| IntegerOU | 0.815 | 0.068 → 0.146 | 0.325 → 0.440 | 0.135 → 0.125 | giữ chính sách |
| Reentrancy | 0.695 | 0.057 → 0.070 | 0.037 → 0.048 | 0.207 → 0.167 | giữ chính sách |
| Timestamp | 0.766 | 0.058 → 0.032 | 0.399 → 0.328 | 0.200 → 0.167 | giữ chính sách |
| TOD | 0.500 | 0.052 → 0.111 | 0.004 → 0.000 | 0.286 → 0.000 | giữ chính sách |
| DoS | 1.000 | 0.000 → 0.000 | 0.248 → 0.250 | 0.133 → 0.000 | giữ chính sách |
| CallToUnknown | — | chỉ 9 ca dương trên fit | | | bỏ qua |

**Một lớp qua đủ ba cổng: UnusedReturn.** Precision tăng trên **cả ba** corpus — lần đầu tiên trong
dự án này có thứ gì nâng được precision nhãn trên corpus *không* được fit. Đổi lại recall giảm mạnh
(0.677 → 0.161 trên hold; 0.950 → 0.111 trên Salzano), nên **F1 giảm** ở hai bộ. Với nhãn để train
đó là đánh đổi đúng hướng — ít nhãn hơn nhưng sạch hơn — nhưng phải nói rõ là F1 giảm, không che.

**`DoSGas` qua cổng một cách rỗng**: Salzano và SmartBugs **không có ca dương DoSGas nào**, nên cổng
không kiểm được gì. Không tính là thắng.

## 3. Ablation: đặc trưng phụ thuộc corpus

Nghi vấn: `own_best_family_prec` mang precision của họ rule **đo trên DAppSCAN** sang Salzano, nơi
cùng một họ cho số khác hẳn (`RET_001`: 0.35 trên DAppSCAN, 0.002 trên Salzano). Chạy `--no-fitprec`:

| lớp | thay đổi khi bỏ đặc trưng đó |
|---|---|
| Timestamp / Salzano | precision 0.328 → **0.633** (và F1 0.160 → 0.503) — cải thiện lớn |
| UnusedReturn / SmartBugs | precision 0.852 → 0.600 — **mất cổng** |
| IntegerOU / Salzano | 0.440 → 0.200 — xấu đi |

**Giả thuyết của tôi sai ở mức tổng thể**: bỏ đặc trưng đó giúp một lớp rất nhiều và làm hỏng lớp
khác. Nó không phải thủ phạm duy nhất. Giữ nguyên tập đặc trưng đầy đủ, ghi lại ablation.

## 4. Vì sao 8 lớp hỏng, và yếu tố giới hạn thật

fit precision cao (0.64–1.00) rồi sụp trên cổng — model khớp **phân phối nhãn của DAppSCAN**, không
khớp lỗ hổng. Và G14 đã nói phân phối đó là gì: 248/335 ca miss của DAppSCAN nằm trên hàm **không
chứa điều kiện ngữ nghĩa của chính lớp đó**, vì annotation của auditor nói về tính chất cấp hợp đồng
và liên hàm. Model học từ corpus đó thì học đúng cái đó — và nó không mô tả lỗi sách giáo khoa trong
một hàm của Salzano/SmartBugs.

**Yếu tố giới hạn là corpus train, không phải kiến trúc.** DAppSCAN là corpus duy nhất được phép fit
(`HANDOFF.md:85`), và nhãn của nó không phải nhãn mà model cần.

Một tín hiệu nhất quán đáng ghi: **UnusedReturn cũng là lớp duy nhất dùng được trong công trình
label model trước** (F1 0.880 trên Salzano, các lớp khác dưới 0.21). Hai cách tiếp cận khác nhau,
cùng một lớp. Signature của nó học được thật; của các lớp khác thì không, với tập đặc trưng này và
corpus train này.

## 5. Việc tiếp theo, theo đúng thứ tự ưu tiên mà số liệu chỉ ra

1. **`dfhl_v1` — 248 hợp đồng bị khai thác thật.** Nguồn train duy nhất có nhãn **chắc chắn** (giao
   dịch on-chain, không phải ý kiến auditor) và **ở mức hàm**. Đang chặn ở **một quyền Bash** để tải
   source từ Sourcify; `fetch_sources.py` đã viết xong, host đã được phê duyệt. Đây là đòn mạnh nhất
   còn lại và là thứ duy nhất nhằm đúng vào yếu tố giới hạn.
2. Chuyển **UnusedReturn** sang model trong đường ống gắn nhãn (qua đủ ba cổng).
3. Không mở rộng tập đặc trưng cho 8 lớp còn lại trước khi có corpus train thứ hai — ablation ở §3
   cho thấy thêm/bớt đặc trưng chỉ chuyển thắng từ lớp này sang lớp khác.

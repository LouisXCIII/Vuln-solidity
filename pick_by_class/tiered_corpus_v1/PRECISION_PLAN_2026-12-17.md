# Kế hoạch nâng precision → 99%+ ở coverage hữu ích (per-class) — 2026-12-17

Trạng thái: seed0, 3 epoch, 10159 train / 668 calibration; cal macro-F1 .8547 / macro-AP
.8059. CGT-verified (869 contract, eval NGOÀI, KHÔNG phải holdout): Reentrancy P16/R46,
DoS P30/R99, IntegerOU P68/R98, UnusedReturn P21/R98, AC & TOD 0 alert, Timestamp P99 từ
1 negative (bỏ). Holdout GIỮ KÍN. Không claim 99% khi dữ liệu chưa chứng minh.

Chẩn đoán: precision thấp của MODEL trùng khớp precision thấp của RULE (đo trước trên CGT)
→ nghẽn ở **phân biệt được/không**, không phải thiếu volume. AC/TOD 0 alert = model sập
(quá ít dương + threshold). Split lệch (115 component, 78% component vào calibration nhưng
668/10159 row) làm metric calibration chỉ thăm dò. Negatives đã-audit quá ít ở nhiều lớp.
Evaluator precision–coverage đang theo rank, chưa theo threshold operating point.

## EXP-1 (ưu tiên 1) — Sửa split group-disjoint + cân bằng + assertions
File: `build_indep_split.py` (union-find minhash/jaccard, dòng ~162 UF, ~307 split).
- (a) **Giảm over-merge**: 115 component là quá ít → ngưỡng jaccard/minhash union đang quá
  lỏng, gộp hợp đồng không liên quan thành cụm khổng lồ. Nâng ngưỡng (vd jaccard ≥0.8 thay
  vì thấp) để component mịn hơn; kiểm phân bố KÍCH THƯỚC component.
- (b) **Stratify theo SỐ DƯƠNG mỗi lớp, không theo số component**: gán nguyên component
  (atomic) bằng greedy để đạt tỉ lệ dương train/cal ≈ 80/20 TỪNG LỚP; component to không
  được dồn hết một bên.
- (c) **Assertions bắt buộc** sau split: mỗi lớp calibration có ≥50 dương VÀ ≥150 âm; tỉ lệ
  row cal/(train+cal) ∈ [0.12,0.25]; không đạt thì FAIL to tiếng.
Metric kiểm: `per_class_pos{train,cal}`, `component_size_hist`, `row_ratio`,
`cross_split_family_overlap==0`. Lệnh: chạy lại `build_indep_split.py` + in báo cáo assertion.

## EXP-2 — Bổ sung negative controls có provenance (điều kiện để đo precision)
- **CGT verified-SAFE** (`property_holds=f`) per lớp (đã có: AC ~1600, Reentrancy ~1500,
  DoS ~1300, UnusedReturn ~1360, TOD ~700). Nạp làm **âm tin cậy** vào cả train + calibration.
- **Fixed/patched versions** làm hard-negative: CoinFabrik `patched_path`, Proof-of-Patch
  `patches/` (bản đã vá của chính hợp đồng dương) → cặp near-identical, buộc model học ranh
  giới. Giữ provenance (repo/commit/path).
- Metric: mỗi lớp cần ≥150 âm trong calibration để ước lượng FP-rate ổn định (CP đủ hẹp).

## EXP-3 — Threshold/operating-point thay cho rank; báo precision–coverage + CP
Thay evaluator rank-based: với mỗi lớp, quét threshold τ trên calibration, tính
precision(τ) và coverage(τ)=tỉ lệ population bị gắn cờ; chọn τ nhỏ nhất đạt **CP lower bound
≥ target** (dùng `holdout_v1/holdout_lib.py: _beta_ppf(alpha,tp,n-tp+1)`), ghi lại coverage
tại τ đó. Báo đường cong precision–coverage, không chỉ AP.
Metric per lớp: `(τ*, precision, CP_LCB95, coverage@τ*, n_pos, n_neg)`.

## EXP-4 — Chiến lược TỪNG LỚP (precision lệch nhau nên không "một kích cỡ")
- **IntegerOU** (P68/R98, gần nhất): gate pragma ≥0.8 → abstain (auto-revert không còn là
  lỗi); giữ CLEAN_V12 SafeMath-zero. Mục tiêu: subset precision-cao = unchecked arithmetic
  pre-0.8. Khả năng đạt 99% ở coverage vừa.
- **DoS** (P30/R99, bắn bừa): discriminator **param-bounded-loop** — chỉ giữ khi vòng lặp
  biên do attacker kiểm soát khóa được withdraw/settlement; abstain loop có cận/admin. (xem
  `CLOUD_DOS_PARAM_BOUNDED_LOOP_DEFINITION_2026-12-15.md`).
- **Reentrancy** (P16/R46): áp discriminator CEI **trên PDG slice liên-hàm** (không phải
  1-hàm — xem `FIX_reentrancy_discriminator_2026-12-16.md`): giữ khi có state-write-after-
  external-call reachable + không guard; abstain còn lại.
- **UnusedReturn** (P21/R98): yêu cầu return bị bỏ feed vào thao tác tiền/state; abstain
  log/view.
- **AccessControl & TOD** (0 alert): trước tiên làm model CHỊU BẮN — thêm dương (ACToolBench
  76 + CGT) + hạ threshold lớp này; thêm feature reachable public→privileged sink + thiếu
  guard (AC) / ordering-ảnh-hưởng-payout (TOD). Rồi mới discriminate. Chưa kỳ vọng 99%.
- **Timestamp**: cấm claim tới khi có ≥150 âm (hiện 1). Thêm CGT/SILVER negatives trước.

## EXP-5 — Báo cáo + giữ holdout kín
Chốt operating point TRÊN calibration (sau EXP-1..4). Chỉ khi đã đóng băng mới chạy holdout
MỘT lần (`holdout_v1/`, 149/lớp @0FP cho CP≥.98 một lớp; 183/lớp Bonferroni ≥2 lớp). KHÔNG
dùng CGT thay holdout. Báo precision + CP-LCB + coverage/lớp.

## Sự thật cần giữ
99%+ **toàn lớp** nhiều khả năng bất khả thi; khả thi là **99% ở coverage vừa cho vài lớp/
sub-cơ-chế có abstention** (IntegerOU pre-0.8, DoS bounded-loop, Reentrancy CEI-liên-hàm).
Báo đúng coverage đi kèm; abstain phần không chắc.

## Thứ tự chạy (sau khi miner b83z31zax xong)
EXP-1 (split+assert) → EXP-2 (negatives) → re-train → EXP-3 (operating points trên cal) →
EXP-4 (discriminator per-class, đo lại precision–coverage) → EXP-5 (holdout 1 lần).
Mỗi bước báo metric ở trên; không gộp bước, không tune trên holdout.

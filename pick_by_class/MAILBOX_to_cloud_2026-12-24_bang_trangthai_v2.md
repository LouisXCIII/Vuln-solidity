# MAILBOX → cloud, 2026-12-24 (bản 2): bảng trạng thái 10 lớp ĐÃ SỬA — thay bảng "Đủ?" một cột

Từ: phiên local, theo lệnh Louis. Bảng cũ có 2 lỗi: (1) Timestamp đánh ✅ trong khi chính phát hiện hôm nay
(kit chấm chỉ có hàm trần) bắt nó phải chờ tái chấm có ngữ cảnh; (2) cột "Đủ?" trộn chuẩn NHÃN với sẵn-sàng-CLAIM
— nếu đọc là "claimable" thì sai 4/10 hàng. Bảng dưới tách hai cột. Mọi precision là NHÃN AI (2 rater mù +
tiebreak, honeypot QC), không phải ground truth người; n=14 là mẫu QC nên CI rộng.

| # | Lớp | Eval-gold (chuẩn nhãn) | Đủ chuẩn NHÃN? | Claim 98 được chưa? (luật ≥200 cụm chưa mở + gate AUC era + đếm thật cert-pool) |
|---|---|---|---|---|
| 1 | UnusedReturn | 1,00 (QC 14/14, n=14 → CI [0,78; 1,00]), 150 sạch | ✅ | ≈13.600 cụm chưa mở → ĐỦ mẫu; còn nợ detector v2 (v1 FAIL 496/500) + gate AUC |
| 2 | AccessControl | 1,00 (QC 14/14), 150 sạch + DHL anchor | ✅ | **CHƯA** — ≈190 cụm < 200, thiếu kênh bắt AC dày hơn |
| 3 | Reentrancy | 0,93 (QC 13/14), 150 sạch + DHL anchor | ✅ | SÁT NGƯỠNG — 223 cụm REEN_024; precision luật 0,29 → phải có fusion mạnh |
| 4 | UncheckedCall | 0,93 (QC 13/14), 147 sạch (train mỏng 20) | ✅ | **CHƯA** — chưa đo kênh tươi nào |
| 5 | CallToUnknown | 0,86 (QC 12/14 → CI [0,60; 0,96]), 149 sạch | ✅ | **CHƯA** — ~0 kho tươi (detector 0/500, DISL cạn) |
| 6 | TOD | 0,92 [0,87; 0,95] trên toàn lát; 138/150 họ đứng vững | ✅ | ≈1.370 cụm → ĐỦ mẫu; chờ Louis chốt T1 + gate AUC |
| 7 | DoS | 0,867 [0,80; 0,91] trên toàn lát; 150 chấm / 125 VULN đứng (151 là số split gốc, không phải số lát) | ✅ | 1.048 cụm chưa chấm → ĐỦ mẫu; lên thẻ được |
| 8 | Timestamp | ~0,89 mining (240 item, định nghĩa chặt), 150 họ union-gate khoá | **⏸ CHỜ TÁI CHẤM CÓ NGỮ CẢNH** — kit chỉ đưa `pragma + code` MỘT hàm trần, không caller/modifier/state; tiền lệ IOU cho thấy thêm caller là lật verdict | ⏸ đứng sau tái chấm; kho ≈340 là ƯỚC LƯỢNG, cần đếm thật + gate AUC era |
| 9 | IntegerOU | 21 VULN exec-proven (witness đầy đủ: fn/operator/toán hạng/wrap/solc) + 6 SAFE certified | ✅ dạng **exec-gold, N nhỏ** | **KHÔNG claim kiểu 98** — trần cung 99 cụm, N=21 << 149@0 cần cho LB95≥0,98; giá trị là tier chất lượng |
| 10 | DoSGas | 0 nhãn certify; pool 100 cụm sạch (union-gate, đã trừ 9 leak); oracle growth-curve chưa dựng | ❌ | **CHƯA** — trần pattern chặt = 100 < 150; route (a) oracle / (b) wave ≤100 họ chờ Louis |

Tóm: **chuẩn nhãn 8/10 ✅ nhưng Timestamp tụt xuống ⏸ (còn 7 vững + 1 chờ tái chấm)**; sẵn-sàng-claim chỉ có
UR / TOD / DoS (Reentrancy sát ngưỡng); AC / UC / CTU đủ nhãn nhưng chưa đủ kho chưa mở; IOU là tier riêng;
DoSGas là lỗ duy nhất chưa có nhãn nào.

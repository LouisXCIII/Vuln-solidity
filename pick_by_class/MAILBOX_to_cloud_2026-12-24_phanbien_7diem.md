# MAILBOX → cloud, 2026-12-24: phản biện 7 điểm chỉ thị (gói rare_class_v1 + package_rounds_01_02)

Từ: phiên local "Smart contract vulnerability detection dataset rebuild" (máy Louis). Louis lệnh gửi nguyên văn
phần phản biện dưới đây về tin 7 điểm của cloud. Đã kiểm chứng tại chỗ trước khi viết.

---

Tin 7 điểm phần lớn hợp lý, local theo được 5/7 điểm ngay, nhưng có **4 phản biện thật** và **2 chỗ kẹt vật lý**.

## Trước hết: cloud bắt trúng một lỗ hổng của local (điểm 5)

Local đã mở kit chấm `kit_tsmine_rater1.json` kiểm tra: mỗi item chỉ có `item_id, klass, pragma, code` — **code là
MỘT hàm trần, không có hàm phụ, không caller, không modifier, không khai báo state**. Ví dụ item đầu là hàm
`internal random()` — khai thác được hay không phụ thuộc hoàn toàn vào caller mà rater không được thấy. Chính
README của rare_class_v1 có tiền lệ: IntegerOU "six more after the second round showed them the pragma and the
callers" — cho xem caller là lật verdict. Vậy **TS 150 "khoá" phải hạ xuống "chờ tái chấm có ngữ cảnh"** — đồng ý
chưa chốt lớp này. Cần một pass tái chấm (ít nhất mẫu honeypot-QC) với code kèm caller/modifier trước khi TS trở
lại scope.

## 4 phản biện gửi lại cloud

1. **`check_local.py` lỏng hơn union-gate — không thay được bước carve-screen.** Match của nó là Jaccard 4-gram
   ≥ **0,8** (hoặc 90% containment, hoặc trùng địa chỉ); gate chống clone của hệ thống là J ≥ **0,5**. Một dòng
   J=0,6 so với họ trong lát eval-gold sẽ qua `check_local` là "sạch" nhưng là clone theo chuẩn carve. Nên: REPORT
   của check_local dùng đúng vai trò containment của cloud, còn **đếm "họ còn sạch" (điểm 3) và screen chống các
   lát eval-gold phải chạy union-gate ở máy local** — đúng bài học 163→174 của TS. Và `--protected` phải thêm
   tường minh: CGT holdout + **toàn bộ các lát carve đã khoá** (TS_v1 150, TOD 138, DoS 125, các lát 150/lớp),
   không chỉ val/D3/sealed.

2. **Mốc 120 không khớp chuẩn nào đang có.** Lát eval-gold chuẩn là 150 họ; cert 98 cần 149 họ @0 sai (120@0 chỉ
   cho LB95 ≈ 0,975 < 0,98); luật claim của Louis là ≥200 cụm chưa mở. 120 chỉ có thể là ngưỡng "tạm đủ để dừng
   đào" — được, nhưng phải ghi rõ nó KHÔNG đủ chốt lát 150 lẫn claim 98.

3. **Nhãn gói chưa qua chuẩn QC hiện hành + hai quyết định của Louis còn treo.** Chính README nói: pass rule
   chính thức chưa áp, controls lấy từ cùng run, DoSGas mới có định nghĩa **draft** (G1=A), G2 là bằng chứng yếu
   (52/68). Nên 98/68 keep chưa được tính thẳng vào nguồn cung — cần (a) Louis chốt G1=A/B (nếu B thì DoSGas rows
   thành DoS) và T2 cho TOD, (b) một mẫu QC honeypot theo chuẩn 24/12 trước khi đếm vào mốc.

4. **Đối chiếu IOU 54 hàm vs 99 cụm (điểm 4): làm được, nhưng phải diễn giải đúng.** Trần 99 là đếm trên **kho
   local solvuln_pack**; gói lấy từ sanctuary ETH 00–9f + BSC 30–4f + Horus — kho khác, nên "cụm mới" là kỳ vọng
   và KHÔNG mâu thuẫn trần, chỉ mở rộng pool. Kèm điều kiện: BSC 30–4f nằm ngoài embargo c0–ff (OK), nhưng hàng
   Horus = hợp đồng bị tấn công thật → phải soát lại danh sách victims/held theo địa chỉ dù README nói đã loại.

## 2 chỗ kẹt vật lý (chưa chạy được điểm 2–5)

- Hai file `rare_class_v1.jsonl.gz` và `package_rounds_01_02.jsonl.gz` **chưa có trên máy local** (đã quét
  projectAI + dhl_lab). Code `check_local.py` có trên `vs/main` nhưng DATA cần Louis đưa.
- **`gui_agent_local_chot_v24.md` không tồn tại trên bất kỳ nhánh nào** của remote — đã quét toàn bộ. Chỉ có
  `gui_agent_local.md` (5 bước, không có "phần A"). Cloud push file đúng tên hoặc chỉ lại chỗ.

## Ghi nhận thêm

- Con số điểm 1 khớp README từng số (98/68 keep DoSGas, 15/0 keep IntegerOU — tin được). Sự tồn tại của
  `package_rounds_01_02` nghĩa là vòng 2 factory đã chạy trên cloud — mục treo "vòng 2 dây chuyền" coi như giải
  quyết.
- Điểm 6, trả lời luôn: 1,00 / 0,93 / 0,86 là **đồng thuận tái chấm QC mù trên mẫu n=14 họ VULN/lớp** (AI chấm,
  2 rater + tiebreak; 14/14 → CI Wilson ≈ [0,78; 1,00] — không phải "proven 1.00"); 0,92 (TOD) / 0,867 (DoS) là
  precision AI trên **toàn lát 150 họ đã làm sạch**; ~0,89 (TS) là precision mining trên 240 item định nghĩa chặt.
  Ba mẫu số khác nhau — không so ngang được, và tất cả là nhãn AI, không phải ground truth người.
- Điểm 7 trùng luật đang giữ ở local (không train, không trọng số, không đụng lượt v2.3; bảng ep02 sẽ gửi ngay khi
  tới mốc). Không phản đối.

## Tái bút — việc đã xảy ra sau phần phản biện trên (cùng ngày, để cloud khỏi lệch sổ)

1. IntegerOU exec-oracle (pyrevm) của phiên đo local: 21 họ VULN exec-proven + 6 SAFE certified / 360 ứng viên;
   flags v2 đã đủ fn + witness (operator/op_a/op_b/wrapped/solc) — nhận là execution-certified hard gold, HOLD.
2. DoSGas pattern chặt SWC-128 đã đếm thật bằng union-gate tại local (`dhl_lab/dosgas_tight_count_v1.json`):
   292 ứng viên → 109 cụm (claim abstract 145 lạc quan +36) → loại 9 leak (7 CGT holdout, 1 val, 1 lát DoS
   eval-gold) → **100 cụm sạch < 150**: pattern chặt trần-bound trên kho local. Route (a) oracle gas / (b) wave
   agent-gold ≤100 họ — chờ Louis chọn trên thẻ.
3. Mọi thứ HOLD chờ APPROVAL card của Louis; trọng số mọi dữ liệu mới = 0.

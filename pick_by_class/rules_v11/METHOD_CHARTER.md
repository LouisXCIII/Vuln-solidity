# Tôn chỉ làm việc trên bộ rule

Ghi lại để giữ, và để phiên sau không phải rút ra lại. Dữ liệu thô và sổ nguyên nhân đi kèm:
`ROOTCAUSE_LEDGER.md`, `fp_registry_*.tsv.gz`, `miss_registry_*.tsv.gz`, `fp_samples_*.md`, `miss_samples_*.md`.

## Vòng làm việc

1. **Chạy và đo.** Luôn báo **cả recall và fpr**, không bao giờ chỉ một trong hai.
2. **Chạy sai thì ghi lại ngay** — không chỉ con số tổng hợp mà **từng ca**, kèm mã nguồn.
   `fp_registry.py` và `miss_registry.py` làm việc này; chạy lại được cho mọi benchmark mới.
3. **Truy nguyên vì sao sai**, trên ca cụ thể, bằng cách dựng ví dụ tối thiểu để kiểm giả thuyết —
   không đoán. Nguyên nhân thật thường **không nằm ở luật mà ở tầng dưới nó**
   (ví dụ `TOD_V12`: luật đúng, dataflow đúng, nhưng predicate "đâu là external call" sai từ vựng → sụp hết).
4. **Đọc lý thuyết** trước khi tự nghĩ cách sửa: repo công cụ uy tín, tạp chí/hội nghị, và **tấn công thật**.
   Nguồn đã dùng và giấy phép từng nguồn: `ROOTCAUSE_LEDGER.md` §E.
5. **Sửa, rồi đo lại.** Nếu phép đo bác bỏ thì **hoàn lại và ghi vào sổ** — đừng sửa lặng lẽ.
6. **Kiên trì.** Trong một phiên: 11 giả thuyết bị bác bỏ, 5 lỗi của chính mình, 2 lần phải hoàn lại
   một thay đổi đã ship. Đó là tiến độ bình thường, không phải thất bại.

## Tám quy tắc đã trả giá để có

1. **Đo trên HAI benchmark trước khi kết luận.** Hai lần một ý tưởng đúng trên DAppSCAN lại có hại trên
   Salzano. Một luật mạnh trên corpus 0.4.x có thể bằng 0 trên DeFi hiện đại và ngược lại.
2. **Quyết định theo đúng ĐƠN VỊ mà chỉ số dùng.** L1 đếm theo **hàm**; quyết định theo số **finding**
   TP/FP là sai. Đây là lỗi làm hỏng bản suppression đầu tiên: `CallToUnknown` 0.545 → 0.091.
3. **"FP" chưa phải FP thật cho tới khi đọc nó.** Ba loại cần xử lý ngược nhau: FP thật (veto được),
   TP chưa annotate (veto là phá recall), lệch định nghĩa (rule không chữa được).
4. **Lệch định nghĩa là bài toán taxonomy, không phải bài toán rule.** Đã gặp 4 lần: AccessControl
   centralization, `safeApprove` trả void, TOD gộp ≥4 cơ chế, DoSGas/CallToUnknown.
5. **`anchors()` phải lọc `KEEP`.** Nếu không thì đo một thứ, chạy một thứ khác. Đã mắc 2 lần.
6. **Chỉ soi nửa dev.** Tách theo **thư mục audit** (không theo file, vì file trong cùng DApp là gần trùng lặp).
   Nửa hold và benchmark thứ hai chỉ để đo, không để phát triển luật.
7. **Chạy phép kiểm TRẦN trước khi viết luật.** `preflight_mech.py`: một anchor mới chỉ thêm L1 được trên
   hàm hiện **không có anchor nào** của lớp đó, nên trần = số hàm `no_anchor` trong `miss_registry`. Ba lần
   trong một phiên tôi viết luật đúng về cơ chế mà vô dụng làm anchor, vì hàm mang cơ chế đó đã có anchor rồi.
   `int_v12` có trần 4 hàm / 155 — biết trước thì đã không viết.
8. **Lấy TỪ VỰNG của công cụ khác, đừng lấy NGƯỠNG của chúng.** Slither/Mythril/Remix đạt precision
   .19/.22/.19 trên dữ liệu nhãn người; chúng mạnh về biết-cần-tìm-gì, không mạnh về độ chính xác.

## Một giới hạn nói một lần, rồi không bàn lại

"Không bỏ sót, không bắt sai với **mọi** trường hợp" là không đạt được: xác định một trạng thái có khai
thác được hay không là bài toán **không quyết định được**, và mọi luật ở đây đều là xấp xỉ.

Cái **đạt được**: giảm sai theo từng nguyên nhân, đo từng bước, và **từ chối những cải tiến mà phép đo
bác bỏ**. Trong một phiên, cách này đưa DAppSCAN L1 từ 0.509 lên 0.573, AccessControl 0.075 → 0.566,
UnusedReturn 0.583 → 0.680, Reentrancy 0.349 → 0.442 — toàn bộ trên dữ liệu chưa soi.

## Nguồn tấn công thật

Ràng buộc của repo (`HANDOFF.md:85`, `:99`): **DeFiHackLabs từ 2025 trở đi KHÔNG được đọc**;
**trước 2025 là T1-EXPLOIT**, được dùng.

Đã kiểm kê: 596 PoC pre-2025, trong đó **243 địa chỉ contract bị khai thác duy nhất** (2017–2024,
8 chain) → `exploited_addresses.tsv`. Giá trị của nguồn này: một hàm **đã bị khai thác thật** là TP chắc
chắn — sạch hơn annotation của auditor — và nó cho một **ràng buộc cứng lên veto**:
*không veto nào được phép làm im một hàm đã bị tấn công thật.*

Hạn chế đã kiểm: PoC là test Foundry fork on-chain nên **mã nguồn hàm bị khai thác không nằm trong repo**.
Để dùng được cần lấy verified source theo 243 địa chỉ đó từ explorer (một API key Etherscan V2 phủ mọi chain).

# Việc cho agent trên máy louis: gắn nhãn SAFE cho mẫu âm cùng nguồn (UncheckedCall, UnusedReturn, Reentrancy, IntegerOU)

**louis đã duyệt ngày 2026-12-24, có điều kiện: chỉ ghép vào v2.4 lớp nào đã lọc trùng D3 và val, và đọc lại 20 hàm không có hàm sai.**
Làm hai lượt. Lượt 1: chạy, lọc trùng, gửi báo cáo và 20 hàm mỗi lớp, chưa ghép gì. Hai AI chấm mù các hàm đó. Lượt 2: chỉ ghép những lớp được Claude báo là đạt.
TOD và DoS không đạt ngưỡng nên công cụ không xuất hai lớp này. Đừng bật `ALL_CLASSES`.

## Chạy
1. Lấy nhánh `claude/project-thread-f5jgxu` (PR 18) vào một bản clone riêng. Cần `SOLC_DIR` có các file `solc-vX.Y.Z` như khi chạy rule v13. Không cần GPU hay máy ảo EVM.
2. Lập `files.txt`: các file .sol gốc của nguồn đang có mẫu dương bốn lớp này. Phải là cả file, không phải lát cắt hàm.
   `python3 pick_by_class/safe_labeler_v1/label_files.py files.txt out_calls.jsonl`
   `python3 pick_by_class/safe_labeler_v1/proof_files.py files.txt out_proofs.jsonl`
3. Chỉ lấy dòng `label = SAFE`. `label = null` nghĩa là không biết, KHÔNG phải có lỗi và cũng không phải an toàn.
4. Bỏ các dòng trùng: hash của protected registry (gồm D3), val v2.2, ô eval, 214 địa chỉ held của PR 22 và bản sao gần của chúng (4-gram Jaccard >= 0,5).
   Bỏ cả hàm đã có trong gói v2.4 bản 2, file `v2.4/addon/addon_rows.jsonl.gz` (có trong `v24_addon_ban2.zip`):
   - UncheckedCall và UnusedReturn: hàm trùng `function_exact_hash` hoặc `function_abstract_hash` với dòng cùng lớp có `tier` = `V24-R0`. Reentrancy: tương tự với `V24-S1`.
   - Mọi lớp: hàm trùng hash hoặc gần giống (4-gram Jaccard >= 0,5) với dòng có `use` bắt đầu bằng `reserve_`. Đó là phần để dành đo model.
   Cùng một nhóm bản sao thì giữ nhiều nhất 3 hàm. Hàm đang mang nhãn VULN cùng lớp ở nguồn khác: không ghi đè, xuất riêng để đọc.

## Báo lại cho Claude trước khi ghép
- Số hàm và số nhóm theo lớp, src_kind, era, ast_mode; so với số mẫu dương cùng ô. Số bị bỏ ở từng loại trùng; số file không biên dịch được.
- 20 hàm đầu theo thứ tự ngẫu nhiên (seed 20261223) của mỗi lớp, kèm code.
- AUC của riêng độ dài hàm (số token) giữa mẫu dương và các hàm SAFE này, theo từng lớp. Ở gói v2.4 dựng trên máy ảo, hàm IntegerOU an toàn quá ngắn nên chỉ độ dài đã đạt AUC 0,81 và lớp này bị bỏ ra.
- Số mẫu dương yếu của Reentrancy và IntegerOU được gắn SAFE. Dự kiến rất ít: trên 1.200 file BSC chỉ có 41 trên 1.506 và 3 trên 2.185.
- Số mẫu dương yếu IntegerOU nằm trong hàm biên dịch từ 0.8 trở lên mà không có `unchecked`, ép kiểu hẹp hay assembly. Theo định nghĩa chúng không phải IntegerOU. Chỉ đếm, chưa xóa.

## Khi ghép (lượt 2, từng lớp một)
- Một lớp có dù chỉ 1 hàm sai trong 20 hàm đọc lại thì không ghép lớp đó.
- Độ dài: nếu AUC của độ dài trên 0,75 thì chọn các hàm SAFE có độ dài tương đương mẫu dương rồi đo lại. Vẫn trên 0,75 thì chưa ghép lớp đó.
- Anchor đặt tại chính lời gọi hoặc phép tính, cùng cách cắt với mẫu dương. Nếu chỉ mẫu âm có kiểu anchor này thì chưa ghép: đó là đường tắt mới.
- Trọng số đề xuất 0,97 (cận dưới đo được). Đây là đề xuất của Claude, louis có thể đổi.
- Chạy leak_check (2a7ed8b, không sửa) trên bản ghép, xem AUC của src_kind, anchor, era trong bốn lớp. IntegerOU chỉ có mẫu âm dưới 0.8, nên xem kỹ era.
- Model có thể học "có require hoặc SafeMath là an toàn". Đo riêng trên hàm có kiểm tra ở chỗ khác nhưng vẫn có lỗi.

## Giới hạn
- 100/100 mỗi lớp là do hai AI chấm, trên file sanctuary, không phải trên nguồn của v2.2. Vì vậy cần đọc lại 20 hàm ở trên.
- Ranh giới UncheckedCall / UnusedReturn dùng bản nháp U1-A. Reentrancy dùng A23: token do owner đặt được coi là an toàn. louis đổi một trong hai điểm này thì phải lọc lại nhãn.

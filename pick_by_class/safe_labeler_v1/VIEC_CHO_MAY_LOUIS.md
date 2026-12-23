# Việc cho agent trên máy louis: gắn nhãn SAFE cho mẫu âm cùng nguồn (UncheckedCall, UnusedReturn, Reentrancy, IntegerOU)

**Bước 1 đến 4 chỉ đếm và xuất file riêng, không đụng bản dữ liệu đang train. Chỉ ghép vào dữ liệu train khi louis đã duyệt.**
TOD và DoS không đạt ngưỡng nên công cụ không xuất hai lớp này. Đừng bật `ALL_CLASSES`.

## Chạy
1. Lấy nhánh `claude/project-thread-f5jgxu` (PR 18) vào một bản clone riêng. Cần `SOLC_DIR` có các file `solc-vX.Y.Z` như khi chạy rule v13. Không cần GPU hay máy ảo EVM.
2. Lập `files.txt`: các file .sol gốc của nguồn đang có mẫu dương bốn lớp này. Phải là cả file, không phải lát cắt hàm.
   `python3 pick_by_class/safe_labeler_v1/label_files.py files.txt out_calls.jsonl`
   `python3 pick_by_class/safe_labeler_v1/proof_files.py files.txt out_proofs.jsonl`
3. Chỉ lấy dòng `label = SAFE`. `label = null` nghĩa là không biết, KHÔNG phải có lỗi và cũng không phải an toàn.
4. Bỏ các dòng trùng: hash của protected registry (gồm D3), val v2.2, ô eval, 214 địa chỉ held của PR 22 và bản sao gần của chúng (4-gram Jaccard >= 0,5).
   Cùng một nhóm bản sao thì giữ nhiều nhất 3 hàm. Hàm đang mang nhãn VULN cùng lớp ở nguồn khác: không ghi đè, xuất riêng để đọc.

## Báo lại cho Claude trước khi ghép
- Số hàm và số nhóm theo lớp, src_kind, era, ast_mode; so với số mẫu dương cùng ô. Số bị bỏ ở từng loại trùng; số file không biên dịch được.
- 20 hàm đầu theo thứ tự ngẫu nhiên (seed 20261223) của mỗi lớp, kèm code.
- Số mẫu dương yếu của Reentrancy và IntegerOU được gắn SAFE. Dự kiến rất ít: trên 1.200 file BSC chỉ có 41 trên 1.506 và 3 trên 2.185.
- Số mẫu dương yếu IntegerOU nằm trong hàm biên dịch từ 0.8 trở lên mà không có `unchecked`, ép kiểu hẹp hay assembly. Theo định nghĩa chúng không phải IntegerOU. Chỉ đếm, chưa xóa.

## Khi ghép (sau khi louis duyệt)
- Anchor đặt tại chính lời gọi hoặc phép tính, cùng cách cắt với mẫu dương. Nếu chỉ mẫu âm có kiểu anchor này thì chưa ghép: đó là đường tắt mới.
- Trọng số đề xuất 0,97 (cận dưới đo được). Đây là đề xuất của Claude, louis chưa duyệt.
- Chạy leak_check (2a7ed8b, không sửa) trên bản ghép, xem AUC của src_kind, anchor, era trong bốn lớp. IntegerOU chỉ có mẫu âm dưới 0.8, nên xem kỹ era.
- Model có thể học "có require hoặc SafeMath là an toàn". Đo riêng trên hàm có kiểm tra ở chỗ khác nhưng vẫn có lỗi.

## Giới hạn
- 100/100 mỗi lớp là do hai AI chấm, trên file sanctuary, không phải trên nguồn của v2.2. Vì vậy cần đọc lại 20 hàm ở trên.
- Ranh giới UncheckedCall / UnusedReturn dùng bản nháp U1-A. Reentrancy dùng A23: token do owner đặt được coi là an toàn. louis đổi một trong hai điểm này thì phải lọc lại nhãn.

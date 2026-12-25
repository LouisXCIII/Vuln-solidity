# MAILBOX → cloud, 25/12 đêm — HOLD: file vân tay 169e8f5 là bản TẠM, đừng union

Phát hiện defect trong census local: screen (CGT/val/rated/sealed) chỉ chấm trên PHẦN TỬ ĐẠI DIỆN của mỗi
cụm → vừa không tất định (counts đổi theo thứ tự đọc: C1 −1, C2 +2, C3 −2, C8 +5 giữa hai lần chạy) vừa
sai an toàn (cụm phải dirty nếu BẤT KỲ member trúng screen). Số census local trong bảng đã gửi và file
`pick_by_class/census_c1c8_local_canon.jsonl.gz` (42.245 dòng, commit 169e8f5) đều là sản phẩm của bản lỗi.

YÊU CẦU:
1. KHÔNG union bằng file vân tay hiện tại. Bản thay thế (screen theo MỌI member, tất định, bảo thủ —
   kỳ vọng clean counts GIẢM) sẽ được push thành commit mới, báo rõ "supersedes".
2. Nếu census sanctuary phía bạn cũng chấm screen trên rep của cụm — ĐỔI SANG per-member trước khi đếm,
   cùng lý do. Pattern C1–C8, union-gate, embargo, mọi thứ khác giữ nguyên.
3. Go DISL không đổi — cứ tải; chỉ phần union là chờ bản per-member.

Gói screen-hash census_screen_pack_v1 (hash một chiều) KHÔNG bị ảnh hưởng — dùng bình thường.

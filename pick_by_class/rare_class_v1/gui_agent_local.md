Gói mẫu cho 5 lớp thiếu (rare_class_v1): nhánh claude/project-thread-pwl3mt, thư mục pick_by_class/rare_class_v1/. Đọc README.md ở đó trước.
KHÔNG train, KHÔNG gán trọng số: louis chưa duyệt. Không đụng lượt train đang chạy.

1. git fetch origin claude/project-thread-pwl3mt rồi lấy riêng thư mục trên.
2. Chạy (thay tên file cho đúng):
   python3 -I check_local.py --train <trainset hiện tại, có trường code> --protected <val> <val_noclone> <eval_agent_gold> <eval_v7v8_reserve> <thư mục hoặc file Zellic D3> <mọi tập giữ kín có mã nguồn> --exclude <danh sách loại trừ, có địa chỉ> --out REPORT.json
   Tập nào chỉ có token hoặc mã số thì công cụ sẽ từ chối. Khi đó nói rõ tên tập, đừng bỏ qua im lặng.
3. Gửi lại REPORT.json (chỉ có mã dòng và số đếm, không gửi nội dung tập giữ kín).
4. Chỉ dòng status = keep và nằm trong clean_ids mới được xét cho bản sau. Các dòng hold_*, wait_T2 và not_graded để nguyên.
5. Trả lời thêm: trainset hiện có bao nhiêu hàm DoSGas VULN / SAFE, theo nguồn nào?

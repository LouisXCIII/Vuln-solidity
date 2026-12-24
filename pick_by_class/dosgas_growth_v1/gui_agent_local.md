Phần đo DoSGas chạy trên cloud, máy local không cần công cụ. Cần bạn xuất đúng 1 file. KHÔNG train, KHÔNG gán trọng số.

1. Xuất dosgas_100_cum.jsonl cho 100 cụm DoSGas sạch, mỗi dòng một cụm:
   {"id": "...", "chain": "eth" hoặc "bsc", "function": "tên hàm có vòng lặp", "pragma": "...", "contract": "tên hợp đồng", "address": "0x... nếu có", "source": "TOÀN BỘ mã nguồn của file hợp đồng"}
   - source phải là cả file. Hàm trần sẽ nhận trạng thái NOSOURCE và không đo được.
   - Giữ nguyên mã gốc, nhiều file thì nối lại đủ các file được import. Không lọc trước ca khó biên dịch: cloud thử tối đa 6 bản solc và báo từng lỗi.
   - Chỉ lấy cụm ngoài D3, sealed và val. Ghi số cụm không tìm được mã đủ.
2. Đưa file cho louis tải lên thread.
3. Ngưỡng: bạn đúng, 30M sai cho hợp đồng cũ (6,7M giữa 2017, 8M cuối 2017, 10M cuối 2019). Hiện nay mỗi giao dịch bị chặn ở 16.777.216 gas (EIP-7825, BEP-652), nên 30M cũng sai cho hiện tại.
   Lỗi là người lạ làm vòng lặp phình không giới hạn. Điểm vượt chỉ là độ mạnh của bằng chứng, không dùng để loại dòng.
4. NOCOMPILE: lần quét cloud trước chỉ 154 trong 1.815 hợp đồng ứng viên Ethereum không biên dịch được, nên đừng loại sẵn cụm 0.4.x.
5. FLAT, NOGROW, NOCALL nghĩa là chưa chứng minh được, KHÔNG phải SAFE.

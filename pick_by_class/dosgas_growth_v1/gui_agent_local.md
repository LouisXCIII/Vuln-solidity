Phần đo DoSGas chạy trên cloud, máy local không cần công cụ. KHÔNG train, KHÔNG gán trọng số.

1. Giữ nguyên file dosgas_100_nguon.jsonl.gz đã xuất, không cần xuất lại. louis tải file đó lên. Bộ chạy đã nhận các tên trường của bạn.
2. chain và address đang trống, nên thời của hợp đồng chỉ suy được từ pragma (mức sớm nhất có thể) và chain được coi là Ethereum. Nếu tra được address thì gửi thêm bảng cluster_id, chain, address, không bắt buộc.
3. Ngưỡng: bạn đúng, 30M sai cho hợp đồng cũ (6,7M giữa 2017, 8M cuối 2017, 10M cuối 2019). Hiện nay mỗi giao dịch bị chặn ở 16.777.216 gas (EIP-7825, BEP-652), nên 30M cũng sai cho hiện tại.
   Lỗi là người lạ làm vòng lặp phình không giới hạn. Điểm vượt chỉ là độ mạnh của bằng chứng, không dùng để loại dòng.
4. NOCOMPILE: lần quét cloud trước chỉ 154 trong 1.815 hợp đồng ứng viên Ethereum không biên dịch được, nên đừng loại sẵn cụm 0.4.x.
5. FLAT, NOGROW, NOCALL nghĩa là chưa chứng minh được, KHÔNG phải SAFE.

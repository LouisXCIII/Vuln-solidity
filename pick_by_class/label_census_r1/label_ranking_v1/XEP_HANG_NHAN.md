# Xếp hạng nhãn để train (2026-12-26, giờ Việt Nam)
Chỉ là đề xuất, chưa phải duyệt train. "AI" = Opus và Sonnet chấm mù, chưa có người kiểm. Số lớp cũ lấy từ kết quả đã ghi, không chấm lại. Các gói có thể trùng nhau và trùng với D3 / val, máy local chưa kiểm hết.

| Hạng | Lớp | Hàm đã chấm, có lỗi / an toàn | Độ đúng đã đo | Mức hại | Thấy trong một hàm | Vướng |
|---|---|---|---|---|---|---|
| 1 | UnusedReturn | 1.885 / 1.142 | cảnh báo 443/446, AI | thấp đến vừa | có | dễ lấn át lớp khác, cần giới hạn số dòng |
| 2 | UncheckedCall | 270 / 396 | 216/217, chạy thật | vừa | có | |
| 3 | AccessControl | 245 / 328 | cảnh báo 74/74, AI | cao | có, nếu lát cắt kèm modifier | |
| 4 | BadRandomness (mới) | 134 / 0 | báo nhầm 0/75, bỏ sót 9 đến 11 % trên mẫu bẫy, AI | vừa đến cao | một phần, nhiều dòng cần hàm gọi | lô không đạt luật cũ, đã nới; 15/134 chứng minh được bằng chạy; chưa có mẫu an toàn; ước tính khoảng 470 cụm có lỗi |
| 5 | TOD | 89 / 159 | cảnh báo 191/191, AI, đều là trượt giá | vừa đến cao | có, với dạng trượt giá | câu hỏi T1 còn mở (trượt giá có tính là TOD không) |
| 6 | DoSGas | 126 / 82 (87 / 64 họ) | gas tăng ở 114/126 dòng có lỗi, 0/143 dòng an toàn | vừa | thường có | định nghĩa G1 còn là bản nháp |
| 7 | Reentrancy | 115 / 151 | nhãn luật cũ đúng 26 %; nhãn an toàn tự động 100/100, AI | cao | thường có | ít mẫu, quét thêm gần như không tăng |
| 8 | IntegerOU | 92 / 128 | nhãn luật cũ đúng 13 % | cao, gần như chỉ ở bản dưới 0.8 | có | phải trừ các dòng trong danh sách bỏ |
| 9 | Timestamp | 275 / 154 | chỉ 87/275 dòng thấy thời gian trong thân hàm; local báo khoảng 89 % nhãn có lỗi đã chấm chuyển thành an toàn | thấp đến vừa | thường không | đang để trọng số 0; phần dùng thời gian làm ngẫu nhiên nên về BadRandomness |
| 10 | DoS | 63 / 138 | nhãn luật cũ đúng 19 % | vừa | thường không | nhãn an toàn từng sai, phải trừ danh sách bỏ |
| 11 | CallToUnknown | 58 / 116 | mẫu thô đúng 1.696/3.642 | không rõ | một phần | hiếm: 6 mẫu mới trong khoảng 240.000 file |

Hàm đã chấm = gói v2.4 + rare_class_v1 + dataset_factory vòng 1 và 2, chưa trừ 31 dòng phải bỏ. Mức hại và cột "thấy trong một hàm" là nhận định của Claude, trừ Timestamp.

## Lớp mới chưa đủ số để xếp hạng
| Lớp | Cụm ứng viên sạch (regex, chưa phải lỗi) | Đã biết |
|---|---|---|
| Phát lại chữ ký (C7) | 874 | 42 và 30 họ mã có lỗi dùng được từ CrySol; mức hại hay tùy ý định |
| Khóa ether (C6) | 6.159 | 15 họ trong 873 file ngẫu nhiên; chứng minh được bằng chạy; hại thấp; cần cả hợp đồng |
| tx.origin (C1) | 3.363 | chưa đo |
| delegatecall (C2) | 704 | chưa đo; phần lớn lỗi thật nằm trong AccessControl |
| selfdestruct (C3) | 978 | chưa đo; như trên |
| Gửi tiền tùy ý (C8) | 6.354 | chưa đo; như trên |

Mẫu 30 hàm mỗi lớp đã rút và khóa, nhưng bước chấm bị bộ lọc an toàn của Claude chặn: 14 trong 16 lượt dừng, chỉ 2 lượt của Sonnet xong. Không đủ hai người chấm nên không có số nào được dùng. Bước này không được thử lại.
Câu "phần lớn lỗi thật nằm trong AccessControl" là suy luận từ định nghĩa, chưa đo.

## Đề xuất
- Nhóm chính, 7 lớp: UnusedReturn, UncheckedCall, AccessControl, BadRandomness, TOD, DoSGas, Reentrancy.
- Vẫn train nhưng chỉ dùng nhãn đã chấm, tắt nhãn luật cũ, không cho cảnh báo: IntegerOU, Timestamp, DoS, CallToUnknown.
- C2, C3, C8 nếu đo được thì nhập vào AccessControl thay vì mở lớp mới. C7 và C6 chờ.
- Trước khi train: BadRandomness cần mẫu an toàn; local soi trùng D3 / val / niêm phong; louis trả lời T1 và G1.

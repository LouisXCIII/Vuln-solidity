# Người chấm phải thấy gì

Một nhãn chỉ có trọng số khi trang chấm đủ các phần dưới đây và hai người chấm mù cùng ý. Thiếu một phần thì trọng số là 0. Thiếu ngữ cảnh không bao giờ biến nhãn lỗi thành an toàn, cũng không biến an toàn thành lỗi.

## Bắt buộc, mọi lớp

1. Dòng `pragma` và phiên bản biên dịch thật nếu biết.
2. Tên hợp đồng được triển khai và thứ tự kế thừa. Hàm bị ghi đè phải kèm bản gốc nếu có gọi `super`.
3. Toàn bộ thân hàm cần chấm.
4. Thân của mọi modifier trong phần đầu hàm. Chỉ có tên như `nonReentrant` là chưa đủ.
5. Thân của mọi hàm nội bộ và hàm thư viện mà nó gọi, đi hết chuỗi gọi.
6. Biến trạng thái, struct, hằng số mà các phần trên đọc hoặc ghi, kèm giá trị ban đầu và constructor.
7. Mọi hàm khác ghi vào các biến đó, kèm modifier của chúng.
8. Nếu hàm cần chấm, hoặc hàm ghi ở mục 7, là `internal` hay `private`: mọi hàm gọi tới nó, lên tới hàm public.
9. Interface của hợp đồng ngoài được gọi.
10. Không cắt trang. Phần nào thiếu phải ghi rõ là thiếu.

Người chấm không được thấy: tên luật, nhãn cũ, nguồn của mẫu, tỷ lệ lỗi dự kiến. Cần biết thêm mã không có trên trang thì trả lời `UNSURE`, và dòng đó không được dùng.

## Mỗi lớp cần nhìn kỹ gì

| Lớp | Phần quyết định nằm ngoài thân hàm |
|---|---|
| Reentrancy | Thân khoá, các hàm khác đọc hoặc ghi cùng biến, hàm nhận callback như `_safeMint` |
| AccessControl | Thân modifier, ai ghi được `owner` hoặc vai trò, hàm khởi tạo |
| IntegerOU | Phiên bản Solidity, `SafeMath`, điều kiện chặn ở hàm gọi, ai ghi được toán hạng |
| TOD | Nguồn giá, mức nhận tối thiểu, ai đổi được giá hoặc phí |
| Timestamp | Hàm phụ sinh số ngẫu nhiên |
| DoS | Ai thêm được vào mảng, ai ghi được biến trong điều kiện, ai được trả tiền |
| DoSGas | Ai làm mảng dài ra, có chỗ nào chặn độ dài không |
| CallToUnknown | Ai đặt được địa chỉ đích |
| UnusedReturn, UncheckedCall | Kiểu của token hoặc lệnh gọi, hàm bọc như `safeTransfer` |

## Công cụ

`context_page.py` dựng trang từ **toàn bộ file nguồn**, không phải từ lát cắt, và tự báo `complete: false` khi thiếu thân modifier, hàm phụ, hợp đồng cha hoặc `pragma`. Đầu ra đưa thẳng vào `ai_grading_kit/kit.py`.

    python3 context_page.py functions.jsonl pages.jsonl

Giới hạn: công cụ tìm theo tên, không theo kiểu, nên trang có thể thừa hàm. Nó không theo biến được đọc trong assembly và không thấy mã của hợp đồng khác. Trên 404 hàm thử của gói v2.4, 399 trang được báo đủ.

Bộ chấm phải có mẫu đã biết đáp án ở cả hai phía cho từng lớp, trong đó có mẫu an toàn mà chỉ modifier hoặc hàm phụ mới cho thấy là an toàn. Một người chấm sai quá 10 % ở một phía thì cả lượt chấm không dùng.

## IntegerOU tạo bằng cách sửa bộ nhớ

21 dòng tạo ra bằng cách ghi 2^256-1 thẳng vào số dư không phải nhãn vàng. Một dòng chỉ được tính là lỗi khi có chuỗi giao dịch thật, bắt đầu từ constructor, do người không có quyền gửi, làm phép tính quay vòng. Chưa có chuỗi đó thì trọng số 0.

## Bộ chấm của gói v2.4 đã cho thấy gì

| Lớp | Người chấm đã thấy | Kết luận |
|---|---|---|
| UnusedReturn, UncheckedCall | Nhãn do chạy mã, không do người chấm | Không bị ảnh hưởng |
| AccessControl | Modifier 5/5, hàm phụ 56/59 (3 chỗ còn lại là lệnh assembly hoặc ép kiểu), có biến trạng thái. Hai bộ đầu không liệt kê hàm khác ghi biến đó | Giữ; mục 7 thiếu ở hai bộ đầu |
| CallToUnknown | Modifier 4/4, đủ hàm phụ | Giữ |
| TOD | Modifier 13/13, hàm phụ 15/16 (thiếu `_msgSender`) | Giữ, chờ câu T1 |
| Reentrancy | 37 dòng thấy đủ modifier và hàm phụ. 78 dòng dùng trang giới hạn 4.500 ký tự: 44 vừa trang, 33 bị cắt hàm phụ, 1 không dựng lại được | Đã chấm lại 34 dòng: 34/34 vẫn là lỗi |
| IntegerOU | Đủ, trừ 2 dòng thiếu một modifier hoặc một hàm phụ | Đã chấm lại: 2/2 giữ nguyên nhãn |
| DoS | 6 dòng thiếu thân modifier hoặc một hàm | Đã chấm lại: 5 giữ nguyên nhãn, 1 bị loại (`v24_DoS_0118`) |
| Timestamp | Người chấm thấy hàm phụ, nhưng dòng dữ liệu không kèm hàm phụ | Cả lớp trọng số 0 |

Lượt chấm lại ngày 24/12/2026: 42 dòng trộn với 62 mẫu đã biết đáp án (38 an toàn, 24 lỗi), hai AI khác loại, chấm mù. Cả hai đúng 62/62 mẫu đã biết. Các mẫu an toàn này do công cụ tạo ra và có thể dễ hơn 42 dòng cần chấm. Mọi hàm lỗi của các lớp do người chấm quyết định cũng đã được thấy lỗi khi chạy thử.

`v24_DoS_0118` cho thấy vì sao cần mục 8: hàm thêm vào mảng là `internal`, trang không có hàm gọi nó, nên một người chấm trả lời không chắc và một người trả lời là lỗi.

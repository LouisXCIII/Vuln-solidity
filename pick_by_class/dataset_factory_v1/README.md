# dataset_factory_v1: dây chuyền tạo dữ liệu có nhãn

**Chưa được duyệt để train.** Mọi dòng có trọng số 0. Nhãn do chạy hợp đồng rồi hai AI (Opus, Sonnet) chấm mù, không có người chấm.

Khác các gói trước ở một điểm: **ứng viên không do luật tìm ra.** Máy gửi giao dịch ngẫu nhiên của chủ hợp đồng và ba người lạ vào hợp đồng thật
trong EVM cục bộ, rồi ghi lại hiệu ứng xấu nào thật sự xảy ra. Nhờ vậy model không chỉ học lại các luật.

## Các khâu

| Khâu | File | Việc |
| --- | --- | --- |
| 1 | `draw.py` | Rút hợp đồng chưa mở, theo thứ tự ngẫu nhiên cố định; bỏ sự cố giữ kín và các thư mục để dành |
| 2 | `compile_jobs.py` | Biên dịch, ghi vị trí từng phép tính số nguyên không dấu |
| 3 | `effects/` (Rust, revm) | Khoảng 150.000 giao dịch mỗi hợp đồng, ghi hiệu ứng kèm chuỗi giao dịch |
| 4 | `candidates.py`, `pick.py` | Hiệu ứng thành hàm ứng viên, lọc, gom bản sao (Jaccard từ 0,8), bỏ bản sao của nhãn cũ |
| 5 | `controls.py`, `ai_grading_kit` | Bộ chấm mù, trộn 102 mẫu đã biết đáp án |
| 6 | `store.py` | Kiểm tra lần chấm có hợp lệ, rồi ghi nhãn: cả hai nói lỗi = 1, cả hai nói an toàn = 0, còn lại bỏ |

```
python3 factory.py open  --work DIR --n 4000 --solc SOLC_DIR --kit AI_GRADING_KIT --addon v2.4/addon --rare rare_class_v1.jsonl.gz
# hai AI chấm từng thư mục KIT/graders/<tên>/batch_NN
python3 factory.py close --work DIR --kit AI_GRADING_KIT
python3 test_factory.py SOLC_DIR DIR/target/release/factory_run
```

`SOLC_DIR` chứa mỗi phiên bản một file tên `0.4.24`, lấy từ github.com/ethereum/solc-bin (`linux-amd64`). `DEFINITIONS.md` của bộ chấm phải thêm mục DoSGas
(bản nháp `definitions_v2`, G1 = A, vòng lặp chỉ theo tham số của người gọi thì không tính).
Hiệu ứng và lớp: xem đầu file `effects/src/main.rs`. WRAP: IntegerOU. REFUSE, FORCED, STUCK: DoS. COPY, SHIFT, PARAM: TOD. GROW: DoSGas. DELEG, ANYCALL: CallToUnknown.

## Vòng 1 (2026-12-24)

4.000 file ngẫu nhiên từ Ethereum sanctuary @ 015d010, thư mục 00-9f trừ 9 thư mục để dành. Biên dịch được 3.598, chạy được 3.364, 264 triệu giao dịch, khoảng 15 phút với 4 nhân.
Trong 36.900 hàm thay đổi trạng thái, 28.277 (77 %) được người lạ gọi thành công ít nhất một lần.

| Lớp | Hàm có hiệu ứng | Qua bộ lọc | Cụm | Đã chấm | Lỗi | An toàn | Hai AI khác ý |
| --- | --- | --- | --- | --- | --- | --- | --- |
| IntegerOU | 108 | 42 | 37 | 37 | 14 | 21 | 2 |
| DoS | 353 | 37 | 35 | 35 | 6 | 25 | 4 |
| TOD | 161 | 132 | 104 | 31 | 8 | 20 | 3 |
| DoSGas | 16 | 16 | 10 | 10 | 6 | 3 | 1 |
| CallToUnknown | 15 | 12 | 10 | 10 | 4 | 6 | 0 |
| **Tổng** | 653 | 239 | 196 | 123 | **38** | **75** | 10 |

"Cụm" đã trừ bản sao của nhãn cũ (7 hàm). TOD: 98 cụm PARAM chỉ chấm 25 cụm rút ngẫu nhiên.

**Lần chấm hợp lệ** theo quy tắc của bộ chấm: trên 66 mẫu an toàn mỗi AI sai 1, trên 36 mẫu lỗi Opus sai 2 và Sonnet sai 1.
Mẫu an toàn mà cả hai "sai" (`v24_IntegerOU_0145`) hóa ra là nhãn cũ sai: chạy thử thấy `now+timed` tràn ngay ở lời gọi đầu tiên. Mẫu đối chứng phần lớn đã qua
AI chấm từ trước, nên dễ hơn ca mới.

### So với luật, trên đúng 3.598 hợp đồng này

Luật ở các nhánh PR 24, 25, 26, chạy trên cùng nguồn đã nối phẳng. Cảnh báo của luật ở đây **chưa chấm**.

| Lớp | Cụm luật báo | Hàm lỗi máy này tìm được (AI chấm) | Trong đó luật cũng báo đúng hàm |
| --- | --- | --- | --- |
| IntegerOU | 3 | 14 | 0 |
| DoS | 6 | 6 | 1 |
| TOD | 93, phần lớn là trượt giá trên sàn | 8, trên 31 cụm đã chấm | 0 |
| CallToUnknown | 0 | 4 | 0 |
| DoSGas | chưa có luật | 6 | |

Trong 32 hàm lỗi thuộc bốn lớp có luật: 27 hàm luật im lặng hoàn toàn, 1 hàm luật chỉ báo ở hàm khác cùng hợp đồng, 1 hàm luật báo đúng, 3 hàm luật không đọc được file.
Cả 5 cảnh báo IntegerOU của luật cũng được máy này thấy, nhưng bị bỏ ở bước lọc hoặc là bản sao của nhãn cũ. Với DoS thì ngược lại: 5 trong 6 cảnh báo của luật không xuất hiện ở đây.
Hai cách bù cho nhau, nên giữ cả hai.

### Nếu chạy hết

Còn khoảng 199.000 file cùng loại. Nhân thẳng theo vòng 1 thì được khoảng 700 IntegerOU, 300 DoS, 300 DoSGas, 200 CallToUnknown và 1.300 TOD mẫu lỗi. Đây là **mức trần**, không phải dự báo:
trong vòng 1, 17 đến 33 % ứng viên của nửa sau đã là bản sao của nửa đầu, và tỷ lệ này sẽ tăng khi chạy thêm. Một vòng 4.000 file tốn khoảng 15 phút máy và 1,8 triệu token chấm.


## Giới hạn

- Bộ lọc `pick.py` (bỏ người được chủ cấp quyền, bỏ hàm chỉ chạy một lần, bỏ SHIFT không mất ether) được viết sau khi xem 1.600 hợp đồng đầu của chính vòng này, trước khi chấm.
- Hợp đồng ngoài là giả: luôn trả lời 1. Lỗi cần token, sàn hoặc oracle thật thì không thấy. Vì vậy TOD kiểu trượt giá trên sàn gần như không xuất hiện ở đây.
- Người lạ gọi được hàm không có nghĩa là mọi nhánh đã chạy. Không thấy hiệu ứng **không** phải bằng chứng an toàn, nên không hàm nào được gắn nhãn an toàn theo cách đó.
- WRAP không thấy phép ép kiểu hẹp và phép tính trong assembly.
- Mẫu an toàn ở đây là ca khó: có hiệu ứng nhưng không phải lỗi. Mẫu lỗi thuộc Solidity cũ hơn mẫu an toàn (AUC của đời: IntegerOU 0,30, TOD 0,24, DoS 0,33), nên khi ghép phải cân theo đời.
- Một hợp đồng có thể cho nhiều dòng; khi chia tập phải chia theo hợp đồng.
- Chưa kiểm tra trùng với D3, sealed, val và train: chỉ máy của louis làm được.
- DoSGas dùng định nghĩa nháp; TOD phụ thuộc T1.
- Kết quả không lặp lại y hệt từng giao dịch, vì mỗi hợp đồng còn bị giới hạn 2 giây.

Dữ liệu ở thư mục project `dataset_factory/round_01/` (dòng, bộ chấm có đáp án, hiệu ứng, danh sách file đã mở). Không đưa `KIT/key` cho AI chấm.

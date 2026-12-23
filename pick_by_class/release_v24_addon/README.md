# Gói dữ liệu bổ sung v2.4

Dựng ngày 2026-12-23 trên máy ảo. Bản 2, cùng ngày. **Chưa được louis duyệt để train.** Mọi dòng rời gói này với trọng số 0.
Nhãn do AI chấm và do chạy hàm trong máy ảo EVM, không có người chấm.

## Có gì trong gói
7.918 hàm từ 5.260 hợp đồng thật (Ethereum, Polygon, BSC, Arbitrum, Avalanche, Fantom, Celo, Optimism). Không có hàm bị sửa.

| Lớp | Lỗi, có thể train | An toàn, có thể train | Để dành để thử model |
|---|---|---|---|
| UnusedReturn | 1.885 | 1.142 | 0 |
| UncheckedCall | 270 | 396 | 0 |
| Timestamp | 275 | 154 | 241 |
| AccessControl | 245 | 328 | 340 |
| Reentrancy | 115 | 151 | 192 |
| TOD | 36 | 12 | 151 |
| IntegerOU | 38 | 57 | 15 |
| CallToUnknown | 29 | 28 | 125 |
| DoS | 13 | 20 | 105 |
| DoSGas | 0 | 0 | 0 |

Các dòng còn lại (`out_of_balance`) dư so với phía đối diện trong cùng chuỗi và cùng đời Solidity, nên không dùng.
DoS và TOD còn mỏng. DoSGas không có luật nào đã chấm nên không có dòng nào.

Bản 2 khác bản 1: bỏ 28 dòng TOD của máy gắn nhãn PR 18, vì phần TOD của máy đó không đạt khi chấm mù (72/79); thêm dòng Reentrancy an toàn từ phần đã đạt (100/100). Mã dòng `v24_*` đã đánh số lại, nên không trộn hai bản.

## Các nhóm nhãn (`tier`)
| Nhóm | Nghĩa |
|---|---|
| `V24-P1` | Lỗi: hai AI chấm mù cùng nói có lỗi, và khi chạy hàm thì thấy đúng hiệu ứng đó |
| `V24-P2` | Lỗi: AI nói có lỗi nhưng chạy không thấy, hoặc chỉ một AI đọc. Chỉ để dành, không train |
| `V24-N1` | An toàn: luật báo động nhưng hai AI chấm mù cùng nói báo sai |
| `V24-N1C` | Như trên nhưng chỉ một AI đọc. Chỉ để dành |
| `V24-N2` | An toàn theo cách dựng: người lạ gọi thì bị chặn còn chủ gọi thì chạy (AccessControl, CallToUnknown); có khoá, bỏ khoá thì luật báo (Reentrancy); z3 chứng minh không tràn (IntegerOU); chỉ trả tiền cho người gọi (DoS); chỉ so thời gian với mốc đã lưu (Timestamp); người gọi tự đặt mức tối thiểu và hạn chót (TOD) |
| `V24-R1`, `V24-R0` | UnusedReturn, UncheckedCall: chạy hàm hai lần, lời gọi thành công và thất bại. R1 = không khác gì và luật v13 (4ae8fc8) báo. R0 = lỗi được xử lý **và** máy gắn nhãn PR 18 (2c0a625) nói SAFE |
| `V24-S1` | Reentrancy an toàn: máy gắn nhãn PR 18 (61afc0b) chứng minh được mọi lời gọi ra ngoài. Chỉ lấy hàm có cùng kiểu chỗ với mẫu lỗi (gọi `_safeMint` hoặc gửi ETH bằng `call`) và ai cũng gọi được. Hàm chỉ chủ gọi được bị bỏ, vì sẽ dạy model rằng `onlyOwner` là an toàn. 100/100 đo trên mọi hàm của BSC, còn ở đây là phần khó hơn, nên đề nghị trọng số thấp hơn. Claude đã đọc 14 hàm trước bước lọc này và không thấy hàm nào sai |

"Luật im lặng" không bao giờ được coi là an toàn.

## Kiểm tra đã làm
**Chấm mù (`RESULT_blind_check_2026-12-23.jsonl`)**: 174 hàm, Opus và Sonnet, 8 lượt. Theo điều kiện đặt sẵn của bộ chấm, **lần chấm này KHÔNG hợp lệ**: trên 20 mẫu an toàn cũ, Opus nói có lỗi 3 lần và Sonnet 4 lần (mức cho phép 10 %). 20 mẫu đó là các báo động mà hai AI trước đây chấm là sai, tức là các ca khó, và nhãn của chúng cũng chỉ do AI. Số liệu dưới đây vì thế chỉ để tham khảo:

| Mẫu âm mới | Cả hai nói an toàn |
|---|---|
| Timestamp | 29/30 |
| Reentrancy | 17/17 |
| TOD | 6/7 |
| IntegerOU | 27/30 |
| DoS | 27/30 |

36/40 mẫu lỗi cũ được cả hai xác nhận lại. Hai lỗi thật ở cách dựng IntegerOU nằm ở vòng lặp và số nguyên hẹp, nên mọi hàm có hai thứ này đã bị bỏ (sau khi xem kết quả). Mọi dòng bị ít nhất một AI chấm trái nhãn cũng đã bị bỏ, ở cả hai phía. AccessControl và CallToUnknown không chấm lại: các bộ chấm cũ cho 298/300 và 86/86 với cùng cách dựng.

**Đường tắt (`SHORTCUTS.json`)**, AUC khi chỉ nhìn chuỗi và đời Solidity: từ 0,24 đến 0,60. Khi thêm độ dài hàm và độ dài file: từ 0,59 đến 0,69. TOD và DoS quá ít để đo. Nhãn IntegerOU của máy PR 18 đã thử rồi bỏ: đó là các hàm đặt tham số ngắn, làm AUC của riêng độ dài lên 0,81. Số dưới 0,5 đến từ việc cân từng ô rồi chia nhóm, không phải tín hiệu dùng được. Chưa đo mẫu neo và cách cắt lát, vì hai thứ này chỉ có sau khi máy của louis cắt lát: `leak_check.py` (2a7ed8b) là bước bắt buộc sau khi ghép.

**Bản sao và phần giữ kín**: mỗi cụm gần giống (Jaccard từ 0,8) giữ một hàm cho mỗi nhãn. Đã bỏ mọi địa chỉ sự cố của PR 22 và mọi bản sao của các hàm lỗi trong sự cố nhóm phát triển. 182 sự cố giữ kín chỉ được lọc theo địa chỉ và mã băm, **chưa lọc bản sao**, vì không được mở nguồn. 122 dòng AccessControl có lỗi nằm trong modifier dùng `tx.origin` bị bỏ: hàm chỉ còn chữ `onlyOwner`, sẽ dạy model rằng `onlyOwner` là lỗi.

## Cách ghép (chạy trên máy của louis, trong thư mục dataset)
Tải `addon/` từ thư mục project `v2.4/addon/` (repo không chứa file dữ liệu); `ADDON_SHA256.txt` là mã băm để đối chiếu.

```
python3 -I pick_by_class/release_v24_addon/test_addon.py
python3 -I pick_by_class/release_v24_addon/merge_addon.py --addon v2.4/addon \
  --registry pick_by_class/signature_v1/protected_registry.json \
  --train pick_by_class/release_v2_2026-12-16/trainset_v2.jsonl.gz \
  --eval <các file eval, v7/v8 và val có trường code> \
  --sealed-src external_benchmarks/zellic_d3/files <các thư mục giữ kín khác có nguồn> \
  --exclude <danh sách loại trừ của phiên local> --out out_v24
```

Thiếu một đầu vào thì script dừng. Không có `--approval` thì mọi trọng số là 0. `REPORT.json` chỉ có số đếm và mã dòng của gói này.
`APPROVAL_PROPOSAL.json` là trọng số Claude đề nghị; script từ chối file đó cho tới khi louis điền tên, ngày và trả lời câu T1 (trượt giá có tính là TOD không).
Sau đó: cắt lát `files_addon` + `addon_train` bằng đúng `slices_v2/build_trainset_slices.py` như các dòng cũ, chạy `leak_check.py` cho riêng gói và cho bản đã ghép, rồi mới train theo `PREREG_v24_test.md`.

## Ghép phần của phiên local
- **Danh sách loại trừ**: `--exclude`, mỗi dòng một mã dòng, địa chỉ, nhóm hoặc mã băm. Script bỏ dòng của gói; dòng của tập train cũ chỉ được đếm.
- **Nhãn SAFE của oracle IntegerOU**: 48/50 cho cận dưới một phía 95 % là **0,879**, không phải 0,886. Dùng 0,87. Chỉ áp cho hàm đã chấm. Solidity 0.8 tự kiểm tra tràn số, nên thêm các dòng này nguyên trọng số có thể dạy "0.8 là an toàn". `cap_extra.py` giới hạn theo từng đời và in AUC của đời trước và sau.
- **Cân theo pid**: để hai bản, có và không. Cách chọn đề nghị: đo AUC của pid ở mức hàm, chỉ trên các hàm có nhãn chấm tay hoặc AI chấm, tách từng đời. Nếu ở đó pid cũng đoán được nhãn thì nó là tín hiệu thật và cân nó đi là vứt thông tin; nếu ở đó nó gần 0,5 mà trên nhãn yếu lại cao thì nó là đường tắt. Đạt mức 0,75 không trả lời được câu này.

## Tái lập
`build_addon.py` dựng lại gói từ `v2.4/build_inputs/candidates.jsonl.gz` và nguồn sanctuary. `measure/` là các script đã chạy một lần để tạo ứng viên; chúng giữ nguyên đường dẫn của máy ảo. `files_read.txt.gz` liệt kê 26.927 file đã dùng: các lần đo sau không được coi chúng là chưa mở.

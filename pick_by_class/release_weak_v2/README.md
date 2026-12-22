# release_weak_v2: dựng lại tập train không lộ nhãn

**Lỗi của v1.** Các dòng do `enrich_integrate_v9` ghi không có `edges`, không có `token_lines` và dùng cờ tokenizer khác dòng corpus. Chúng
chiếm 100 % mẫu dương CallToUnknown, khoảng 30 % TOD và khoảng 20 % Reentrancy. `train_cloud_v9.V9Data` đổi `edges` thiếu thành đồ thị rỗng,
nên model nhận ra kiểu dòng ngay từ đầu vào và đoán "có lỗi" mà không cần đọc code. AUC 0,991 là độ phân biệt dòng enrich với dòng corpus,
không phải AUC của nhãn. Nó thành rò rỉ nhãn vì dòng enrich gần như toàn mẫu dương. Val của v1 không có dòng enrich nên val không lộ ra lỗi này.

**Cách sửa.** Mọi dòng enrich được cắt lại bằng pipeline corpus, nhãn chuyển theo hàm. Nhãn không tìm được slice mới thì bỏ và đếm, không giữ dòng cũ.

## Chạy trên máy local (từ thư mục `dataset/`)
```
R=pick_by_class/release_weak_v2; V1=pick_by_class/release_weak_v1; W=$R/_work
python3 $R/leak_check.py --data $V1 --out $R/LEAK_v1.json                 # mốc so sánh, phải FAIL
python3 $R/build_release_weak_v2.py plan --v1 $V1 --work $W --sources $V1/topup external_benchmarks \
        --source-map pick_by_class/mutation_v5/weak_rows_map.tsv --map-root .
# Chạy pipeline corpus trên $W/src: build_unified_v9.clean + UFIX + run_mode_internal_v9, FNANCHOR=1, PIPELINE_FIX_V3_PARSEONLY=1,
# cùng lệnh với bản thử 2026-12-21. Các script này không có trong repo. Nên chạy thử một phần nhỏ trước.
python3 $R/build_release_weak_v2.py assemble --v1 $V1 --work $W --run <RUN> --staged <thư mục .sol mà lần chạy đã đọc> --out $R/data
python3 $R/leak_check.py --data $R/data --out $R/LEAK_v2.json
```
Trước khi train: xem `labels_lost` trong `data/BUILD_MANIFEST.json`, rồi chạy lại các formal check về trùng lặp với holdout.

## Đọc kết quả `leak_check.py`
| Mục | Đo gì | Đạt khi |
|---|---|---|
| invariants | còn dòng enrich, mutant, `token_lines` lệch, nhóm hoặc chuỗi token chung giữa train và val | tất cả bằng 0 |
| construction | AUC đoán nhãn từng lớp chỉ từ cách dựng dòng, không nhìn code | cận trên 95 % ≤ 0,60 |
| one-sided | tỉ trọng mẫu dương nằm trong ô (nguồn, loại anchor) không có mẫu âm nào | ≤ 20 % |
| row kind | túi token phân biệt dòng dựng lại với dòng corpus (phép đo 0,991 của v1) | chỉ để tham khảo |

Hai ngưỡng 0,60 và 20 % là đề xuất, chưa được duyệt. `INCONCLUSIVE` nghĩa là quá ít nhóm để kết luận, không phải là đạt.

**Rò rỉ thứ hai, việc dựng lại không sửa được.** Bản kiểm nhãn yếu ngày 2026-12-21 thấy các ô không có mẫu âm giữ 79 % mẫu dương UnusedReturn,
73 % TOD và 68 % CallToUnknown. Ở đó "đến từ nguồn này" đồng nghĩa với "có lỗi". Mục one-sided sẽ chặn cho đến khi có mẫu âm cùng nguồn.

**Chưa làm ở đây:** bỏ nhãn IntegerOU ở Solidity ≥ 0.8 không có `unchecked`, chỉnh trọng số nhãn yếu theo độ chính xác đo được, đưa CallToUnknown thật vào val.

Test: `python3 test_release_weak_v2.py` (dữ liệu giả, cần numpy, scipy, scikit-learn).

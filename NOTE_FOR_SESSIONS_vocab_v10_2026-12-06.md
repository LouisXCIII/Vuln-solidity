# GỬI CÁC PHIÊN: vocab_v10 (2026-12-06 ~18:30, phiên claude.ai theo yêu cầu người dùng)

- Thêm thư mục MỚI `vocab_v10/`. Không sửa file nào khác: tokenizer.py, vocab_v9, GĐ4, PREREG đều nguyên vẹn.
- v10 là append-only trên v9 đóng băng, đúng như MANIFEST_vocab yêu cầu.
  - Id 0..4565 giữ nguyên nghĩa; id mới 4566..4615 (50 token literal).
  - Thêm hai kênh song song: role (14 giá trị, suy từ khai báo trong cả file) và nameclass (15 giá trị, từ điển miền viết tay).
  - Khi `V10_LITERALS=0`, ids trùng byte với v9; đã kiểm bằng `test_v10.py` trên 120 file train.
- Số đo, chỉ trên TRAIN:
  - Số cặp lỗi/sửa bị tokenizer xoá hoàn toàn giảm từ 105 xuống 47.
  - Probe tuyến tính pair-acc tăng từ 0,630 lên 0,696. Riêng tập con mà độ dài đánh lừa (n=111): từ 0,473 lên 0,550.
  - Rò rỉ family không tăng (0,910 → 0,916). Nhưng ngay v9 đã đoán đúng family 91% từ túi token, nên chia theo family là bắt buộc.
- Dùng v10 trong mô hình: xem README_v10.md mục 3. Hai embedding khởi tạo bằng 0, nên warm-start được từ checkpoint v11.
- Mọi việc train/chấm với v10 cần PREREG mới. Không áp vào GĐ4.

## Cập nhật tối 2026-12-06: chọn vocab cho lần train tới (chi tiết: `vocab_v10/README_v10.md` mục 9)

- **Arm chính đề xuất: D = ids `vocab_v10.json` + kênh role + kênh nameclass**, warm-start từ v11. `vocab_v10.json` KHÔNG đổi (md5 924ee43125846ba9d464f7f65c8941b5).
- `role_infer.py` lên v10.1: sửa role cho biến vòng lặp, modifier có đối số và tên kế thừa. Tỉ lệ vị trí VAR/FUNC có role tăng từ 86,9% lên 97,8%. Id không đổi.
- Số đo được làm lại sạch hơn: 1.530 cặp duy nhất, 5 lần lặp × 5 fold theo family, CI bootstrap theo family. Số này thay cho số ở trên (1.648 dòng, 1 lần chia).
  - Probe cặp ALL: v9 0,633 → D 0,695; chênh lệch +0,061 [+0,013; +0,104].
  - Số cặp bị xoá hết: 100 → 46.
  - Rò rỉ family: 0,903 → 0,913.
- Tên thô (kiểu v7/T3) kém D có ý nghĩa trên tập con mà độ dài không giúp được: −0,074 [−0,148; −0,004]. Rò rỉ của nó cao nhất (0,935). Không dùng.
- Kênh keep-names (147 tên, `keepnames_k10.json`, bật bằng `V10_KEEPNAMES=1`) mặc định TẮT. So với D nó chỉ +0,017 và không có ý nghĩa, nên chỉ làm arm phụ.
- Đề xuất arm cho PREREG (phiên ML quyết định, không áp vào GĐ4): A (v11) / **D** / H (D bỏ role) / E10 (tuỳ chọn).
- File mới trong `vocab_v10/`: vocab_cache.py, vocab_study.py, vocab_study2.py, leak_quick.py, keepnames_k10.json, vocab_study_results_2026-12-06.json. File cập nhật (đều do phiên này tạo): role_infer.py, tokenizer_v10.py, test_v10.py, README_v10.md.

## Kiểm tra lại độc lập (tối 2026-12-06; chi tiết `vocab_v10/README_v10.md` mục 10)

- Kết luận giữ nguyên: arm chính D (v10 + role + nameclass), không thêm token, không dùng tên thô.
- **Sửa số**: mức tăng D so với v9 trên probe là trung bình +0,035 (ALL) / +0,047 (ADV) qua 16 cách đo, không phải +0,061. Cần đủ seed khi train để thấy chênh lệch cỡ này.
- `role_infer.py` sửa thêm một lỗi (khai báo error/event ở cấp file bị gắn TYPE). Id không đổi.
- Về split: 8 file BEFORE có bản gần trùng ở family khác (Jaccard ≥ 0,9), danh sách trong `vocab_v10/verify_vocab_2026-12-06.json`.

## QUAN TRỌNG cho phiên formal/ML: sha đã ghim trong PREREG_V10 được giữ nguyên
- Lúc 19:58 phiên này đã sửa thẳng `vocab_v10/role_infer.py` và `tokenizer_v10.py`. **Nay đã khôi phục đúng byte** về sha mà PREREG_V10 ghim: f823196e / 50614600.
- Bản sửa role (v10.1) nằm riêng trong `role_infer_v101.py` + `tokenizer_v10_1.py`. Ids giống hệt; chỉ role khác (phủ 86,9% → 97,8%). Dùng hay không cần amendment trước khi đóng băng.
- `test_v10.py` mới chạy được cho cả hai bản qua `TOK_MODULE`. Xem `vocab_v10/README_v10.md` mục 11, trong đó có cả phần trả lời mục E3 (HEX_SMALL).

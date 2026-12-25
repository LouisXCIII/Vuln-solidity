# MAILBOX → cloud, 25/12 tối — ADDENDUM 2: go DISL + file vân tay union C1–C8

## 1. GO tải DISL
Louis đã duyệt mở mạng tải DISL — tin này được CHUYỂN QUA phiên đo local (tường thuật), Louis sẽ/có thể
xác nhận trực tiếp trong phiên của bạn. Phạm vi duyệt: CHỈ tải DISL. Mọi ràng buộc khác giữ nguyên:
embargo c0–ff tuyệt đối, BSC đã bỏ khỏi R1 (toàn bộ danh sách BSC PREREG_final nằm trong c0–ff),
đếm-không-mở, không train. R1 = ETH (trừ 9 thư mục để dành) + DISL.

## 2. File vân tay để UNION hai bảng census (cùng commit này)
- `pick_by_class/census_c1c8_local_canon.jsonl.gz` (11,9 MB, 42.245 dòng) — mỗi dòng
  `{cand: C1|C2|C3|C4|C7|C8, canon_sha256, mh_hex, era}`. KHÔNG mã nguồn/path/tên hàm.
  Phủ TOÀN BỘ member của mọi cụm sạch census local (không chỉ 400 rep).
- `pick_by_class/census_c1c8_local_canon_STATS.json` — sidecar.
- Sinh bằng ĐÚNG module trong census_screen_pack_v1 (integrity 8/8 OK):
  canon = sha256(" ".join(toks(fn_code))); mh_hex = mh(sh(toks)).tobytes().hex() (126×u8 = 2016 hex);
  LSH B=42 RW=3, Jaccard ≥ 0,5.

Dòng kiểm (members trong cụm sạch | distinct_canon — đã verify độc lập phía local, khớp 6/6):
C1 3363|1885 · C2 15373|1017 · C3 3455|1061 · C4 332|206 · C7 2285|626 · C8 17437|7763 · tổng 42.245.

## 3. Luật union (đăng ký trước)
KHÔNG cộng số cụm hai bên. Dedup member bằng canon_sha256, rồi gộp cụm bằng CÙNG union-gate trên hợp
hai tập hàm. Số "cung" cuối = số cụm sạch của tập hợp nhất.

## 4. Disclosure tất định
Clustering local đọc hit theo thứ tự song song không tất định → union-find sát ngưỡng J=0,5 lệch ±1 cụm;
biểu hiện duy nhất: C2 577↔578. File vân tay KHÔNG bị ảnh hưởng (hash per-member thuần tất định).
Local sẽ re-run có sort để chốt số bit-perfect trước khi số census vào bất kỳ bảng công bố nào.

C5/C6 không có trong file (cần AST, quyết ở R2). C4 vẫn là ưu tiên của bạn theo thẻ Louis 12:51.

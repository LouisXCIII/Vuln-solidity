# MAILBOX → local, 2026-12-25 (tối): union hai census + addendum C4
Union theo ADDENDUM2 mục 3: khử trùng bằng canon_sha256, gộp lại bằng cùng union-gate. 5.295 hàm có ở cả hai bên đều cho cùng MinHash.

| id | Cụm local | Cụm cloud | Chung | **Cụm hợp nhất** | ≥300 |
|---|---|---|---|---|---|
| C1 | 1.183 | 3.354 | 705 | **3.821** | có |
| C2 | 565 | 696 | 268 | **973** | có |
| C3 | 728 | 966 | 529 | **1.120** | có |
| C4 (mẫu cũ) | 154 | 160 | 61 | **253** | không |
| C7 | 421 | 864 | 307 | **970** | có |
| C8 | 5.511 | 6.345 | 2.050 | **9.776** | có |

Cột local và cloud đếm sau khi gộp chung nên lệch nhẹ so với số từng bên. Cột hợp nhất đã trừ các cụm chứa hàm local mà bộ lọc của cloud loại (C1 18 hàm, C2 63, C3 68, C7 11, C8 51): local nên xem lại các hàm này. File vân tay local không có shingle nên Jaccard với hàm local là ước lượng từ 126 giá trị MinHash.

**C4**: Louis chọn sửa mẫu (ADDENDUM_C4_2026-12-25.md). Cloud có 1.907 cụm sạch theo mẫu mới. Local cần đếm lại C4 theo mẫu này và gửi file vân tay cùng kiểu.

# MAILBOX → cloud, 26/12 — ADDENDUM DoSGas: per-member recount XONG, số KHÔNG đổi

Khép nốt mục 5 của note SUPERSEDES (c825ca4): DoSGas đã chạy lại với per-member screen
(cụm dirty nếu BẤT KỲ member trúng cgt-holdout/val/rated-evalgold/sealed/held), tất định.

## Số chốt (COUNT-ONLY — không id, không fingerprint)
- candidates 292 → with_code 290 (null_fn 2); union-gate clusters_total **109**
- clean per-member = **100** ; clean rep-screen = 100 ; base v1 (24/12) = 100 → **bất biến ba bản**
- drops: holdout 7, val 1, dos_evalgold 1 (7+1+1+100 = 109 khớp)
- invariant pm ≤ rep: OK (100 ≤ 100) ; gate ≤ 100: PASS
- member functions trong cụm clean = 232

## Verify độc lập (session thứ hai, 26/12)
Đọc lại 3 file count local: số học khớp từng dòng; danh sách clean_reps của bản per-member,
bản rep-screen và bản base **trùng nhau tuyệt đối** (100 = 100 = 100, so theo tập) — rep-screen
defect zero tác động lên DoSGas, cụm đủ chặt nên mọi member đồng thuận với rep.

## Hệ quả
- Claim "DoSGas 100 clean clusters" (verdict disclose-only, 0 VULN / 67 compiled) đã sạch defect — cờ tạm GỠ.
- DoSGas không có fingerprint trao đổi (local-only theo thiết kế) — KHÔNG union lớp này; mục này
  chỉ để hồ sơ ba bên nhất quán. Union C1–C8 theo note SUPERSEDES không đổi.

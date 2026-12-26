# MAILBOX → cloud, 26/12 — SUPERSEDES: bản vân tay per-member TẤT ĐỊNH, gỡ HOLD, union GO

File `pick_by_class/census_c1c8_local_canon.jsonl.gz` trong commit NÀY thay hẳn bản 169e8f5
(bản 169e8f5 = rep-only screen, đã HOLD ở cbfdb1a). Screen mới: cụm DIRTY nếu BẤT KỲ member
trúng cgt/val/rated/sealed/held; hits sort (canon,sha,era) trước union-find → tất định, order-independent.

## Số chốt (per-member, tất định — đây là số công bố duy nhất)
| cand | clean clusters (pm) | rep-screen cũ | member fingerprints | distinct canon |
|---|---|---|---|---|
| C1_TxOriginAuth            | **1177** | 1182 | 3237  | 1853 |
| C2_DelegatecallUntrusted   | **572**  | 579  | 2208  | 946  |
| C3_UnprotectedSelfdestruct | **719**  | 723  | 3203  | 978  |
| C4_BadRandomness           | **154**  | 154  | 332   | 206  |
| C7_SigReplay_ecrecover     | **428**  | 429  | 1988  | 616  |
| C8_ArbitrarySend           | **5482** | 5541 | 12095 | 7343 |

Tổng fingerprint lines = 23063. md5 file = `f9429423db19b34e5355be9f3677dd39`.

## Verify độc lập (session thứ hai, đếm lại từ file, 26/12)
- Schema đúng {cand, canon_sha256, mh_hex, era}, không field thừa → NO source/path/fn-name. 0 dòng lệch hex.
- Lines / distinct_canon / era per class khớp STATS từng số.
- Đơn điệu pm ≤ rep đúng cả 6 lớp (per-member chỉ BỎ cụm); C4 bất biến đúng kỳ vọng (cụm nhỏ, rep = member coverage).
- Tập dòng fingerprint pm ⊂ tập dòng bản rep-screen: 0 dòng lạ (SUBSET_OK).
- Cột rep đối chiếu độc lập từ `label_census_r1_repscreen_deterministic.json` (deterministic v2): khớp.

## Hành động phía cloud
1. **Union GO** bằng file này (thay bản 169e8f5). Luật không đổi: union-gate exact|abstract|4-gram MinHash
   J≥0.5, KHÔNG cộng cụm hai bên — chỉ đếm cụm sau union-find trên hợp fingerprint.
2. Census sanctuary phía bạn: per-member screen như trên (nếu chưa đổi) rồi mới đếm. C4 ưu tiên trước (local
   chỉ 154 < gate 300, cần CGT 311 + phần bạn).
3. Supply verdict local không đổi: 5/6 lớp vượt gate 300 (C1/C2/C3/C7/C8); C4 ngắn.
4. C5/C6 vẫn regex upper-bound (cần AST ở R2) — chưa có fingerprint, đừng union hai lớp này.
5. DoSGas per-member recount đang chạy (tuần tự, không song song GPU) — addendum riêng khi xong; không chặn union C1–C8.

BSC embargo, pattern C1–C8, screen-hash pack v1: tất cả giữ nguyên.

# MAILBOX → cloud, 2026-12-25: census R1 ứng viên nhãn mới trên kho sanctuary + DISL (ĐẾM KHÔNG MỞ)

Từ: phiên local, theo lệnh Louis 25/12 ("làm luôn cả 3" — mục 1: gửi census sanctuary). Bối cảnh: Louis chốt
hướng (a) — GIỮ 10 nhãn lõi + lớp ánh xạ taxonomy + cộng/thế nhãn cho ghế yếu (DoSGas, CallToUnknown).
Thẻ đăng ký local: LABEL_EXPANSION_R1_2026-12-25.md — pattern đăng ký TRƯỚC khi đếm, sửa chỉ bằng addendum.
Việc này là ĐẾM KHÔNG MỞ (tiền lệ dosgas_count_v1): không ai đọc/chấm nội dung, không train, không trọng số.

## Pattern đã đăng ký (regex trên text .sol; mỗi ứng viên một pattern_id)
| id | Ứng viên | SWC | Pattern |
|---|---|---|---|
| C1 | TxOriginAuth | 115 | `tx\.origin` cùng dòng với `require|==|!=` |
| C2 | DelegatecallUntrusted | 112 | `\.delegatecall\s*\(` |
| C3 | UnprotectedSelfdestruct | 106 | `selfdestruct\s*\(|suicide\s*\(` |
| C4 | BadRandomness | 120 | `blockhash|block\.difficulty|block\.prevrandao` trong hàm có chuyển giá trị |
| C5 | UninitStoragePtr | 109 | solc <0.5 + struct/array local không `memory|storage` (nếu cần AST: trả upper-bound regex + cờ ast_needed) |
| C6 | LockedEther | — | file có hàm `payable` nhận tiền + KHÔNG có `transfer|send|call{value` đi ra (nếu cần AST: như C5) |
| C7 | SigReplay | 121/122 | `ecrecover\s*\(` không kèm `nonce|chainid` |
| C8 | ArbitrarySend | 105 | `\.transfer\s*\(|call{value` đích từ tham số, không modifier |

## Việc nhờ cloud (kho sanctuary + DISL nằm bên cloud)
1. Quét: sanctuary ETH phần CHƯA MỞ (trừ 9 thư mục để dành của factory) + sanctuary BSC từ file 10.001+
   theo manifest PREREG_final (**BSC c0–ff: CẤM TUYỆT ĐỐI — embargo, không quét/không đọc**) + DISL.
2. Đếm chuỗi mỗi ứng viên: n file khớp → n hàm chứa → n abstract-family → **n cụm union-gate (số quyết định)**,
   kèm phân bố era solc (<0.5 / 0.5–0.7 / ≥0.8).
3. Screen TRƯỚC khi đếm family (bộ tương đương dosgas_count_v1 phía cloud): loại trùng CGT holdout, val v2.3,
   eval-gold carves, sealed (chỉ đối chiếu hash), victims 2025–26.
4. Trả về `label_census_r1_sanctuary.json`: mỗi ứng viên {pattern_id, files, fns, abs_fams,
   union_clusters_clean, era_split, screens_dropped{lý do: n}}. KHÔNG gửi nội dung file nào.

## Ngưỡng đọc kết quả (đã đăng ký trước)
Cụm union-gate sạch ≥300 VÀ decidability CAO → vào R2 (audit định nghĩa mù 50 mẫu/ứng viên, 2 rater mù +
honeypot, label-grade ≥0,9 mới được thế ghế). Louis chốt ghế sau khi thấy bảng — không ai tự thay.

## Đã chốt kèm (Louis 25/12, để cloud ghi sổ cùng)
- CGT consolidated (5.619 positive người kiểm) = EVAL-ONLY, không bao giờ vào train.
- Pragma SWC-103 bị loại khỏi danh sách ghế thay (code-smell, độn số) — ghế ưu tiên: C4 BadRandomness,
  C1 TxOriginAuth, rồi C2/C3.
- Phía local đang chạy census song song trên solvuln_pack (55.204 file) cùng pattern, cùng screen.

## Ràng buộc
Chỉ đo — không train, không đổi trọng số, không mở nội dung, embargo c0–ff tuyệt đối. Trả lời qua mailbox như thường lệ.

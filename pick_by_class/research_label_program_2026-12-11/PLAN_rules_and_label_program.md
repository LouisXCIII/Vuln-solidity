# Kế hoạch: bộ rule tĩnh cho analyzer + chương trình mô hình gán nhãn (2026-12-11)

Phiên formal viết, dựa trên: kết quả phiên ML (rules v10, relabel_*_v1, C-view, P1), hai bản review độc lập
nhánh cloud (`rules_v11` trên Vuln-solidity, `sigmine` trên solidity-vuln-pipeline) và văn liệu (mục 9).
Đây là **thiết kế + quy trình**, không phải kết quả. Mọi con số "mục tiêu" phải được đo một lần theo pre-registration.

## 0. Tôn chỉ (giữ nguyên, áp cho mọi phiên và agent)
1. Tập PROTECTED (pairs_v3 val/test/sealed, sealed_test_v2 = 85 dự án DAppSCAN + 22 ACV, DHL ≥ 2025, GATE98 t2)
   không được đọc, đo, tune, fit — kể cả "chỉ để đo rule". Chấm một lần, sau khi đóng băng.
2. Tập retired (Salzano 2025, handlabel/independent_slices, SmartBugs-curated, SCRUBD, E3, INDEP86, sealed_test_v1)
   chỉ dùng **sau khi khử trùng phía test**, và số trên đó luôn ghi là "dev/retired", không phải held-out.
3. Không nhãn do LLM sinh. Chấm mù hợp lệ = **người** (coder B/C, người dùng). LLM/agent đọc = phân tích, không là bằng chứng.
4. Không dương DAppSCAN để train hoặc fit labeller.
5. Một nguồn không được vừa là train vừa là thước đo (cve_v1, dfhl_v1, ACToolBench phải chọn một vai).
6. Mọi lần "xem lỗi → sửa → đo lại" được ghi vào ledger; tập đã nhìn thì hết là held-out.

## 1. Chẩn đoán (đã có bằng chứng)
- Nút thắt là **chất lượng nhãn**, không phải kiến trúc: nhãn audit lệch cơ chế (DoS 180/264 là logic-revert, 71 không phải DoS;
  TOD 155/399 là Erebus MEV), âm OtherLogic chưa kiểm (blind audit v2: 30/33 hit RET_V10_ERC20 trên hardneg là lỗi thật).
  Khớp văn liệu: nhãn tự động trong dataset lỗ hổng sai 20–71% và làm precision mô hình rơi 29–80% [V2]; PrimeVul cho thấy
  F1 68% → 3% khi đổi sang nhãn/split nghiêm ngặt [V1].
- Precision rule ~0,1 là **tính chất phép đo** (âm bẩn × nhãn lệch), không chỉ do rule — dùng lift (cận dưới) thay precision.
- Hai nhóm lớp: cơ chế-cú-pháp (IntegerOU, Timestamp-entropy, UnusedReturn, DoSGas, DoS push-payment) — rule tĩnh làm được;
  ngữ nghĩa (Reentrancy-precision, AccessControl, TOD) — trần tĩnh, cần mô hình/động. SAST cho smart contract đo độc lập:
  bỏ sót ~50%, precision ≤ 10% [S1]; combine tool giảm FN nhưng tăng cờ 36,8 điểm % [S1].
- Mô hình mức hàm đã học tín hiệu thật (IntegerOU AUC 0,943 trong pragma<0.8) nhưng còn lối tắt kỷ nguyên (Timestamp era-AUC 0,96).

## 2. Kiến trúc mục tiêu
```
nguồn bằng chứng (LF) ──► label model có xét phụ thuộc ──► nhãn mềm + độ tin ──► train mô hình (C-view / slice, noise-robust)
  rule tĩnh (anchor | candidate | label-grade)        ▲ hiệu chỉnh bằng gold người nhỏ (dev)        │
  công cụ ngoài (Slither, Aderyn, 4naly3er, Wake)    │ cổng precision trên gold người (hold)        ▼
  nguồn có nguồn gốc (audit finding, fix-pair, CVE, exploit ≤2024)                          chấm 1 lần trên PROTECTED
  kiểm chứng động (chỉ khi sandbox đạt §5)
```

## 3. Bộ rule tĩnh: ba tầng, tiêu chí lượng hoá
| tầng | dùng để | tiêu chí vào tầng (đo trên gold người, split hold theo dự án, không PROTECTED) |
|---|---|---|
| **anchor** | đánh dấu vùng cho slicer/mô hình | recall L3 (unit có nhãn hợp lệ) ≥ 0,95 trên dương; không yêu cầu precision |
| **candidate** | LF cho label model | lift ≥ 3 với CP 95% cận dưới > 1 trên dev **và** hold |
| **label-grade** | được phát nhãn trực tiếp | precision người, CP một phía 95%: LB ≥ 0,90 (cần ≥ 29/29 hoặc tương đương), giữ được trên hold |
- Số mẫu tối thiểu (CP một phía 95%, toàn đúng): LB ≥ 0,90 → n ≥ 29; ≥ 0,95 → n ≥ 59; ≥ 0,99 → n ≥ 299.
  → "99%" chỉ đạt được ở rất ít rule và cần ~300 ca người đúng hết; mục tiêu thực tế: label-grade ở 0,90–0,95.
- Ứng viên label-grade hiện có (cần người chấm): ACC_OWN (6/0, 2/0), REEN bucket low-level/hook/untrusted/direct (4/4, 6/2),
  RET_V10_ERC20 (agent 0,94), TIME_V10_ENTROPY (agent 0,90).
- Quy trình phát triển rule: dev = các dự án train (theo family), hold = family khác, cả hai đã loại PROTECTED + retired;
  mỗi lần sửa ghi ledger; đóng băng bộ rule → **một lần** đo trên hold người + một lần trên PROTECTED theo prereg.
- Lấy từ nhánh cloud (sau review, không merge nguyên khối): G24, G63 (sửa lỗi đo), GAS_GFB prune và REEN_LOCK_ANCHOR (có cờ),
  fp_registry/miss_registry, rule_lift + neg_audit kit. Không lấy: đổi CRLF toàn file, INT_011 không cờ, signature_model/label_emit
  fit trên DAppSCAN, mọi số DAppSCAN theo split cũ (84 dự án sealed_test_v2 nằm trong bộ đo).

## 4. Chương trình mô hình gán nhãn
1. **LF và phụ thuộc.** Gom LF tương quan theo family (chung atom, cùng detector gốc, guard sinh từ signature) thành một LF
   trước khi fit; hoặc học cấu trúc phụ thuộc [W1]. Dawid–Skene độc lập sụp khi có LF sao chép (mô phỏng: posterior 1,0 trên
   dòng có tỉ lệ dương thật 0,023). Bỏ qua phụ thuộc là nguồn sai số lớn [W4]; không có gold thì độ chính xác LF không định danh
   được khi LF phụ thuộc, và cần gold cỡ log(r)/gap² [W3] (preprint).
2. **Gold người nhỏ nhưng đúng chỗ.** Mỗi lớp ~60 ca dev + ~60 ca hold, 2 người chấm mù (B, C), κ báo cáo, phân xử ghi lại.
   Dev dùng để neo label model; hold chỉ để kiểm cổng precision (không chọn ngưỡng trên hold).
3. **Âm.** Coi OtherLogic là "chưa nhãn", không phải âm: PU learning (Elkan–Noto/spy đã có) + ước lượng tỉ lệ nhiễm u bằng
   neg_audit người có nhóm đối chứng; trọng số âm = (1 − u_lớp).
4. **Phát nhãn.** Nhãn mềm (posterior) + chỉ phát cứng khi LB posterior-calibrated ≥ ngưỡng đã chọn trên dev; báo coverage.
5. **Train mô hình.** Nhãn mềm/trọng số, chia theo group/family, khử trùng cấp hàm và slice, era-reweighting + chuẩn hoá cú pháp
   phiên bản, MLM pretrain trên BCCC/Messi-Q (không nhãn) đã khử trùng. Đo: AUC per class, (vuln-blocked, clean-passed) ở
   ngưỡng mức contract, era-only AUC, tầng pragma, OOD; không báo accuracy.
6. **Relabel_*_v1 của phiên ML** (agent chấm) = nhánh ablation, không phải nhãn chính, cho tới khi người chấm mẫu ≥ 40/lớp
   cho thấy đồng thuận người–agent cao (ghi κ).

## 5. Kiểm chứng động (P5) — điều kiện để thành LF
- Sandbox: cấm cheatcode trong ATTACK (`vm.deal/prank/store/etch`), attacker không được làm deployer/owner, lãi đo so với trạng thái
  trước SETUP của attacker, oracle riêng từng lớp (reentrancy: re-entry thật + lãi; IntegerOU: wrap thật trên biến state; v.v.).
- Mỗi "confirmed" được người duyệt PoC trước khi vào tầng T0; "not_triggered" **không** phải âm.
- Trọng số trong make_trainset/consensus_tier: STRONG['p5'] và T0-FORGE **gỡ** cho tới khi sandbox + duyệt người có.
- LLM soạn harness: quyết định của người dùng (vùng xám). Hướng có bằng chứng ngoài: kiểm chứng nhãn bằng bằng chứng thực thi
  với LLM điều phối công cụ, chuyên gia mù đồng ý 90–92% [V4] (preprint) — nhưng vẫn cần duyệt người.

## 6. Đánh giá (một lần, theo prereg)
- Đóng băng: rule, label model, ngưỡng, mô hình. Rồi chấm GĐ4 test, sealed_test_v2 (ghi rõ 84 dự án đã bị nhánh cloud đọc),
  DHL 2025 — mỗi tập một lần. Retired: chỉ sau khử trùng phía test, nhãn "dev".
- Báo cáo kèm: n, CI (Wilson/CP, bootstrap theo group), tầng pragma, era-only AUC, (blocked, passed) cặp đôi.

## 7. Phân công
| việc | ai |
|---|---|
| gold người 60+60/lớp, neg_audit, duyệt PoC | người dùng / coder B, C |
| rule tầng + ledger + đo hold | phiên ML (local), không đọc PROTECTED |
| label model có phụ thuộc + PU + phát nhãn | phiên ML, dùng code sigmine label_model sau khi thêm gom family |
| khử trùng, prereg, chấm một lần, kiểm số | phiên formal |
| agent cloud | chỉ làm trên dữ liệu đã loại PROTECTED; mọi PR qua phiên ML, không merge vào main trực tiếp |

## 8. Việc ngay (thứ tự)
1. Gỡ STRONG['p5'] / T0-FORGE khỏi nhánh đã merge; không import vào local.
2. Gửi agent cloud tôn chỉ §0 + danh sách vi phạm đã thấy (sealed_test_v2 trong ext_measure, DAppSCAN fit, train=eval, LLM/agent đọc
   ≠ audit, vượt lệnh chặn mạng).
3. Cherry-pick các phần dùng được (§3) vào local qua phiên ML, phiên formal đồng bộ GitHub.
4. Mở đợt gold người (bắt đầu từ IntegerOU, Timestamp, AccessControl, TOD — nơi relabel agent cắt mạnh nhất).
5. Viết prereg cho: bộ rule đóng băng v-final, label model v1, mô hình C-view/P1 v-final.

## 9. Văn liệu dùng
- [W1] Varma et al., Learning Dependency Structures for Weak Supervision Models, ICML 2019.
- [W3] Towell, PWS as masked-cause inference (identifiability without gold), 2026 (preprint).
- [W4] Rühling Cachay et al., Dependency Structure Misspecification in Multi-Source Weak Supervision Models, 2021 (preprint).
- [V1] Ding et al., Vulnerability Detection with Code Language Models: How Far are We? (PrimeVul), ICSE 2025.
- [V2] Croft et al., Data Quality for Software Vulnerability Datasets, ICSE 2023.
- [V4] Zhang & Chen, VulValidate, 2026 (preprint).
- [S1] Li et al., SAST Tools for Smart Contracts: How Far Are We?, FSE/PACMSE 2024.

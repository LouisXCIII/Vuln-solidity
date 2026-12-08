# label_model — Salzano và DAppSCAN, bốn arm

Ngày: 2026-12-08. Mã: `pick_by_class/rules_v11/label_model.py`.
Output: `salzano_v10/label_model.json`, `dappscan_v10_clean/label_model.json`.

Đây là **bước 5** của kế hoạch 5 bước: thay OR-voting bằng label model.
Bốn arm, cùng chấm trên một split hold: **BEST** (một luật lift cao nhất),
**OR** (bất kỳ luật nào nổ — đúng cái `label_unified_v9` đang làm),
**WVOTE** (posterior với a_j/b_j đo *có giám sát* trên split fit),
**DS** (Dawid-Skene, a_j/b_j ước lượng **không giám sát** bằng EM).

Tiêu chí của chính file đó: *đọc DS so với BEST, không so với OR. Nếu DS không
thắng BEST trên hold thì các luật thêm vào không mang gì mà label model dùng được.*

---

## 1. Salzano — fit `smartbugs_results` (37,438), hold `zeus_vulnerable` (3,105)

| cls | npos | arm | prec | rec | F1 | MCC |
|---|---:|---|---:|---:|---:|---:|
| **UnusedReturn** | 247 | BEST = OR = WVOTE | **0.810** | **0.964** | **0.880** | 0.872 |
| | | DS | 0.000 | 0.000 | – | 0.000 |
| Timestamp | 51 | BEST | 1.000 | 0.098 | 0.179 | 0.311 |
| | | OR | 0.308 | 0.961 | 0.467 | 0.533 |
| | | WVOTE | 0.867 | 0.255 | 0.394 | 0.466 |
| | | DS | 0.184 | 0.275 | 0.220 | 0.209 |
| IntegerOU | 135 | OR | 0.266 | 0.963 | 0.417 | 0.471 |
| | | WVOTE | 0.333 | 0.244 | 0.282 | 0.258 |
| | | DS | 0.327 | 0.244 | 0.280 | 0.255 |
| | | BEST | 0.343 | 0.089 | 0.141 | 0.157 |
| Reentrancy | 9 | OR | 0.096 | 0.556 | 0.164 | 0.226 |
| AccessControl | 7 | WVOTE | 0.333 | 0.143 | 0.200 | 0.217 |
| DoS | 4 | OR | 0.005 | 0.250 | 0.010 | 0.027 |
| TOD | 9 | OR | 0.017 | 0.111 | 0.029 | 0.036 |

Chỉ **một lớp** cho nhãn yếu dùng được: UnusedReturn (F1 0.880). Timestamp và
IntegerOU ở mức 0.42–0.47. Bốn lớp còn lại dưới 0.21.

## 2. DAppSCAN (source đã làm sạch) — fit dev (12,535), hold hold (8,602)

Tách theo thư mục audit, `md5('lm|'+audit)%5<3` → dev.

| cls | npos | arm tốt nhất theo F1 | prec | rec | F1 | MCC | DS F1 | BEST F1 |
|---|---:|---|---:|---:|---:|---:|---:|---:|
| IntegerOU | 56 | BEST | 0.125 | 0.321 | **0.180** | 0.192 | 0.167 | 0.180 |
| Timestamp | 33 | BEST | 0.375 | 0.091 | 0.146 | 0.183 | 0.135 | 0.146 |
| Reentrancy | 49 | OR | 0.087 | 0.408 | 0.143 | 0.179 | 0.031 | 0.070 |
| DoSGas | 36 | OR | 0.052 | 0.528 | 0.094 | 0.156 | 0.000 | 0.079 |
| UnusedReturn | 37 | OR | 0.052 | 0.432 | 0.093 | 0.141 | 0.043 | 0.000 |
| TOD | 33 | DS | 0.095 | 0.061 | 0.074 | 0.073 | 0.074 | 0.057 |
| AccessControl | 26 | OR | 0.015 | 0.038 | 0.022 | 0.020 | – | – |
| CallToUnknown | 7 | OR | 0.011 | 0.571 | 0.021 | 0.075 | – | – |
| DoS | 12 | OR | 0.003 | 0.083 | 0.006 | 0.009 | – | – |

**Không arm nào, không lớp nào đạt F1 0.19.** MCC cao nhất là 0.192.
Đối chiếu: UnusedReturn trên Salzano F1 0.880, trên DAppSCAN **0.093** — chênh gần 10 lần.

## 3. Hai kết luận, đo được

### 3a. DS không thắng BEST ⇒ label model không cứu được bộ rule này

Thắng/thua của DS so với BEST theo F1:

| | Salzano | DAppSCAN |
|---|---|---|
| DS thắng BEST | 0/7 lớp | 2/9 lớp (TOD 0.074 vs 0.057; UnusedReturn 0.043 vs 0.000) |
| thua nặng nhất | UnusedReturn 0.880 → **0.000** | DoSGas 0.079 → 0.000 |

Hai lần thắng đều ở mức precision ≤ 0.10 — vô nghĩa về thực hành.
**Theo đúng tiêu chí của file: các luật thêm vào không mang thông tin mà label
model khai thác được.** Nguyên nhân đã đo ở lần trước: luật cùng dòng tương quan
với nhau, phá giả định độc lập có điều kiện của Dawid-Skene.

### 3b. DS ước lượng sai độ nhạy của luật từ 3× tới 17×

`mean |log ratio|` giữa a_j của DS và a_j có giám sát (0 = khớp hoàn hảo):

| lớp | Salzano | DAppSCAN |
|---|---:|---:|
| AccessControl | 2.49 | 2.83 |
| Reentrancy | 2.02 | 1.04 |
| DoSGas | – | 1.85 |
| Timestamp | 1.62 | 1.12 |
| DoS | 1.56 | 1.46 |
| CallToUnknown | – | 1.29 |
| UnusedReturn | 1.23 | 1.14 |
| IntegerOU | 0.93 | 0.76 |
| TOD | 0.005 (suy biến) | 0.98 |

e^1 ≈ 2.7 tới e^2.83 ≈ 17. Và prior cũng lệch: UnusedReturn trên Salzano
DS π = 0.00021 so với thật 0.00083 (thấp 4×); Reentrancy DS 0.0074 so với thật
0.0012 (cao 6×); IntegerOU trên DAppSCAN DS 0.060 so với thật 0.008 (cao 7.5×).

## 4. Ý nghĩa với mục tiêu 99%

OR-vote mà `label_unified_v9` đang dùng, trên mã DApp thật đã audit, cho
**precision 0.003–0.087 ở recall 0.08–0.79**. Tức nhãn yếu đưa vào train trên
loại mã này **phần lớn là sai**. Đây là chặn trên thật sự của mục tiêu 99%, và
nó không nằm ở model hay ở tokenizer — nằm ở chất lượng nhãn.

Hai điều phải nói kèm:
- **Chặn trên của recall** đã bị anchor giới hạn: L1 trên DAppSCAN là 0.509, nên
  không arm nào vượt được mức đó về recall dù label model có hoàn hảo.
- **n nhỏ**: npos mỗi lớp trên hold DAppSCAN là 7–56, nên khoảng tin cậy rộng.
  Bảng §2 là tín hiệu về *bậc độ lớn*, không phải số chính xác.

## 5. Bước tiếp

1. **Không** chuyển sang label model cho vòng này: BEST (một luật) đơn giản hơn và
   không tệ hơn. Nếu phải chọn một arm, chọn BEST theo từng lớp, không chọn DS.
2. Dùng UnusedReturn (Salzano F1 0.880) làm lớp duy nhất đủ chín để train nhãn yếu
   không cần soi tay trong vòng này.
3. Phần còn lại cần **nhãn người** cho các lớp yếu — đây chính là bước 2 và 3 của
   kế hoạch 5 bước, vẫn đang chờ trainset riêng và hai người review.
4. Xem lại quyết định bước 4: DoSGas (F1 0.094) và CallToUnknown (F1 0.021, prec 0.011)
   không đủ để đứng trong taxonomy headline. Bảng §2 là bằng chứng cho việc bỏ.

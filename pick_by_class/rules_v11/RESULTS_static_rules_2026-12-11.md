# The static rule set, as a detector, on every corpus - and why its precision is what it is

Ngày 2026-12-11. Bộ rule v22 (v20 + ACC_V12_OPEN_INIT + G49), một định nghĩa duy nhất trên mọi corpus.

## 1. Kết quả

```
class          corpus       pos    prev     L1      P    lcb     F1   lift
IntegerOU      DAppSCAN     173  0.0076  0.613  0.066  0.055  0.120   8.7x
IntegerOU      Salzano     1123  0.0257  0.967  0.326  0.310  0.487  12.7x
IntegerOU      SmartBugs     21  0.0198  1.000  0.135  0.090  0.237   6.8x
IntegerOU      cve_v1       577  0.0231  1.000  0.228  0.212  0.371   9.9x

AccessControl  DAppSCAN      60  0.0026  0.583  0.031  0.022  0.058  11.7x
AccessControl  Salzano       88  0.0020  0.716  0.031  0.024  0.060  15.5x
AccessControl  SmartBugs     21  0.0198  0.857  0.149  0.096  0.254   7.5x
AccessControl  cve_v1       136  0.0054  0.992  0.140  0.118  0.242  25.7x

Reentrancy     DAppSCAN     136  0.0060  0.500  0.064  0.051  0.113  10.7x
Reentrancy     Salzano       88  0.0020  0.818  0.038  0.030  0.072  18.6x
Reentrancy     SmartBugs     31  0.0292  0.968  0.207  0.149  0.341   7.1x

UnusedReturn   DAppSCAN     109  0.0048  0.679  0.071  0.057  0.129  14.9x
UnusedReturn   Salzano      379  0.0087  0.947  0.348  0.319  0.509  40.1x
UnusedReturn   SmartBugs     67  0.0631  1.000  0.779  0.681  0.876  12.3x

Timestamp      DAppSCAN      87  0.0038  0.816  0.059  0.047  0.110  15.4x
Timestamp      Salzano      730  0.0167  0.963  0.397  0.375  0.562  23.8x
Timestamp      SmartBugs     17  0.0160  0.882  0.200  0.125  0.326  12.5x

DoSGas         DAppSCAN     125  0.0055  0.656  0.073  0.059  0.131  13.3x

TOD            DAppSCAN      82  0.0036  0.415  0.043  0.031  0.078  12.0x
TOD            Salzano       14  0.0003  0.357  0.004  0.002  0.007  11.4x
TOD            SmartBugs      5  0.0047  0.800  0.286  0.117  0.421  60.7x

DoS            DAppSCAN      29  0.0013  0.483  0.012  0.007  0.023   9.2x
DoS            Salzano      242  0.0055  0.950  0.168  0.150  0.286  30.4x
DoS            SmartBugs      6  0.0056  1.000  0.113  0.053  0.203  20.0x

CallToUnknown  DAppSCAN      11  0.0005  0.545  0.005  0.003  0.011  11.4x
CallToUnknown  cve_v1         9  0.0004  1.000  0.105  0.029  0.143 292.2x
```

- **L1** - tỉ lệ hàm có nhãn mang anchor CÙNG lớp (độ phủ). cve_v1: số chính thức theo cặp (701 cặp).
- **P / lcb / F1** - mức hàm, gán nhãn OR: hàm được đoán lớp C nếu bất kỳ rule lớp C nào nổ. lcb = cận
  dưới Wilson 95%.
- **lift = P / prevalence** - bao nhiêu lần tốt hơn đoán ngẫu nhiên ở đúng tỉ lệ nền của corpus đó.
- DoS dùng pool `{DoS, DoSGas}` như `ext_measure --map-variant spec`, cho cả recall lẫn precision.
- cve_v1: dương là hàm gold, âm là 774 contract đã-kiểm-sạch; 19618 hàm chưa biết bị loại (G52).
- DeFiHackLabs trước 2025 (mức entry point, không phân lớp): anchor trên hàm bị tấn công **84/119 = 0.706**.

## 2. Đọc bảng: lift ổn định, precision chạy theo tỉ lệ nền

IntegerOU có lift **6.8x-12.7x trên cả bốn corpus** trong khi precision đi từ 0.066 tới 0.326. Khả năng
phân biệt của rule gần như hằng số; precision khác nhau chủ yếu vì tỉ lệ dương khác nhau (0.76% trên
DAppSCAN, 2.6% trên Salzano). Với tỉ lệ nền nhỏ, **P ~ lift x prevalence**. Muốn precision 0.9 ở tỉ lệ
nền 0.5% thì cần lift khoảng 180x - đó là số học của phát hiện sự kiện hiếm, không phải chất lượng rule.

## 3. Vì sao precision thấp - năm nguyên nhân, đều đã đo

### 3a. Tỉ lệ nền: 0.03%-2.6% số hàm có nhãn

Xem cột prev. Trên DAppSCAN không lớp nào vượt 0.8%.

### 3b. Một hai rule rộng là nguyên nhân DUY NHẤT của phần lớn FP

```
corpus    class          rule                 FP it touches   FP it ALONE causes   of class FP
DAppSCAN  IntegerOU      SEM_INT                     1071               864              1493
DAppSCAN  AccessControl  ACC_V11_PRIV_FUNDS           892               701              1103
DAppSCAN  CallToUnknown  CTU_002                      822               805              1087
DAppSCAN  DoSGas         GAS_002                      560               550              1041
DAppSCAN  Timestamp      TIME_003                     681               486              1138
Salzano   IntegerOU      INT_011                     1754              1506              2250
Salzano   AccessControl  ACC_V11_PRIV_FUNDS          1483              1378              1959
Salzano   TOD            TOD_T1                      1119               283              1364
```

### 3c. Trên DAppSCAN, nhãn KHÔNG phải là cơ chế mà tên lớp nói tới

Đây là phát hiện quan trọng nhất của lần nghiên cứu này. Với ba lớp có cơ chế kiểm được bằng cú pháp
hoặc ngữ nghĩa ngôn ngữ, cơ chế sách giáo khoa không tách được hàm có nhãn khỏi hàm không nhãn - và ở
hai lớp nó còn chọn NGƯỢC:

```
rule / class                 class mechanism (textbook)                 TP having it     FP having it
CTU_002 / CallToUnknown      the caller chooses the callee                0 / 5            298 / 822 (0.36)
ACC_V11_PRIV_FUNDS / AccCtrl the function is unguarded                   10 / 25 (0.40)   516 / 892 (0.58)
SEM_INT / IntegerOU (0.8)    arithmetic where 0.8 does not check it      16 / 60 (0.27)   208 / 1071 (0.19)
```

Và với IntegerOU thì đo được trên toàn bộ gold, vì solc 0.8 tự kiểm phép tính:

```
DAppSCAN IntegerOU annotations                                          173
  before 0.8 (arithmetic unchecked)                                      30
  from 0.8, can wrap silently (unchecked block / assembly / cast)        26
  from 0.8, only checked arithmetic - REVERTS, cannot wrap              109
  from 0.8, no arithmetic at all                                          8
```

**Nhiều nhất 56 trên 173 (32%) có thể là cơ chế tràn số.** 117 cái còn lại, theo chính ngữ nghĩa của
ngôn ngữ, không thể là tràn số âm thầm. G6 đã chốt rằng revert do phép tính được kiểm không phải
IntegerOU trong CL10. Với AccessControl, 60% TP của `PRIV_FUNDS` là hàm ĐÃ có guard - tức là finding
"tập trung quyền" (admin rút được), không phải "thiếu kiểm soát truy cập".

### 3d. Gold không đầy đủ: trong "FP" có lỗi thật chưa được gán nhãn

Đọc mẫu ngẫu nhiên FP chỉ do một rule gây ra (DAppSCAN, seed 20261211):

```
rule                  sample   really false   real, unannotated
SEM_INT                  10          10                0
ACC_V11_PRIV_FUNDS        8           7                1   LootBox.destroy(to) external { selfdestruct(to); }
CTU_002                   8           7                1   Hypervisor.withdraw: IUniversalVault(from).owner() on a
                                                           caller-supplied `from` - the Visor Finance exploit pattern
```

Và trên cve_v1 (G52): 11 trong 12 hàm chưa gán nhãn mà model gắn IntegerOU là phép tính không chặn thật.
Cỡ mẫu nhỏ: 1/8 có khoảng tin cậy 95% khoảng [0.02, 0.47]. Nên đây là bằng chứng rằng precision bị đo
thấp hơn thật, KHÔNG phải ước lượng mức thấp hơn bao nhiêu.

### 3e. Một rule miễn phí ở tầng anchor vẫn có thể làm hỏng tầng nhãn

AccessControl FAMILY-2 trên Salzano giảm 0.344 -> 0.324 vì `ACC_V12_VERIFY_REVERSED` (fpr 0.0001) đóng
vai "họ thứ hai" trên 4 hàm sai (G52). Tiêu chí KEEP chỉ chấm rule ở tầng anchor.

## 4. Kết luận - thẳng, cả hai phía

**Bộ rule không tốt như con số L1 gợi ra.** Đọc mẫu cho thấy các rule rộng phát cảnh báo sai thật:
`SEM_INT` 10/10, `PRIV_FUNDS` 7/8, `CTU_002` 7/8. Ba rule đó gây ra 58-81% FP của lớp chúng.

**Nhưng precision trên DAppSCAN cũng không phải thước đo hợp lệ cho một bộ rule dựa trên cơ chế.**
Nhãn ở đó mã hoá các hạng mục của auditor (tập trung quyền, "có thể revert", gọi tới thành phần
nâng cấp được) không trùng với cơ chế mà lớp CL10 đặt tên. Ở cả ba lớp kiểm được, cơ chế không tách
được dương khỏi âm, và 68% nhãn IntegerOU không thể là tràn số.

**Ở nơi nhãn là cơ chế, độ phủ cao**: cve_v1 0.999, SmartBugs-curated 0.958, Salzano 0.945. Trên các
exploit thật của DeFiHackLabs là 0.706. Precision ở đó: 0.105-0.779, lift 6.8x-292x.

## 5. Đòn bẩy thật sự, theo thứ tự lợi ích kỳ vọng

1. **Một tập đánh giá trung thành với cơ chế.** Gán nhãn lại một mẫu phân tầng theo rule và corpus
   (khoảng 50 hàm cho mỗi rule trong 6 rule FP lớn nhất) theo một định nghĩa cơ chế viết trước. Cái đó
   biến các lần đọc n=8 ở trên thành ước lượng precision thật, và cho signature model một đích sạch.
   Không có nó, mọi con số precision trên DAppSCAN đo sự đồng thuận với hạng mục của auditor.
2. **Tách 6 rule rộng khỏi lá phiếu gán nhãn, giữ làm anchor.** Chúng gây 58-81% FP. Đây là PREC-GATE
   của label_policy, đã đo trước và thua các policy khác ở đa số lớp; nên làm lại SAU bước 1, trên nhãn
   sạch, không phải trên nhãn hiện tại.
3. **Đo rule ở tầng nhãn khi KEEP.** Thêm một cột "delta precision của policy" vào tiêu chí KEEP, để một
   rule như VERIFY_REVERSED lộ ra ngay khi được thêm vào.

Đã thử và bác bỏ trong lần này: cổng theo thời kỳ cho SEM_INT (TP và FP đều 100% >= 0.8); cổng "chỗ 0.8
không kiểm" (0.053 -> 0.071, mất 73% recall); cổng "người gọi chọn callee" cho CTU_002 (0/5 TP); cổng
"không có guard" cho PRIV_FUNDS (precision giảm 0.027 -> 0.019).

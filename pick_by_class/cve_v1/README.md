# cve_v1 — corpus signature có CVE, từ token ERC20 thật

## Vì sao có bộ này

`ROOTCAUSE_LEDGER.md` **G16** đặt nút thắt ở **dữ liệu train**: signature model fit trên
**34–94 hàm dương mỗi lớp** (DAppSCAN dev), nên fit precision 0.64–1.00 rồi sụp ở mọi cổng.
`dfhl_v1` thêm 196 hợp đồng bị khai thác nhưng chỉ 144 hàm có nhãn và **không có lớp CL10**.

`sec-bit/awesome-buggy-erc20-tokens` khác một bậc về quy mô — và quan trọng hơn,
`ERC20_token_issue_list.md` **mô tả từng signature bằng văn bản và nêu tên hàm nó nằm trong**:

| mã | loại lỗi | CVE | signature |
|---|---|---|---|
| A1 | `batchTransfer-overflow` | CVE-2018-10299 | tràn ở `uint256 amount = uint256(cnt) * _value`, vượt `require(_value > 0 && balances[msg.sender] >= amount)` |
| A10 | `verify-reverse-in-transferFrom` | CVE-2018-10468 | dấu so sánh `allowance` bị viết ngược |
| A12/A13 | `transferProxy/approveProxy-keccak256` | CVE-2018-10376 | kiểm `keccak256`/`ecrecover` bỏ qua được |
| A17 | `setowner-anyone` | CVE-2018-10705 | `setOwner()` ai gọi cũng được |
| C1 | `centralAccount-transfer-anyone` | CVE-2018-1000203 | `onlycentralAccount` chuyển được số dư của bất kỳ ai |

**Đây là corpus signature, không chỉ là danh sách nhãn.**

## Hai loại dòng, tuyệt đối không trộn

Các nhóm **lớn nhất** trong bộ gốc **không phải lỗ hổng** — chúng là *không tuân thủ interface ERC20*:
`transfer-no-return` (2 515), `no-Approval` (1 831), `no-name` (1 329), `no-symbol` (1 282),
`no-decimals` (1 023), `approve-no-return` (768), `transferFrom-no-return` (753).

Một token không trả giá trị thì **không bị khai thác** — nó chỉ làm hỏng bên gọi nếu bên gọi kiểm giá
trị trả về. Gán chúng vào một lớp CL10 là sai, và chúng **chiếm phần lớn số dòng**, nên một phép join
cẩu thả sẽ chôn tín hiệu thật dưới **9 519 dòng không-phải-lỗi**.

`MAP` trong `build_labels.py` vì vậy chỉ đặt lớp khi cơ chế bảo vệ được, và `None` nghĩa là
**ABSTAIN**: dòng vẫn giữ, có đánh dấu, và **không bao giờ** dùng làm nhãn lớp.

## Quy mô

| | |
|---|---:|
| dòng (địa chỉ × loại lỗi) | 10 838 |
| địa chỉ phân biệt | 4 418 |
| **địa chỉ có lớp CL10** | **836** |
| trong đó **có tên hàm** | **607** |
| trong đó **có CVE id** | **621** |
| dòng ABSTAIN (không tuân thủ interface) | 9 519 |
| loại lỗi có CVE | 13 / 32 |

Theo lớp: **IntegerOU 591**, CallToUnknown 144, AccessControl 114, Reentrancy 1.
Đối chiếu tập train hiện tại (DAppSCAN dev): IntegerOU **94**, AccessControl **34**.

## Giới hạn, nói trước

1. **Không có số dòng.** Nhãn là "token đã triển khai này *được báo cáo* mang loại lỗi này".
2. **Là *được báo cáo*, không phải *đã xác nhận*.** Yếu hơn `dfhl_v1` (khai thác thật on-chain),
   mạnh hơn ghi chú của auditor vì loại lỗi là máy móc và CVE là công khai. Bước xác nhận rằng source
   tải về **thực sự thể hiện** signature đó là việc riêng (`verify_signature.py`), chưa chạy.
3. **Chỉ Ethereum, chỉ 2018, chỉ ERC20.** Đây là một *thời kỳ* và một *loại hợp đồng*. Theo đúng bài
   học G9 (một corpus không kiểm được tính tổng quát), bộ này phải là **nguồn train thứ ba**, không
   phải cổng — và không được dùng nó để kết luận về mã DeFi hiện đại.

## Vai trò trong kiến trúc

| corpus | vai trò | nhãn |
|---|---|---|
| DAppSCAN | train | ý kiến auditor, có lớp |
| **cve_v1** | **train (mới)** | **CVE + loại lỗi máy móc, có lớp, 836 địa chỉ** |
| dfhl_v1 (≤2023) | train | khai thác thật on-chain, không lớp |
| dfhl_v1 (2024) | cổng | như trên |
| Salzano | cổng | không bao giờ fit |
| SmartBugs-curated | cổng | không bao giờ fit |

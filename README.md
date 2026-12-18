# Tích hợp cổng thanh toán VNPay và bảo mật chữ ký checksum IPN

> **Nhóm chuyên môn:** Tích hợp Web/App & Fintech Việt Nam | **Kho độc lập:** `vbc-official/fnt-vnpay-payment-ipn-security` | **Giấy phép:** MIT

Hướng dẫn tích hợp đầy đủ luồng thanh toán cổng VNPay (Redirect URL, Return URL và IPN Server-to-Server), chuẩn hóa sắp xếp tham số, tạo và xác minh chữ ký HMAC-SHA512 chống giả mạo giao dịch.

---

## 1. Chức năng cốt lõi của Skill

Skill này giúp AI Agent và người dùng thực hiện trọn vẹn nghiệp vụ **Tích hợp cổng thanh toán VNPay và bảo mật chữ ký checksum IPN** theo quy trình chuẩn hóa:
1. **Kiểm tra & thu thập đủ đầu vào bắt buộc:** Tự động rà soát 4 trường dữ liệu đầu vào trước khi xử lý.
2. **Thực thi theo quy trình 5 bước chuẩn:** Dẫn dắt từng bước từ phân tích điều kiện, áp dụng căn cứ pháp lý đến hoàn thiện hồ sơ/kết quả đầu ra.
3. **Kiểm soát rủi ro & nghiệm thu:** Áp dụng các quy tắc kiểm soát bắt buộc, cảnh báo lỗi thường gặp và xuất checklist nghiệm thu 4 điểm.

## 2. Khi nào kích hoạt & Câu lệnh gọi mẫu

- Tích hợp cổng thanh toán thẻ nội địa ATM, thẻ quốc tế Visa/Master/JCB hoặc VNPAY-QR vào website/app.
- Cần xử lý đúng chuẩn luồng IPN (Instant Payment Notification) để cập nhật đơn hàng ngay cả khi khách hàng đóng trình duyệt trước khi quay lại Return URL.
- Kiểm toán bảo mật luồng thanh toán VNPay đang có để vá các lỗ hổng sửa số tiền, giả mạo chữ ký hoặc replay attack.

**Ví dụ câu lệnh gọi AI Agent (Prompt mẫu):**
- *"Áp dụng skill `fnt-vnpay-payment-ipn-security` để thực hiện: Tích hợp cổng thanh toán VNPay và bảo mật chữ ký checksum IPN."*
- *"Kiểm tra dữ liệu đầu vào và lập checklist nghiệm thu cho nghiệp vụ Tích hợp cổng thanh toán VNPay và bảo mật chữ ký checksum IPN."*
- *"Hướng dẫn chi tiết từng bước và cảnh báo lỗi thường gặp khi làm Tích hợp cổng thanh toán VNPay và bảo mật chữ ký checksum IPN."*

## 3. Căn cứ pháp lý & Chuẩn nghiệp vụ

- Tài liệu đặc tả kỹ thuật cổng thanh toán VNPay (API v2.1.0) sử dụng thuật toán băm HMAC-SHA512.
- Quy chuẩn xử lý mã phản hồi VNPay IPN: RspCode '00' (Confirm Success), '01' (Order not found), '02' (Order already confirmed), '04' (Invalid amount), '97' (Invalid Checksum).
- Yêu cầu bảo mật PCI-DSS cơ bản: không lưu trữ dữ liệu thẻ trên hệ thống merchant, chỉ trao đổi qua URL ký số VNPay.

## 4. Dữ liệu đầu vào cần chuẩn bị

| Trường dữ liệu | Mô tả & Yêu cầu cụ thể |
| :--- | :--- |
| **Thông tin Merchant VNPay** | vnp_TmnCode (Terminal ID) và vnp_HashSecret (khóa bí mật HMAC-SHA512) cho môi trường Sandbox và Production. |
| **Cấu hình URL hệ thống** | vnp_ReturnUrl (hiển thị kết quả cho người dùng) và URL IPN công khai HTTPS để VNPay gọi ngầm. |
| **Thông tin đơn hàng** | vnp_TxnRef (mã giao dịch duy nhất phía merchant), vnp_Amount (số tiền nhân 100), vnp_IpAddr và vnp_CreateDate (múi giờ GMT+7). |
| **Danh sách IP Whitelist VNPay** | Dải IP máy chủ VNPay gọi vào endpoint IPN trên môi trường Production để chặn request giả mạo từ bên ngoài. |

**Mẫu JSON đầu vào (`input.json`):**
```json
{
  "Thông tin Merchant VNPay": "<vnp_TmnCode (Terminal ID) và vnp_HashSecret (khó>",
  "Cấu hình URL hệ thống": "<vnp_ReturnUrl (hiển thị kết quả cho người dùng) >",
  "Thông tin đơn hàng": "<vnp_TxnRef (mã giao dịch duy nhất phía merchant)>",
  "Danh sách IP Whitelist VNPay": "<Dải IP máy chủ VNPay gọi vào endpoint IPN trên m>"
}
```

## 5. Quy trình thực hiện chi tiết từng bước

### Bước 1: Khởi tạo URL thanh toán VNPay đúng chuẩn sắp xếp tham số
  - Tập hợp các tham số bắt buộc (vnp_Version='2.1.0', vnp_Command='pay', vnp_TmnCode, vnp_Amount = amount * 100, vnp_CurrCode='VND', vnp_TxnRef, vnp_OrderInfo không dấu, vnp_Locale, vnp_ReturnUrl, vnp_IpAddr, vnp_CreateDate).
  - Sắp xếp toàn bộ key theo thứ tự bảng chữ cái ASCII tăng dần, URL-encode giá trị (thay khoảng trắng bằng '+') để tạo chuỗi hashData, sau đó ký HMAC-SHA512 với vnp_HashSecret.

### Bước 2: Xử lý Return URL chỉ để hiển thị giao diện
  - Kiểm tra chữ ký vnp_SecureHash trên Return URL trước khi hiển thị trạng thái cho người dùng.
  - Tuyệt đối không dùng Return URL để chốt đơn hàng hay kích hoạt dịch vụ nếu hệ thống chưa nhận được IPN (hoặc chỉ đọc trạng thái hiện tại từ DB).

### Bước 3: Triển khai Endpoint IPN theo đúng thứ tự kiểm tra của VNPay
  - Tách vnp_SecureHash và vnp_SecureHashType ra khỏi query params, sắp xếp các tham số còn lại theo alphabet và tính lại HMAC-SHA512 để đối chiếu; nếu sai trả về RspCode '97'.
  - Truy vấn đơn hàng theo vnp_TxnRef: nếu không tồn tại trả '01'; kiểm tra (vnp_Amount / 100) === order.amount, nếu lệch trả '04'; kiểm tra trạng thái đơn đã xác nhận chưa, nếu rồi trả '02'.

### Bước 4: Cập nhật kết quả giao dịch và phản hồi RspCode chuẩn
  - Chỉ khi vnp_ResponseCode === '00' và vnp_TransactionStatus === '00' mới đánh dấu đơn hàng PAID, lưu mã giao dịch vnp_TransactionNo và ngân hàng vnp_BankCode.
  - Trả về JSON { RspCode: '00', Message: 'Confirm Success' } với HTTP 200 để VNPay kết thúc phiên đối soát.

### Bước 5: Xây dựng tác vụ QueryDR dự phòng khi mất kết nối IPN
  - Cài đặt job chạy định kỳ cho các đơn hàng ở trạng thái PENDING quá 15 phút bằng cách gọi API querydr của VNPay.
  - Đồng bộ kết quả cuối cùng từ QueryDR vào hệ thống để đảm bảo không sót đơn hàng đã trừ tiền nhưng rớt mạng lúc VNPay bắn IPN.

## 6. Công thức, Định mức & Quy tắc kiểm soát

- vnp_Amount = Math.round(orderAmountVND * 100) (luôn là số nguyên, không chứa phần thập phân).
- Múi giờ vnp_CreateDate và vnp_ExpireDate bắt buộc theo Asia/Ho_Chi_Minh (GMT+7), định dạng YYYYMMDDHHmmss.
- Thứ tự kiểm tra IPN bắt buộc: 1. Checksum ('97') -> 2. Order exists ('01') -> 3. Amount match ('04') -> 4. Order not confirmed ('02') -> 5. Update status & return ('00').

## 7. Lỗi thường gặp & Checklist nghiệm thu

### Lỗi thực tế cần tránh
- [!] Cập nhật trạng thái đơn hàng thành công ngay tại Return URL, dẫn đến mất đơn khi khách đóng trình duyệt hoặc bị giả mạo query string.
- [!] Quên nhân 100 khi tạo vnp_Amount hoặc quên chia 100 khi đối chiếu số tiền ở IPN.
- [!] Dùng sai cách encode khoảng trắng (%20 thay vì +) khi tạo chuỗi hashData khiến chữ ký HMAC-SHA512 luôn báo lỗi '97'.

### Checklist đầu ra bắt buộc
- [ ] Hàm buildVNPayPaymentUrl và verifyVNPaySignature dùng HMAC-SHA512.
- [ ] Endpoint GET /api/payments/vnpay-ipn trả đúng bộ mã RspCode (00, 01, 02, 04, 97, 99).
- [ ] Cơ chế kiểm tra IP Whitelist VNPay trên tầng middleware/reverse proxy.
- [ ] Biên bản nghiệm thu bộ test case Sandbox của VNPay (thanh toán thành công, hủy giao dịch, sai checksum, gọi IPN lặp).

## 8. Hướng dẫn Cài đặt & Cấu trúc Kho

### Cài đặt trực tiếp vào dự án / công cụ AI
```bash
git clone https://github.com/vbc-official/fnt-vnpay-payment-ipn-security.git
```

- **Antigravity Plugin:** chép thư mục này vào `%USERPROFILE%\.gemini\config\plugins\fnt-vnpay-payment-ipn-security` (Windows) hoặc `~/.gemini/config/plugins/fnt-vnpay-payment-ipn-security` (macOS/Linux).
- **Standalone Skill (Antigravity / Claude Code / Codex / Cursor / Gemini CLI):** chép `skills/fnt-vnpay-payment-ipn-security/` vào `.agents/skills/fnt-vnpay-payment-ipn-security` hoặc `.claude/skills/fnt-vnpay-payment-ipn-security`.

### Cấu trúc tệp trong Repository
```text
fnt-vnpay-payment-ipn-security/
├── SKILL.md                              # Hướng dẫn chuẩn cho AI Agent (YAML + 6 mục)
├── skills/fnt-vnpay-payment-ipn-security/SKILL.md         # Bản tương thích Plugin/Agents
├── plugin.json                           # Metadata Antigravity Plugin
├── README.md                             # Tài liệu hướng dẫn đầy đủ
└── assets/icon.svg
```

## Giấy phép

MIT License - Copyright (c) 2026 Vietnam Enterprise Community Development Co., Ltd. (VBC).

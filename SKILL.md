---
name: fnt-vnpay-payment-ipn-security
description: >-
  Kích hoạt khi: Tích hợp cổng thanh toán thẻ nội địa ATM, thẻ quốc tế Visa/Master/JCB hoặc VNPAY-QR vào website/app. Hướng dẫn tích hợp đầy đủ luồng thanh toán cổng VNPay (Redirect URL, Return URL và IPN Server-to-Server), chuẩn hóa sắp xếp tham số, tạo và xác minh chữ ký HMAC-SHA512 chống giả mạo giao dịch. Đầu ra: Hàm buildVNPayPaymentUrl và verifyVNPaySignature dùng HMAC-SHA512.
---

# Tích hợp cổng thanh toán VNPay và bảo mật chữ ký checksum IPN

> **Nhóm chuyên môn:** Tích hợp Web/App & Fintech Việt Nam | **Repository:** `vbc-official/fnt-vnpay-payment-ipn-security`

## 1. Khi nào kích hoạt
- Tích hợp cổng thanh toán thẻ nội địa ATM, thẻ quốc tế Visa/Master/JCB hoặc VNPAY-QR vào website/app.
- Cần xử lý đúng chuẩn luồng IPN (Instant Payment Notification) để cập nhật đơn hàng ngay cả khi khách hàng đóng trình duyệt trước khi quay lại Return URL.
- Kiểm toán bảo mật luồng thanh toán VNPay đang có để vá các lỗ hổng sửa số tiền, giả mạo chữ ký hoặc replay attack.

## 2. Căn cứ pháp lý & Chuẩn nghiệp vụ
- Tài liệu đặc tả kỹ thuật cổng thanh toán VNPay (API v2.1.0) sử dụng thuật toán băm HMAC-SHA512.
- Quy chuẩn xử lý mã phản hồi VNPay IPN: RspCode '00' (Confirm Success), '01' (Order not found), '02' (Order already confirmed), '04' (Invalid amount), '97' (Invalid Checksum).
- Yêu cầu bảo mật PCI-DSS cơ bản: không lưu trữ dữ liệu thẻ trên hệ thống merchant, chỉ trao đổi qua URL ký số VNPay.

## 3. Dữ liệu đầu vào cần thu thập
| Thông tin cần có | Mô tả & Yêu cầu cụ thể |
| :--- | :--- |
| **Thông tin Merchant VNPay** | vnp_TmnCode (Terminal ID) và vnp_HashSecret (khóa bí mật HMAC-SHA512) cho môi trường Sandbox và Production. |
| **Cấu hình URL hệ thống** | vnp_ReturnUrl (hiển thị kết quả cho người dùng) và URL IPN công khai HTTPS để VNPay gọi ngầm. |
| **Thông tin đơn hàng** | vnp_TxnRef (mã giao dịch duy nhất phía merchant), vnp_Amount (số tiền nhân 100), vnp_IpAddr và vnp_CreateDate (múi giờ GMT+7). |
| **Danh sách IP Whitelist VNPay** | Dải IP máy chủ VNPay gọi vào endpoint IPN trên môi trường Production để chặn request giả mạo từ bên ngoài. |

## 4. Quy trình thực hiện từng bước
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

## 5. Công thức & Quy tắc kiểm soát
- vnp_Amount = Math.round(orderAmountVND * 100) (luôn là số nguyên, không chứa phần thập phân).
- Múi giờ vnp_CreateDate và vnp_ExpireDate bắt buộc theo Asia/Ho_Chi_Minh (GMT+7), định dạng YYYYMMDDHHmmss.
- Thứ tự kiểm tra IPN bắt buộc: 1. Checksum ('97') -> 2. Order exists ('01') -> 3. Amount match ('04') -> 4. Order not confirmed ('02') -> 5. Update status & return ('00').

## 6. Lỗi thường gặp & Checklist nghiệm thu
### Lỗi thực tế cần tránh
- [!] Cập nhật trạng thái đơn hàng thành công ngay tại Return URL, dẫn đến mất đơn khi khách đóng trình duyệt hoặc bị giả mạo query string.
- [!] Quên nhân 100 khi tạo vnp_Amount hoặc quên chia 100 khi đối chiếu số tiền ở IPN.
- [!] Dùng sai cách encode khoảng trắng (%20 thay vì +) khi tạo chuỗi hashData khiến chữ ký HMAC-SHA512 luôn báo lỗi '97'.

### Checklist đầu ra bắt buộc
- [ ] Hàm buildVNPayPaymentUrl và verifyVNPaySignature dùng HMAC-SHA512.
- [ ] Endpoint GET /api/payments/vnpay-ipn trả đúng bộ mã RspCode (00, 01, 02, 04, 97, 99).
- [ ] Cơ chế kiểm tra IP Whitelist VNPay trên tầng middleware/reverse proxy.
- [ ] Biên bản nghiệm thu bộ test case Sandbox của VNPay (thanh toán thành công, hủy giao dịch, sai checksum, gọi IPN lặp).

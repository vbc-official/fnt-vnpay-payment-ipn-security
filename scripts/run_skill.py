#!/usr/bin/env python3
"""Python runner and input validator for fnt-vnpay-payment-ipn-security."""

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List

SKILL_SPEC: Dict[str, Any] = json.loads(r"""{
  "id": "403",
  "slug": "fnt-vnpay-payment-ipn-security",
  "title": "Tích hợp cổng thanh toán VNPay và bảo mật chữ ký checksum IPN",
  "description": "Hướng dẫn tích hợp đầy đủ luồng thanh toán cổng VNPay (Redirect URL, Return URL và IPN Server-to-Server), chuẩn hóa sắp xếp tham số, tạo và xác minh chữ ký HMAC-SHA512 chống giả mạo giao dịch.",
  "category": "Tích hợp Web/App & Fintech Việt Nam",
  "language": "vi",
  "nd30Compliant": false,
  "inputsRequired": [
    {
      "field": "Thông tin Merchant VNPay",
      "detail": "vnp_TmnCode (Terminal ID) và vnp_HashSecret (khóa bí mật HMAC-SHA512) cho môi trường Sandbox và Production."
    },
    {
      "field": "Cấu hình URL hệ thống",
      "detail": "vnp_ReturnUrl (hiển thị kết quả cho người dùng) và URL IPN công khai HTTPS để VNPay gọi ngầm."
    },
    {
      "field": "Thông tin đơn hàng",
      "detail": "vnp_TxnRef (mã giao dịch duy nhất phía merchant), vnp_Amount (số tiền nhân 100), vnp_IpAddr và vnp_CreateDate (múi giờ GMT+7)."
    },
    {
      "field": "Danh sách IP Whitelist VNPay",
      "detail": "Dải IP máy chủ VNPay gọi vào endpoint IPN trên môi trường Production để chặn request giả mạo từ bên ngoài."
    }
  ],
  "workflowSteps": [
    {
      "stepTitle": "Khởi tạo URL thanh toán VNPay đúng chuẩn sắp xếp tham số",
      "actions": [
        "Tập hợp các tham số bắt buộc (vnp_Version='2.1.0', vnp_Command='pay', vnp_TmnCode, vnp_Amount = amount * 100, vnp_CurrCode='VND', vnp_TxnRef, vnp_OrderInfo không dấu, vnp_Locale, vnp_ReturnUrl, vnp_IpAddr, vnp_CreateDate).",
        "Sắp xếp toàn bộ key theo thứ tự bảng chữ cái ASCII tăng dần, URL-encode giá trị (thay khoảng trắng bằng '+') để tạo chuỗi hashData, sau đó ký HMAC-SHA512 với vnp_HashSecret."
      ]
    },
    {
      "stepTitle": "Xử lý Return URL chỉ để hiển thị giao diện",
      "actions": [
        "Kiểm tra chữ ký vnp_SecureHash trên Return URL trước khi hiển thị trạng thái cho người dùng.",
        "Tuyệt đối không dùng Return URL để chốt đơn hàng hay kích hoạt dịch vụ nếu hệ thống chưa nhận được IPN (hoặc chỉ đọc trạng thái hiện tại từ DB)."
      ]
    },
    {
      "stepTitle": "Triển khai Endpoint IPN theo đúng thứ tự kiểm tra của VNPay",
      "actions": [
        "Tách vnp_SecureHash và vnp_SecureHashType ra khỏi query params, sắp xếp các tham số còn lại theo alphabet và tính lại HMAC-SHA512 để đối chiếu; nếu sai trả về RspCode '97'.",
        "Truy vấn đơn hàng theo vnp_TxnRef: nếu không tồn tại trả '01'; kiểm tra (vnp_Amount / 100) === order.amount, nếu lệch trả '04'; kiểm tra trạng thái đơn đã xác nhận chưa, nếu rồi trả '02'."
      ]
    },
    {
      "stepTitle": "Cập nhật kết quả giao dịch và phản hồi RspCode chuẩn",
      "actions": [
        "Chỉ khi vnp_ResponseCode === '00' và vnp_TransactionStatus === '00' mới đánh dấu đơn hàng PAID, lưu mã giao dịch vnp_TransactionNo và ngân hàng vnp_BankCode.",
        "Trả về JSON { RspCode: '00', Message: 'Confirm Success' } với HTTP 200 để VNPay kết thúc phiên đối soát."
      ]
    },
    {
      "stepTitle": "Xây dựng tác vụ QueryDR dự phòng khi mất kết nối IPN",
      "actions": [
        "Cài đặt job chạy định kỳ cho các đơn hàng ở trạng thái PENDING quá 15 phút bằng cách gọi API querydr của VNPay.",
        "Đồng bộ kết quả cuối cùng từ QueryDR vào hệ thống để đảm bảo không sót đơn hàng đã trừ tiền nhưng rớt mạng lúc VNPay bắn IPN."
      ]
    }
  ],
  "rules": [
    "vnp_Amount = Math.round(orderAmountVND * 100) (luôn là số nguyên, không chứa phần thập phân).",
    "Múi giờ vnp_CreateDate và vnp_ExpireDate bắt buộc theo Asia/Ho_Chi_Minh (GMT+7), định dạng YYYYMMDDHHmmss.",
    "Thứ tự kiểm tra IPN bắt buộc: 1. Checksum ('97') -> 2. Order exists ('01') -> 3. Amount match ('04') -> 4. Order not confirmed ('02') -> 5. Update status & return ('00')."
  ],
  "pitfalls": [
    "Cập nhật trạng thái đơn hàng thành công ngay tại Return URL, dẫn đến mất đơn khi khách đóng trình duyệt hoặc bị giả mạo query string.",
    "Quên nhân 100 khi tạo vnp_Amount hoặc quên chia 100 khi đối chiếu số tiền ở IPN.",
    "Dùng sai cách encode khoảng trắng (%20 thay vì +) khi tạo chuỗi hashData khiến chữ ký HMAC-SHA512 luôn báo lỗi '97'."
  ],
  "checklist": [
    "Hàm buildVNPayPaymentUrl và verifyVNPaySignature dùng HMAC-SHA512.",
    "Endpoint GET /api/payments/vnpay-ipn trả đúng bộ mã RspCode (00, 01, 02, 04, 97, 99).",
    "Cơ chế kiểm tra IP Whitelist VNPay trên tầng middleware/reverse proxy.",
    "Biên bản nghiệm thu bộ test case Sandbox của VNPay (thanh toán thành công, hủy giao dịch, sai checksum, gọi IPN lặp)."
  ]
}""")


def build_template() -> Dict[str, str]:
    """Create starter JSON keyed by every required field."""
    return {item["field"]: "" for item in SKILL_SPEC["inputsRequired"]}


def validate_payload(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Validate input JSON against required fields."""
    missing: List[str] = []
    present: List[str] = []
    for item in SKILL_SPEC["inputsRequired"]:
        field = item["field"]
        val = payload.get(field)
        if val is None or (isinstance(val, str) and not val.strip()):
            missing.append(field)
        else:
            present.append(field)
    total = len(SKILL_SPEC["inputsRequired"])
    score = round((len(present) / total) * 100, 1) if total else 100.0
    return {
        "skill": SKILL_SPEC["slug"],
        "ready": len(missing) == 0,
        "readinessPercent": score,
        "presentFields": present,
        "missingFields": missing,
    }


def render_runbook(payload: Dict[str, Any]) -> str:
    """Render structured Markdown runbook from supplied inputs."""
    lines = [
        f"# Runbook: [{SKILL_SPEC['id']}] {SKILL_SPEC['title']}",
        f"- Category: {SKILL_SPEC['category']}",
        "",
        "## Provided Inputs",
    ]
    for item in SKILL_SPEC["inputsRequired"]:
        field = item["field"]
        lines.append(f"- **{field}**: {payload.get(field, '<missing>')}")
    lines.append("")
    lines.append("## Workflow Steps")
    for idx, step in enumerate(SKILL_SPEC["workflowSteps"], start=1):
        lines.append(f"{idx}. **{step['stepTitle']}**")
        for act in step["actions"]:
            lines.append(f"   - {act}")
    lines.append("")
    lines.append("## Checklist")
    for chk in SKILL_SPEC["checklist"]:
        lines.append(f"- [ ] {chk}")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=f"Runner for {SKILL_SPEC['slug']}")
    parser.add_argument("--info", action="store_true")
    parser.add_argument("--checklist", action="store_true")
    parser.add_argument("--template", metavar="FILE")
    parser.add_argument("--validate", metavar="FILE")
    parser.add_argument("--runbook", metavar="FILE")
    args = parser.parse_args()

    if args.template:
        out_path = Path(args.template)
        out_path.write_text(json.dumps(build_template(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"Wrote starter input template to {out_path}")
        return 0
    if args.validate:
        data = json.loads(Path(args.validate).read_text(encoding="utf-8"))
        report = validate_payload(data)
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0 if report["ready"] else 2
    if args.runbook:
        data = json.loads(Path(args.runbook).read_text(encoding="utf-8"))
        print(render_runbook(data))
        return 0
    if args.checklist:
        for idx, chk in enumerate(SKILL_SPEC["checklist"], start=1):
            print(f"{idx}. [ ] {chk}")
        return 0

    print(json.dumps({
        "id": SKILL_SPEC["id"],
        "slug": SKILL_SPEC["slug"],
        "title": SKILL_SPEC["title"],
        "category": SKILL_SPEC["category"],
        "requiredInputCount": len(SKILL_SPEC["inputsRequired"]),
        "workflowStepCount": len(SKILL_SPEC["workflowSteps"]),
    }, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())

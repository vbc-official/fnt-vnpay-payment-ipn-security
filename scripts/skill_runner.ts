import fs from "node:fs";
import path from "node:path";

export interface SkillInputSpec {
  field: string;
  detail: string;
}

export interface WorkflowStepSpec {
  stepTitle: string;
  actions: string[];
}

export interface SkillSpecification {
  id: string;
  slug: string;
  title: string;
  description: string;
  category: string;
  language: string;
  inputsRequired: SkillInputSpec[];
  workflowSteps: WorkflowStepSpec[];
  rules: string[];
  pitfalls: string[];
  checklist: string[];
}

export interface ValidationSummary {
  slug: string;
  ready: boolean;
  readinessPercent: number;
  presentFields: string[];
  missingFields: string[];
}

export const SKILL_SPEC: SkillSpecification = {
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
};

export function createInputTemplate(): Record<string, string> {
  const template: Record<string, string> = {};
  for (const item of SKILL_SPEC.inputsRequired) {
    template[item.field] = "";
  }
  return template;
}

export function validateSkillInput(payload: Record<string, unknown>): ValidationSummary {
  const presentFields: string[] = [];
  const missingFields: string[] = [];
  for (const item of SKILL_SPEC.inputsRequired) {
    const raw = payload[item.field];
    const hasValue = raw !== undefined && raw !== null && String(raw).trim().length > 0;
    if (hasValue) presentFields.push(item.field);
    else missingFields.push(item.field);
  }
  const total = SKILL_SPEC.inputsRequired.length;
  const readinessPercent = total > 0 ? Math.round((presentFields.length / total) * 1000) / 10 : 100;
  return { slug: SKILL_SPEC.slug, ready: missingFields.length === 0, readinessPercent, presentFields, missingFields };
}

function runCli(): void {
  const args = process.argv.slice(2);
  if (args.includes("--checklist")) {
    console.log(SKILL_SPEC.checklist.map((item, idx) => `${idx + 1}. [ ] ${item}`).join("\n"));
    return;
  }
  const tplIdx = args.indexOf("--template");
  if (tplIdx !== -1 && args[tplIdx + 1]) {
    const outPath = path.resolve(args[tplIdx + 1]);
    fs.writeFileSync(outPath, JSON.stringify(createInputTemplate(), null, 2) + "\n", "utf8");
    console.log("Wrote template:", outPath);
    return;
  }
  const valIdx = args.indexOf("--validate");
  if (valIdx !== -1 && args[valIdx + 1]) {
    const parsed = JSON.parse(fs.readFileSync(path.resolve(args[valIdx + 1]), "utf8")) as Record<string, unknown>;
    const result = validateSkillInput(parsed);
    console.log(JSON.stringify(result, null, 2));
    if (!result.ready) process.exitCode = 2;
    return;
  }
  console.log(JSON.stringify({
    id: SKILL_SPEC.id,
    slug: SKILL_SPEC.slug,
    title: SKILL_SPEC.title,
    category: SKILL_SPEC.category,
    inputs: SKILL_SPEC.inputsRequired.map((x) => x.field),
  }, null, 2));
}

if (process.argv[1] && process.argv[1].endsWith("skill_runner.ts")) {
  runCli();
}

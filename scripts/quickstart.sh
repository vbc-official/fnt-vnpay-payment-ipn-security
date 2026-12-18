#!/usr/bin/env bash
set -euo pipefail

SKILL_ID="403"
SKILL_SLUG="fnt-vnpay-payment-ipn-security"
REPO_URL="https://github.com/vbc-official/fnt-vnpay-payment-ipn-security.git"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

show_help() {
  cat <<EOF
Usage: bash scripts/quickstart.sh [--info | --inputs | --checklist | --template FILE | --validate FILE | --install DIR]
Skill: [${SKILL_ID}] ${SKILL_SLUG}
EOF
}

show_info() {
  printf 'Skill ID: %s\n' "${SKILL_ID}"
  printf 'Slug:     %s\n' "${SKILL_SLUG}"
  printf 'Repo:     %s\n' "${REPO_URL}"
}

show_inputs() {
  printf 'Required inputs for %s:\n' "${SKILL_SLUG}"
  printf '  - %s: %s\n' "Thông tin Merchant VNPay" "vnp_TmnCode (Terminal ID) và vnp_HashSecret (khóa bí mật HMAC-SHA512) cho môi trường Sandbox và Production."
  printf '  - %s: %s\n' "Cấu hình URL hệ thống" "vnp_ReturnUrl (hiển thị kết quả cho người dùng) và URL IPN công khai HTTPS để VNPay gọi ngầm."
  printf '  - %s: %s\n' "Thông tin đơn hàng" "vnp_TxnRef (mã giao dịch duy nhất phía merchant), vnp_Amount (số tiền nhân 100), vnp_IpAddr và vnp_CreateDate (múi giờ GMT+7)."
  printf '  - %s: %s\n' "Danh sách IP Whitelist VNPay" "Dải IP máy chủ VNPay gọi vào endpoint IPN trên môi trường Production để chặn request giả mạo từ bên ngoài."
}

show_checklist() {
  printf 'Verification checklist for %s:\n' "${SKILL_SLUG}"
  printf '%s\n' "1. [ ] Hàm buildVNPayPaymentUrl và verifyVNPaySignature dùng HMAC-SHA512."
  printf '%s\n' "2. [ ] Endpoint GET /api/payments/vnpay-ipn trả đúng bộ mã RspCode (00, 01, 02, 04, 97, 99)."
  printf '%s\n' "3. [ ] Cơ chế kiểm tra IP Whitelist VNPay trên tầng middleware/reverse proxy."
  printf '%s\n' "4. [ ] Biên bản nghiệm thu bộ test case Sandbox của VNPay (thanh toán thành công, hủy giao dịch, sai checksum, gọi IPN lặp)."
}

MODE="${1:---info}"
case "${MODE}" in
  --help|-h) show_help ;;
  --info) show_info ;;
  --inputs) show_inputs ;;
  --checklist) show_checklist ;;
  --template)
    OUT_FILE="${2:-input-template.json}"
    if command -v python >/dev/null 2>&1; then python "${SCRIPT_DIR}/run_skill.py" --template "${OUT_FILE}"; else node "${SCRIPT_DIR}/validate_skill.js" --template "${OUT_FILE}"; fi
    ;;
  --validate)
    IN_FILE="${2:?Missing input JSON file path}"
    if command -v python >/dev/null 2>&1; then python "${SCRIPT_DIR}/run_skill.py" --validate "${IN_FILE}"; else node "${SCRIPT_DIR}/validate_skill.js" --validate "${IN_FILE}"; fi
    ;;
  --install)
    TARGET_DIR="${2:-.agents/skills/${SKILL_SLUG}}"
    git clone "${REPO_URL}" "${TARGET_DIR}"
    ;;
  *)
    show_help
    exit 1
    ;;
esac

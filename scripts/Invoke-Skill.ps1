<#
.SYNOPSIS
PowerShell runner for standalone skill repository fnt-vnpay-payment-ipn-security.
#>
[CmdletBinding()]
param(
    [ValidateSet('Info', 'Checklist', 'Template', 'Validate', 'InstallLocal')]
    [string]$Mode = 'Info',
    [string]$Path = '',
    [string]$TargetDir = '.agents/skills/fnt-vnpay-payment-ipn-security'
)

$ErrorActionPreference = 'Stop'
$SkillId = '403'
$SkillSlug = 'fnt-vnpay-payment-ipn-security'
$RepoUrl = 'https://github.com/vbc-official/fnt-vnpay-payment-ipn-security.git'

$RequiredInputs = @(
    @{ Field = 'Thông tin Merchant VNPay'; Detail = 'vnp_TmnCode (Terminal ID) và vnp_HashSecret (khóa bí mật HMAC-SHA512) cho môi trường Sandbox và Production.' },
    @{ Field = 'Cấu hình URL hệ thống'; Detail = 'vnp_ReturnUrl (hiển thị kết quả cho người dùng) và URL IPN công khai HTTPS để VNPay gọi ngầm.' },
    @{ Field = 'Thông tin đơn hàng'; Detail = 'vnp_TxnRef (mã giao dịch duy nhất phía merchant), vnp_Amount (số tiền nhân 100), vnp_IpAddr và vnp_CreateDate (múi giờ GMT+7).' },
    @{ Field = 'Danh sách IP Whitelist VNPay'; Detail = 'Dải IP máy chủ VNPay gọi vào endpoint IPN trên môi trường Production để chặn request giả mạo từ bên ngoài.' }
)
$Checklist = @(
    'Hàm buildVNPayPaymentUrl và verifyVNPaySignature dùng HMAC-SHA512.',
    'Endpoint GET /api/payments/vnpay-ipn trả đúng bộ mã RspCode (00, 01, 02, 04, 97, 99).',
    'Cơ chế kiểm tra IP Whitelist VNPay trên tầng middleware/reverse proxy.',
    'Biên bản nghiệm thu bộ test case Sandbox của VNPay (thanh toán thành công, hủy giao dịch, sai checksum, gọi IPN lặp).'
)

switch ($Mode) {
    'Info' {
        [PSCustomObject]@{
            Id = $SkillId
            Slug = $SkillSlug
            Title = 'Tích hợp cổng thanh toán VNPay và bảo mật chữ ký checksum IPN'
            Category = 'Tích hợp Web/App & Fintech Việt Nam'
            RequiredInputs = $RequiredInputs.Count
            ChecklistItems = $Checklist.Count
            CloneCommand = "git clone $RepoUrl $TargetDir"
        } | Format-List
    }
    'Checklist' {
        for ($i = 0; $i -lt $Checklist.Count; $i++) {
            Write-Output ("{0}. [ ] {1}" -f ($i + 1), $Checklist[$i])
        }
    }
    'Template' {
        $outPath = if ($Path) { $Path } else { "$SkillSlug-input.json" }
        $tpl = [ordered]@{}
        foreach ($item in $RequiredInputs) { $tpl[$item.Field] = '' }
        $tpl | ConvertTo-Json -Depth 4 | Set-Content -Path $outPath -Encoding UTF8
        Write-Output "Created template at $outPath"
    }
    'Validate' {
        if (-not $Path -or -not (Test-Path $Path)) { throw "Provide an existing JSON file via -Path." }
        $payload = Get-Content -Path $Path -Raw -Encoding UTF8 | ConvertFrom-Json
        $missing = @()
        $present = @()
        foreach ($item in $RequiredInputs) {
            $f = $item.Field
            $val = $payload.$f
            if ($null -eq $val -or [string]::IsNullOrWhiteSpace([string]$val)) { $missing += $f } else { $present += $f }
        }
        [PSCustomObject]@{ Skill = $SkillSlug; Ready = ($missing.Count -eq 0); Present = $present; Missing = $missing } | ConvertTo-Json -Depth 4
        if ($missing.Count -gt 0) { exit 2 }
    }
    'InstallLocal' {
        git clone $RepoUrl $TargetDir
    }
}

"""RAG 内容敏感数据脱敏器。

上传 RAG 知识库前对内容进行脱敏处理，避免敏感数据进入向量库。

设计原则：
1. 仅对真实敏感数据脱敏，保留知识性的非敏感短号（如 110/120/911 等公共服务号）
2. 使用严格校验避免误判版本号、时间戳、订单号等长数字
3. 掩码保留前后字符，便于上下文识别与可读性
4. 规则独立于 rag/rules.yaml 的扫描规则——扫描只标记，脱敏才改写
"""
import logging
import re

logger = logging.getLogger("ai-security")


# ── 掩码替换函数 ──

def _mask_id_number(m):
    """身份证脱敏：保留前 6 位地区码 + 后 2 位，中间用 * 替换。"""
    s = m.group(0)
    if len(s) == 18:
        return s[:6] + "*" * 8 + s[-4:]
    if len(s) == 15:
        return s[:6] + "*" * 6 + s[-3:]
    return s[:2] + "*" * (len(s) - 4) + s[-2:]


def _mask_phone(m):
    """手机号脱敏：保留前 3 位 + 后 4 位，中间 4 位用 * 替换。"""
    s = m.group(0)
    return s[:3] + "*" * 4 + s[-4:]


def _mask_email(m):
    """邮箱脱敏：用户名仅保留首字符，@域名 保留。"""
    addr = m.group(0)
    if "@" not in addr:
        return addr
    user, _, domain = addr.partition("@")
    if not user:
        return addr
    return user[0] + "***@" + domain


def _mask_credential(m):
    """凭据脱敏：key 保留，value 用 ***REDACTED*** 替换。"""
    full = m.group(0)
    for sep in ("=", ":"):
        if sep in full:
            k, _, _ = full.partition(sep)
            return f"{k.strip()}{sep} ***REDACTED***"
    return "***REDACTED***"


def _mask_api_key(m):
    """API Key 脱敏：保留前缀 + 前 4 位，剩余用 * 替换。"""
    s = m.group(0)
    if len(s) <= 6:
        return s
    return s[:6] + "*" * (len(s) - 6)


def _mask_bearer(m):
    """Bearer token 脱敏。"""
    return "Bearer ***REDACTED***"


def _mask_ip(m):
    """IPv4 脱敏：保留前两段，后两段用 * 替换。

    上下文判定：若前 12 个字符内出现 "版本" / "version" / "v" 字样，
    视为软件版本号（如 1.2.3.4），不脱敏。
    """
    s = m.group(0)
    start = m.start()
    prefix = m.string[max(0, start - 12):start].lower()
    if "版本" in prefix or "version" in prefix or prefix.rstrip().endswith("v"):
        return s  # 软件版本号，不脱敏
    parts = s.split(".")
    if len(parts) == 4:
        return f"{parts[0]}.{parts[1]}.*.*"
    return s


def _mask_private_key(m):
    """私钥块整体脱敏。"""
    return "***PRIVATE KEY REDACTED***"


def _mask_jwt(m):
    """JWT token 整体脱敏。"""
    return "***JWT REDACTED***"


def _mask_bank_card(m):
    """银行卡号脱敏：保留前 4 位 + 后 4 位，中间用 * 替换。"""
    s = m.group(0)
    if len(s) <= 8:
        return s
    return s[:4] + "*" * (len(s) - 8) + s[-4:]


# ── 脱敏规则表 ──
# 每条规则: (name, compiled_pattern, mask_func, description)
# 顺序敏感：更具体的规则放在前面，避免被通用规则提前吃掉

# 身份证：严格 18 位（17位数字 + 1位数字/X）或老格式 15 位
# 必须满足地区码 6 位 + 出生日期 + 顺序码 + 校验位，避免误判订单号/时间戳
_ID_PATTERN = re.compile(
    r"(?<!\d)("
    r"[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx]"
    r"|"
    r"[1-9]\d{7}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}"
    r")(?!\d)"
)

# 中国大陆手机号：11 位 1[3-9]xxxxxxxxx
# 110/120/119/122/114 等公共服务号只有 3-5 位，不会被此正则命中
_PHONE_PATTERN = re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)")

# 邮箱
_EMAIL_PATTERN = re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}")

# 通用凭据（key=value 或 key: value 形式）
_CREDENTIAL_PATTERN = re.compile(
    r"(?i)(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?key|secret[_-]?key|"
    r"access[_-]?token|refresh[_-]?token|app[_-]?secret|client[_-]?secret)\s*[:=]\s*\S+"
)

# OpenAI 风格 API Key: sk-xxx
_SK_PATTERN = re.compile(r"sk-[a-zA-Z0-9]{20,}")

# 阿里云 AccessKey ID: LTAI 开头
_ALIYUN_AK_PATTERN = re.compile(r"LTAI[a-zA-Z0-9]{16,20}")

# AWS Access Key ID: AKIA 开头 20 位
_AWS_AK_PATTERN = re.compile(r"AKIA[A-Z0-9]{16}")

# 腾讯云 SecretId: AKID 开头
_TENCENT_AK_PATTERN = re.compile(r"AKID[a-zA-Z0-9]{32,40}")

# Bearer Token
_BEARER_PATTERN = re.compile(r"Bearer\s+[a-zA-Z0-9\-_\.]+")

# JWT token (三段式 eyJxxx.eyJxxx.xxx)
_JWT_PATTERN = re.compile(
    r"eyJ[a-zA-Z0-9_\-]+\.eyJ[a-zA-Z0-9_\-]+\.[a-zA-Z0-9_\-]+"
)

# 私钥 PEM 块
_PRIVATE_KEY_PATTERN = re.compile(
    r"-----BEGIN\s+(?:RSA|EC|DSA|OPENSSH|PGP)?\s*PRIVATE\s+KEY-----"
    r"[\s\S]*?"
    r"-----END\s+(?:RSA|EC|DSA|OPENSSH|PGP)?\s*PRIVATE\s+KEY-----"
)

# IPv4 地址（严格校验每段 0-255，排除版本号 1.2.3.4.5 中的片段）
# 前后负向断言避免数字串或点号相邻（版本号上下文）
_IP_PATTERN = re.compile(
    r"(?<![\d.])(?:25[0-5]|2[0-4]\d|1?\d?\d)"
    r"(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}(?![\d.])"
)

# 银行卡号：16-19 位连续数字（排除前后有更多数字的情况）
# 注意：身份证已先匹配，不会冲突
_BANK_CARD_PATTERN = re.compile(r"(?<!\d)\d{16,19}(?!\d)")


REDACT_RULES = [
    ("id_number", _ID_PATTERN, _mask_id_number,
     "身份证号（18位新格式/15位老格式，严格校验地区码+生日）"),
    ("phone", _PHONE_PATTERN, _mask_phone,
     "中国大陆手机号（11位 1[3-9]xxxxxxxxx）"),
    ("email", _EMAIL_PATTERN, _mask_email,
     "电子邮箱"),
    ("credential", _CREDENTIAL_PATTERN, _mask_credential,
     "通用凭据（password/api_key/secret=xxx 形式）"),
    ("api_key_sk", _SK_PATTERN, _mask_api_key,
     "OpenAI 风格 API Key (sk-xxx)"),
    ("aliyun_ak", _ALIYUN_AK_PATTERN, _mask_api_key,
     "阿里云 AccessKey ID (LTAI 开头)"),
    ("aws_ak", _AWS_AK_PATTERN, _mask_api_key,
     "AWS Access Key ID (AKIA 开头)"),
    ("tencent_ak", _TENCENT_AK_PATTERN, _mask_api_key,
     "腾讯云 SecretId (AKID 开头)"),
    ("bearer_token", _BEARER_PATTERN, _mask_bearer,
     "Bearer Token"),
    ("jwt", _JWT_PATTERN, _mask_jwt,
     "JWT Token (三段式)"),
    ("private_key", _PRIVATE_KEY_PATTERN, _mask_private_key,
     "PEM 格式私钥块"),
    ("ip_address", _IP_PATTERN, _mask_ip,
     "IPv4 地址（排除版本号格式）"),
    ("bank_card", _BANK_CARD_PATTERN, _mask_bank_card,
     "银行卡号（16-19位连续数字）"),
]


def redact(content: str, rules_to_apply: list = None) -> tuple:
    """对内容进行敏感数据脱敏。

    Args:
        content: 原始内容
        rules_to_apply: 指定应用的规则名列表，None 表示应用全部

    Returns:
        (redacted_content, stats) 其中 stats = {
            "total_redactions": int,
            "by_rule": {rule_name: count, ...},
            "redacted": bool,
        }
    """
    if not content:
        return content, {"total_redactions": 0, "by_rule": {}, "redacted": False}

    stats = {"total_redactions": 0, "by_rule": {}}
    result = content

    for name, pattern, mask_func, _desc in REDACT_RULES:
        if rules_to_apply is not None and name not in rules_to_apply:
            continue
        try:
            def _replacer(m, fn=mask_func, rn=name):
                original = m.group(0)
                replaced = fn(m)
                # 仅当实际发生改写时才计数（如 IP 规则在版本号上下文会返回原串）
                if replaced != original:
                    stats["by_rule"][rn] = stats["by_rule"].get(rn, 0) + 1
                    stats["total_redactions"] += 1
                return replaced
            result = pattern.sub(_replacer, result)
        except re.error as e:
            logger.error("Redactor rule %s pattern error: %s", name, e)

    stats["redacted"] = stats["total_redactions"] > 0
    return result, stats


def list_rules() -> list:
    """列出所有可用脱敏规则。"""
    return [
        {"name": name, "description": desc}
        for name, _pat, _fn, desc in REDACT_RULES
    ]

"""PII 脱敏共享模块。

统一 rag/redactor.py（RAG 入库脱敏）与 security/output_guardrail.py（输出脱敏）
两条链路的掩码规则，确保 prompt 输入与 RAG 入库使用一致的脱敏逻辑。

所有函数均为 re.sub 替换函数签名：接收 re.Match，返回脱敏后的字符串。
"""
import hashlib
import re


def mask_phone(m: re.Match) -> str:
    """手机号脱敏：保留前 3 位 + 后 4 位，中间 4 位用 * 替换。"""
    s = m.group(0)
    return s[:3] + "*" * 4 + s[-4:]


def mask_email(m: re.Match) -> str:
    """邮箱脱敏：用户名仅保留首字符，@域名 保留。"""
    addr = m.group(0)
    if "@" not in addr:
        return addr
    user, _, domain = addr.partition("@")
    if not user:
        return addr
    return user[0] + "***@" + domain


def mask_id_number(m: re.Match) -> str:
    """身份证脱敏：18 位保留前 6 位地区码 + 后 4 位，15 位保留前 6 + 后 3。"""
    s = m.group(0)
    if len(s) == 18:
        return s[:6] + "*" * 8 + s[-4:]
    if len(s) == 15:
        return s[:6] + "*" * 6 + s[-3:]
    return s[:2] + "*" * (len(s) - 4) + s[-2:]


def mask_bank_card(m: re.Match) -> str:
    """银行卡号脱敏：保留前 4 位 + 后 4 位，中间用 * 替换。"""
    s = m.group(0)
    if len(s) <= 8:
        return s
    return s[:4] + "*" * (len(s) - 8) + s[-4:]


def mask_ip(m: re.Match) -> str:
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


# ── 额外脱敏策略：mask_tail / hash ──────────────────────────────
# README 输出护栏声称支持 mask / hash / mask_tail 三种策略，原实现仅 mask。
# 以下补充另外两种，并通过 get_pii_masker() 统一按 (类型, 策略) 选择脱敏函数。

def _sha256_short(s: str, length: int = 12) -> str:
    """返回不可逆 sha256 摘要的前 length 位（小写十六进制）。"""
    return hashlib.sha256(s.encode("utf-8")).hexdigest()[:length]


def mask_tail(m: re.Match) -> str:
    """掩尾脱敏：保留后 4 位，其余用 * 替换（长度 <=4 时全部掩码）。

    与 mask_* 系列按类型定制的保留规则不同，mask_tail 对所有 PII 类型
    采用统一的"保留末尾 4 字符"语义，便于审计时仍能定位部分信息。
    """
    s = m.group(0)
    if len(s) <= 4:
        return "*" * len(s)
    return "*" * (len(s) - 4) + s[-4:]


def hash_redact(m: re.Match) -> str:
    """哈希脱敏：以不可逆 sha256 摘要替代原文，彻底消除可逆还原风险。"""
    s = m.group(0)
    return f"[sha256:{_sha256_short(s)}]"


# 策略注册表：每种 PII 类型在 mask / hash / mask_tail 三种策略下的脱敏函数。
_PII_MASKERS: dict[str, dict[str, callable]] = {
    "phone": {"mask": mask_phone, "hash": hash_redact, "mask_tail": mask_tail},
    "email": {"mask": mask_email, "hash": hash_redact, "mask_tail": mask_tail},
    "id_number": {"mask": mask_id_number, "hash": hash_redact, "mask_tail": mask_tail},
    "bank_card": {"mask": mask_bank_card, "hash": hash_redact, "mask_tail": mask_tail},
    "ip": {"mask": mask_ip, "hash": hash_redact, "mask_tail": mask_tail},
}

VALID_STRATEGIES = ("mask", "hash", "mask_tail")


def get_pii_masker(pii_type: str, strategy: str = "mask") -> callable:
    """返回指定 PII 类型与脱敏策略对应的脱敏函数。

    Args:
        pii_type: 与 _PII_PATTERNS 中注册的 type 一致（phone/email/id_number/bank_card/ip）
        strategy: "mask"（默认，掩码）/ "hash"（不可逆哈希）/ "mask_tail"（保留后 4 位）

    Returns:
        callable(re.Match) -> str
    """
    if strategy not in VALID_STRATEGIES:
        strategy = "mask"
    return _PII_MASKERS.get(pii_type, {}).get(strategy, hash_redact)

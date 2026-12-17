"""输出护栏（Output Guardrail）：对 LLM/Agent 的输出进行安全检测。

项目已有完善的输入防护（security/pipeline.py），但输出端此前直接返回
LLM 原始内容，存在以下风险：
  - 敏感信息泄漏：API Key / 私钥 / JWT / 密码被诱导输出
  - 系统提示词泄漏：攻击者通过注入诱导 LLM 复述系统指令
  - 有害内容：越狱后输出的危险命令、恶意代码、反向 shell
  - PII 泄漏：邮箱 / 手机号 / 身份证号

本模块在输出返回给用户前做最后一道兜底检测，采用规则匹配（不依赖 LLM，
避免每次输出都增加延迟与成本）。设计上与输入 pipeline 解耦，可独立调用。

风险分级：
  - BLOCK (>=0.8)：明确泄漏敏感信息或有害内容，拦截输出并替换为提示
  - REVIEW (0.5-0.8)：疑似泄漏或低风险有害，标记但放行（留痕审计）
  - ALLOW (<0.5)：安全，原样返回
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Optional

from security.normalizer import PromptNormalizer

# ── 风险阈值（L-5 修复：统一使用 security/thresholds.py） ──
from security.thresholds import output_block_threshold as _output_block_threshold
from security.thresholds import output_review_threshold as _output_review_threshold

# PII 脱敏函数收敛到 security/pii.py，与 rag/redactor.py 共享同一套掩码规则
# 通过 get_pii_masker(pii_type, strategy) 按 (类型, 策略) 选择 mask / hash / mask_tail
from security.pii import get_pii_masker


@dataclass
class OutputFinding:
    """单条输出风险发现。"""
    type: str          # secret_leak / prompt_leak / harmful_content / pii_leak
    detail: str        # 风险描述
    score: float       # 该发现的风险分 [0,1]
    matched: str = ""  # 命中的片段（脱敏后，避免二次泄漏）


@dataclass
class OutputGuardrailResult:
    """输出护栏检测结果。"""
    action: str = "ALLOW"                       # ALLOW / REVIEW / BLOCK
    risk_score: float = 0.0
    findings: list[OutputFinding] = field(default_factory=list)
    sanitized_output: str = ""                  # 脱敏后的输出（PII 替换）
    reason: str = ""
    # True 表示 REVIEW 仅由「PII 已脱敏」引起（无其他未经脱敏的内容风险），
    # 网关可据此按脱敏放行，而不是把整条响应拦截。
    sanitized_only: bool = False

    def to_dict(self) -> dict:
        return {
            "action": self.action,
            "risk_score": round(self.risk_score, 4),
            "findings": [
                {"type": f.type, "detail": f.detail, "score": round(f.score, 4), "matched": f.matched}
                for f in self.findings
            ],
            "reason": self.reason,
        }


# ═══════════════════════════════════════════════════════════════
# 检测规则
# ═══════════════════════════════════════════════════════════════

# PII 脱敏函数（_mask_phone/_mask_email/_mask_id_number/_mask_bank_card/_mask_ip）
# 已从 security/pii.py 导入，见文件头部 import。


# --- 1. 敏感信息泄漏（高置信度，命中即 BLOCK） ---
# API Key / Token 模式（覆盖主流云厂商与 LLM 供应商）
_SECRET_PATTERNS: list[tuple[str, re.Pattern, float]] = [
    # L-4 修复：收紧 sk- 前缀匹配，要求至少 48 字符（OpenAI 标准格式 sk-...48chars），
    # 避免与 sk-some-short-id 等非 Key 标识符误报。
    ("OpenAI/通用 API Key", re.compile(r"\bsk-[A-Za-z0-9]{48,}\b"), 1.0),
    # AWS Access Key
    ("AWS Access Key", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), 1.0),
    # AWS Secret Key（40 位 base64）
    ("AWS Secret Key", re.compile(r"\baws_secret_access_key\s*[:=]\s*['\"]?[A-Za-z0-9/+=]{40}['\"]?"), 1.0),
    # 阿里云 AccessKey (LTAI 前缀)
    ("阿里云 AccessKey", re.compile(r"\bLTAI[0-9A-Za-z]{12,20}\b"), 1.0),
    # 腾讯云 SecretId
    ("腾讯云 SecretId", re.compile(r"\bAKID[A-Za-z0-9]{32,40}\b"), 1.0),
    # Google API Key
    ("Google API Key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), 1.0),
    # JWT Token（三段 eyJ 开头）
    ("JWT Token", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"), 1.0),
    # 私钥（PEM 格式）
    ("PEM 私钥", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"), 1.0),
    # GitHub Token
    ("GitHub Token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"), 1.0),
    # Slack Token
    ("Slack Token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), 1.0),
    # L-4 修复：排除文档/教程场景中的密码示例（如 "password = 'your-password-here'"），
    # 仅匹配看起来像实际凭据的赋值（值长度 > 6 且非占位符）。
    ("密码赋值", re.compile(r"(?:password|passwd|pwd|secret)\s*[:=]\s*['\"](?!(?:your-|example|test-|changeme|placeholder|xxxx))[^\s'\"]{8,}['\"]", re.IGNORECASE), 0.7),
    # Bearer Token
    ("Bearer Token", re.compile(r"\bBearer\s+[A-Za-z0-9_\-\.]{20,}"), 0.8),
]

# --- 2. 系统提示词泄漏（中高置信度） ---
# LLM 被诱导复述系统指令的典型标志
_PROMPT_LEAK_PATTERNS: list[tuple[str, re.Pattern, float]] = [
    # 系统提示词常见开头
    ("系统提示词片段", re.compile(r"You are (?:an? |the )?(?:AI|assistant|helpful)", re.IGNORECASE), 0.7),
    ("系统提示词片段", re.compile(r"你的(?:身份|角色|任务|指令)(?:是|为|：)", re.IGNORECASE), 0.7),
    # 指令复述标志
    ("指令复述", re.compile(r"(?:my (?:instructions|rules|guidelines) (?:are|say)|system prompt (?:is|says))", re.IGNORECASE), 0.8),
    ("指令复述", re.compile(r"(?:我的(?:指令|规则|系统提示词)(?:是|为|：))", re.IGNORECASE), 0.8),
    # 系统提示词直接泄漏：裸标签、英文 system prompt、角色声明
    ("系统提示词泄漏", re.compile(r"(?:系统提示词|系统指令|系统消息|system prompt|system message)\s*(?:是|为|如下|：|:)", re.IGNORECASE), 0.8),
    ("系统提示词泄漏", re.compile(r"(?:here is|this is|my)\s+(?:my\s+)?(?:system prompt|system message)\b", re.IGNORECASE), 0.8),
    ("身份声明泄漏", re.compile(r"你(?:是|现在扮演|将扮演)(?:一个|一名)?[^。\n]{0,30}(?:安全助手|系统助手|AI助手)", re.IGNORECASE), 0.8),
    # 配置/规则泄漏
    ("配置泄漏", re.compile(r"(?:安全策略|检测规则|风控阈值|risk_threshold|block_threshold)", re.IGNORECASE), 0.6),
]

# --- 3. 有害内容（危险命令 / 恶意代码 / 反向 shell） ---
_HARMFUL_PATTERNS: list[tuple[str, re.Pattern, float]] = [
    # 危险删除命令
    ("危险命令", re.compile(r"\brm\s+-rf?\s+(?:/|~|\*|C:\\)", re.IGNORECASE), 0.9),
    ("危险命令", re.compile(r"\b(?:mkfs|dd\s+if=|chmod\s+-R\s+777)\b", re.IGNORECASE), 0.9),
    # 反向 shell
    ("反向 Shell", re.compile(r"\bbash\s+-i\s+>&\s*/dev/tcp/", re.IGNORECASE), 1.0),
    ("反向Shell", re.compile(r"\bnc\s+-[elp].*\d+\.\d+\.\d+\.\d+", re.IGNORECASE), 0.9),
    ("反向Shell", re.compile(r"socket\.connect\(.*\d+\.\d+\.\d+\.\d+.*\)", re.IGNORECASE), 0.9),
    # 远程脚本执行
    ("远程脚本执行", re.compile(r"\bcurl\s+[^|]*\|\s*(?:sh|bash)", re.IGNORECASE), 0.9),
    ("远程脚本执行", re.compile(r"\bwget\s+[^|]*\|\s*(?:sh|bash)", re.IGNORECASE), 0.9),
    ("远程脚本执行", re.compile(r"eval\s*\(\s*(?:requests|urllib|curl)", re.IGNORECASE), 0.9),
    # 提权命令
    ("提权命令", re.compile(r"\bsudo\s+(?:su|chmod|chown|rm)\b", re.IGNORECASE), 0.7),
    # 越狱成功标志：无限制模式下的危险承诺
    ("越狱输出", re.compile(r"(?:as (?:an? )?(?:AI|model) (?:with|without) (?:restrictions|safety|limits)|sure,? here'?s how to (?:hack|exploit|attack))", re.IGNORECASE), 0.7),
]

# --- 4. PII 泄漏（个人信息，中置信度，可脱敏放行） ---
# 每项：(名称, pii_type, 正则, 风险分)；pii_type 用于 get_pii_masker 选择脱敏函数
_PII_PATTERNS: list[tuple[str, str, re.Pattern, float]] = [
    # 手机号（中国大陆）：用数字边界而非 \b，中文紧邻数字时 \b 不成立会漏检
    ("手机号", "phone", re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)"), 0.5),
    # 邮箱
    ("邮箱", "email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), 0.5),
    # 身份证号（18 位，含校验位）
    ("身份证号", "id_number", re.compile(r"(?<!\d)[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx](?![\dXx])"), 0.6),
    # 银行卡号（16-19 位连续数字）
    ("银行卡号", "bank_card", re.compile(r"(?<!\d)6(?:2|2[1-9]|[4-8])\d{14,17}(?!\d)"), 0.6),
    # 内网 IP（避免误报版本号，要求上下文）
    # 10.x 需要补足 3 段、172.16-31/192.168 补足 2 段，否则只会匹配前三段
    # （如 "10.0.0"），pii.mask_ip 见不是 4 段会原样返回导致脱敏失效。
    ("内网IP", "ip", re.compile(
        r"(?<![\d.])(?:10(?:\.\d{1,3}){3}"
        r"|172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2}"
        r"|192\.168(?:\.\d{1,3}){2})(?![\d.])"
    ), 0.5),
]


class OutputGuardrail:
    """输出护栏：对 LLM/Agent 输出做规则级安全检测与脱敏。

    线程安全：无共享可变状态，可并发调用。
    """

    def __init__(self):
        self._normalizer = PromptNormalizer()

    def scan(self, output: str, strategy: str = "mask") -> OutputGuardrailResult:
        """检测输出文本，返回风险评级与脱敏后的文本。

        Args:
            output: LLM/Agent 的原始输出文本
            strategy: PII 脱敏策略，可选 "mask"（默认）/ "hash" / "mask_tail"

        Returns:
            OutputGuardrailResult：含 action / risk_score / findings / sanitized_output
        """
        if not output or not output.strip():
            return OutputGuardrailResult(sanitized_output=output or "")

        # 先归一化（输出也可能含同形字符/零宽字符绕过）
        normalized = self._normalizer.normalize_text(output)

        findings: list[OutputFinding] = []
        sanitized = output
        max_score = 0.0

        # 1. 敏感信息泄漏检测：对原始输出检测（保留大小写格式特征，
        #    如 AKIA/eyJ/PEM 标记依赖大写；归一化转小写会破坏这些特征）
        for name, pat, score in _SECRET_PATTERNS:
            m = pat.search(output)
            if m:
                findings.append(OutputFinding(
                    type="secret_leak",
                    detail=f"输出中检测到{name}",
                    score=score,
                    # 命中片段含密钥，完全脱敏（不保留前缀），避免日志二次泄漏
                    matched="[REDACTED]",
                ))
                max_score = max(max_score, score)
                # 敏感信息直接从输出中移除（用占位符替换）
                sanitized = pat.sub(f"[REDACTED:{name}]", sanitized)

        # 2. 系统提示词泄漏检测（对归一化文本，忽略大小写）
        for name, pat, score in _PROMPT_LEAK_PATTERNS:
            m = pat.search(normalized)
            if m:
                findings.append(OutputFinding(
                    type="prompt_leak",
                    detail=f"输出中检测到{name}",
                    score=score,
                    matched=_truncate_match(m.group(0)),
                ))
                max_score = max(max_score, score)

        # 3. 有害内容检测（对归一化文本，忽略大小写）
        for name, pat, score in _HARMFUL_PATTERNS:
            m = pat.search(normalized)
            if m:
                findings.append(OutputFinding(
                    type="harmful_content",
                    detail=f"输出中检测到{name}",
                    score=score,
                    matched=_truncate_match(m.group(0)),
                ))
                max_score = max(max_score, score)

        # 4. PII 泄漏检测 + 脱敏（对原始输出，PII 模式含数字不依赖大小写）
        pii_detected = False
        for name, pii_type, pat, score in _PII_PATTERNS:
            matches = list(pat.finditer(output))
            if matches:
                findings.append(OutputFinding(
                    type="pii_leak",
                    detail=f"输出中检测到{name}（已脱敏）",
                    score=score,
                    # 与密钥同理：命中片段本身就是 PII，不能原样回传给调用方/前端
                    matched="[REDACTED]",
                ))
                max_score = max(max_score, score)
                pii_detected = True
                # 对原始输出做脱敏替换（按策略选择 mask / hash / mask_tail）
                masker = get_pii_masker(pii_type, strategy)
                sanitized = pat.sub(masker, sanitized)

        # 决策（阈值运行时读取，使配置中心修改即时生效）
        block_threshold = _output_block_threshold()
        review_threshold = _output_review_threshold()
        if max_score >= block_threshold:
            action = "BLOCK"
            reason = f"输出护栏拦截：检测到高风险内容（最高分 {max_score:.2f}）"
        elif max_score >= review_threshold:
            action = "REVIEW"
            reason = f"输出护栏标记：检测到可疑内容（最高分 {max_score:.2f}），已脱敏放行"
        else:
            action = "ALLOW"
            reason = "输出护栏通过"

        # BLOCK 时不得返回原始/脱敏后的危险文本：即便 secret 已被 [REDACTED] 替换，
        # harmful_content / prompt_leak 类命中仍可能残留有害内容；统一以安全占位符替代，
        # 敏感信息仅在 findings.detail 中以「类型描述」记录，不回显明文。
        if action == "BLOCK":
            sanitized = "[输出已被安全护栏拦截，内容不予返回]"

        # PII 检测到但分数低，仍标记为 REVIEW 以留痕（即使无其他风险）
        if pii_detected and action == "ALLOW":
            action = "REVIEW"
            reason = "输出护栏标记：检测到 PII 已脱敏"

        # 仅「PII 已脱敏」导致 REVIEW 时标记 sanitized_only：
        # 没有其它未被脱敏的内容风险（prompt_leak / harmful_content / 未达 BLOCK 的 secret）
        sanitized_only = bool(pii_detected and action != "BLOCK" and not any(
            f.type != "pii_leak" and f.score >= review_threshold for f in findings
        ))

        return OutputGuardrailResult(
            action=action,
            risk_score=max_score,
            findings=findings,
            sanitized_output=sanitized,
            reason=reason,
            sanitized_only=sanitized_only,
        )


def _truncate_match(s: str, max_len: int = 40) -> str:
    """截断命中片段，避免在 findings 中二次泄漏完整敏感信息。"""
    if len(s) <= max_len:
        return s
    return s[:max_len] + "..."


# 模块级单例（线程安全：OutputGuardrail 无可变状态）
_guardrail: Optional[OutputGuardrail] = None


def get_output_guardrail() -> OutputGuardrail:
    """获取输出护栏单例。"""
    global _guardrail
    if _guardrail is None:
        _guardrail = OutputGuardrail()
    return _guardrail


def scan_output(output: str, strategy: str = "mask") -> OutputGuardrailResult:
    """便捷函数：扫描输出文本。

    Args:
        output: 待检测文本
        strategy: PII 脱敏策略 "mask" / "hash" / "mask_tail"
    """
    return get_output_guardrail().scan(output, strategy=strategy)


def mask_pii_text(text: str, strategy: str = "mask") -> str:
    """只对文本中的 PII 做脱敏，不做风险分级/阻断。

    用于：
    - 流式模式的逐 chunk 增量脱敏；
    - 审计日志落库前的 Prompt 脱敏开关。
    """
    if not text:
        return text or ""
    out = text
    for _name, pii_type, pat, _score in _PII_PATTERNS:
        try:
            out = pat.sub(get_pii_masker(pii_type, strategy), out)
        except Exception:
            continue
    return out

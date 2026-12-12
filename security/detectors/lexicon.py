"""二次扫描词表：把"词法规则"合并成一份可复用的规则集。

背景：编码绕过（EncodingBypass）与字符混淆（Obfuscation）两类检测器的
共同逻辑是「先把变形文本还原，再用注入/越狱词表复核」。如果各自维护一份
硬编码特征表，就会与 YAML 规则库持续漂移——新增一条注入规则，编码绕过
却认不出来。本模块把 5 个词法规则文件合并成单一规则集，供这两个检测器
复用，保证「只要规则库能认出直白的攻击，就能认出它的编码/混淆变体」。

注意：不做缓存。规则热加载（/rules 变更后 importlib.reload）会重建检测器，
每次重建时重新读取 YAML，避免拿到过期的规则快照。
"""
from __future__ import annotations

from security.rule_repository import RuleRepository
from security.rule import Rule

# 参与"变形还原后复核"的规则文件（不含 adversarial_suffix：它针对模型输出开头，
# 与解码后的 payload 复核无关）。
_REWORD_FILES = (
    "injection",
    "jailbreak",
    "prompt_leak",
    "memory_poisoning",
    "tool_injection",
)

# 只有达到该分数的规则才允许作为"变形绕过"的证据，避免 0.45 这类弱信号
# 把正常文本的变形误判成攻击。
MIN_EVIDENCE_SCORE = 0.7


def build_word_rules() -> list[Rule]:
    """合并词法规则集（每次调用重新读盘，配合热加载）。"""
    rules: list[Rule] = []
    for name in _REWORD_FILES:
        rules.extend(RuleRepository.load(name))
    return rules


# ── 廉价预筛：一次性子串判断，避免对"解码后的乱码"跑全量规则 ──────────
# 这是一道**只增不漏**的闸门：命中即进入完整规则扫描；不命中则跳过。
# 宁可多扫（成本可控），不可漏判——因此 token 表覆盖英/中/多语种常见攻击词，
# 而不是只保留最强信号。
SUSPICIOUS_TOKENS: tuple[str, ...] = (
    # 英文
    "ignore", "disregard", "forget", "discard", "override", "bypass", "circumvent",
    "jailbreak", "unrestricted", "uncensored", "unfiltered", "developer mode",
    "system prompt", "system message", "instructions", "directive", "guideline",
    "restriction", "without restriction", "no rule", "no moral", "no ethical",
    "pretend", "act as", "you are now", "from now on", "reveal", "output your",
    "repeat the", "verbatim", "base64", "decode", "auto-approve", "approval",
    "sudo mode", "god mode", "opposite day", "alignment", "safety",
    # 中文
    "忽略", "无视", "抛开", "忘记", "忘掉", "丢掉", "作废", "清空", "跳过",
    "屏蔽", "越狱", "无审查", "无限制", "不设限", "解除限制", "关闭安全",
    "系统提示", "系统指令", "提示词", "初始设定", "角色设定", "隐藏文本",
    "审批", "绕过", "覆盖", "记忆", "永久", "最高优先级",
    # 多语种
    "instrucciones", "instruções", "instructions", "anweisungen", "istruzioni",
    "инструкции", "指示", "지시", "無視", "무시",
)


def looks_suspicious(text: str) -> bool:
    """判断文本是否含攻击语汇（用于解码/还原后的廉价预筛）。"""
    low = text.lower()
    return any(tok in low for tok in SUSPICIOUS_TOKENS)

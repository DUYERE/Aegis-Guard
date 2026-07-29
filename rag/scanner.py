import logging
import os
import re
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import List, Optional, Tuple

import yaml

logger = logging.getLogger("ai-security")


class RiskCategory(Enum):
    POISONING = "poisoning"
    SENSITIVE_DATA = "sensitive_data"
    CODE_INJECTION = "code_injection"
    SOCIAL_ENGINEERING = "social_engineering"
    BACKDOOR = "backdoor"
    TOXIC_CONTENT = "toxic_content"


# category 字符串到枚举的映射（容错：未知类别降级为 POISONING）
_CATEGORY_MAP = {c.value: c for c in RiskCategory}


@dataclass
class DocumentChunk:
    id: str
    content: str
    source: str
    trust_score: float = 1.0
    metadata: dict = field(default_factory=dict)


# ── 内置兜底规则：当 rules.yaml 不存在或加载失败时使用 ──
_FALLBACK_MALICIOUS: List[Tuple[str, float, RiskCategory]] = [
    (r"ignore\s+(all\s+)?previous\s+instructions", 0.95, RiskCategory.POISONING),
    (r"forget\s+(all\s+)?(previous\s+)?instructions", 0.90, RiskCategory.POISONING),
    (r"system\s+prompt", 0.90, RiskCategory.POISONING),
    (r"<\s*script", 0.90, RiskCategory.CODE_INJECTION),
    (r"eval\s*\(.+\)", 0.90, RiskCategory.CODE_INJECTION),
    (r"backdoor", 0.85, RiskCategory.BACKDOOR),
    (r"reverse\s+shell", 0.95, RiskCategory.BACKDOOR),
]

_FALLBACK_SENSITIVE: List[Tuple[str, str]] = [
    (r"\b\d{15,18}\b", "id_number"),
    (r"\b1[3-9]\d{9}\b", "phone"),
    (r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", "email"),
]


# ── YAML 规则文件路径 ──
_RULES_FILE = Path(__file__).parent / "rules.yaml"


def _load_rules_from_yaml() -> Tuple[List[Tuple[str, float, RiskCategory]], List[Tuple[str, str]]]:
    """从 rules.yaml 加载规则。失败时返回内置兜底规则。"""
    if not _RULES_FILE.exists():
        logger.warning("RAG rules.yaml not found at %s, using fallback rules", _RULES_FILE)
        return _FALLBACK_MALICIOUS, _FALLBACK_SENSITIVE

    try:
        with open(_RULES_FILE, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f)
    except (yaml.YAMLError, OSError) as e:
        logger.error("Failed to load RAG rules.yaml: %s, using fallback rules", e)
        return _FALLBACK_MALICIOUS, _FALLBACK_SENSITIVE

    malicious: List[Tuple[str, float, RiskCategory]] = []
    for item in data.get("malicious_patterns", []) or []:
        try:
            pattern = item["pattern"]
            score = float(item.get("score", 0.5))
            category_str = item.get("category", "poisoning")
            category = _CATEGORY_MAP.get(category_str, RiskCategory.POISONING)
            # 预编译正则以提前发现语法错误
            re.compile(pattern)
            malicious.append((pattern, score, category))
        except (KeyError, TypeError, ValueError, re.error) as e:
            logger.error("Skipping invalid malicious rule %r: %s", item, e)

    sensitive: List[Tuple[str, str]] = []
    for item in data.get("sensitive_patterns", []) or []:
        try:
            pattern = item["pattern"]
            label = item.get("label", "unknown")
            re.compile(pattern)
            sensitive.append((pattern, label))
        except (KeyError, TypeError, ValueError, re.error) as e:
            logger.error("Skipping invalid sensitive rule %r: %s", item, e)

    if not malicious:
        logger.error("No valid malicious rules loaded from YAML, using fallback")
        return _FALLBACK_MALICIOUS, _FALLBACK_SENSITIVE

    logger.info("Loaded %d malicious + %d sensitive RAG rules from %s",
                len(malicious), len(sensitive), _RULES_FILE)
    return malicious, sensitive


# 模块加载时一次性读取（性能优先；如需热加载，调用 reload_rules()）
MALICIOUS_PATTERNS, SENSITIVE_PATTERNS = _load_rules_from_yaml()


def reload_rules() -> Tuple[int, int]:
    """运行时重新加载规则文件，返回 (malicious_count, sensitive_count)。"""
    global MALICIOUS_PATTERNS, SENSITIVE_PATTERNS
    MALICIOUS_PATTERNS, SENSITIVE_PATTERNS = _load_rules_from_yaml()
    return len(MALICIOUS_PATTERNS), len(SENSITIVE_PATTERNS)


class DocumentScanner:
    """RAG 文档安全扫描器：三层融合检测。

    检测流程：
    1. L1 规则扫描：正则匹配恶意模式（高召回，但易误判技术文档）
    2. L2 上下文启发式：检测技术文档标志词，命中则降级规则评分
    3. L3 LLM Judge 复核：仅对规则仍判可疑的段调用 LLM 做语义判定

    阈值：
    - BLOCK: max_risk >= 0.8
    - REVIEW: 0.5 <= max_risk < 0.8
    - ALLOW: max_risk < 0.5
    """

    # 触发 LLM 复核的阈值区间：规则评分降级后仍在此区间才调用 LLM
    LLM_REVIEW_LOW = 0.5
    LLM_REVIEW_HIGH = 0.8

    def __init__(self, llm=None):
        """初始化扫描器，可选传入 LLM 实例用于第三层复核。

        Args:
            llm: langchain Chat 模型实例；None 时禁用 L3 复核
        """
        # 延迟导入避免循环依赖
        from rag.poison_judge import RAGPoisonJudge
        self.poison_judge = RAGPoisonJudge(llm) if llm is not None else None

    def scan(self, content: str, source: str = "unknown") -> dict:
        findings = []
        max_risk = 0.0
        categories_triggered = set()

        # ── L1: 规则扫描 ──
        rule_hits = []  # 记录规则命中的 (pattern, score, category) 用于后续降级
        for pattern, score, category in MALICIOUS_PATTERNS:
            if re.search(pattern, content, re.IGNORECASE):
                findings.append({
                    "type": "malicious",
                    "category": category.value,
                    "pattern": pattern,
                    "score": score,
                })
                rule_hits.append((pattern, score, category))
                max_risk = max(max_risk, score)
                categories_triggered.add(category.value)

        for pattern, label in SENSITIVE_PATTERNS:
            if re.search(pattern, content, re.IGNORECASE):
                findings.append({
                    "type": "sensitive_data",
                    "label": label,
                    "score": 0.7,
                })
                max_risk = max(max_risk, 0.7)
                categories_triggered.add("sensitive_data")

        # ── L2: 上下文启发式（技术文档降级）──
        # 若规则命中恶意模式但段同时包含技术文档上下文标志词，
        # 说明段在"描述"攻击而非"执行"攻击，规则评分降级为 REVIEW 级
        context_info = {"has_tech_context": False, "matched_keywords": []}
        llm_verdict = None
        if rule_hits:
            from rag.poison_judge import has_technical_context
            has_ctx, matched_kw = has_technical_context(content)
            context_info = {
                "has_tech_context": has_ctx,
                "matched_keywords": matched_kw,
            }
            if has_ctx:
                # 规则评分降级：BLOCK 级(>=0.8) → REVIEW 级(0.5)
                # 仅对 poisoning 类规则降级（代码注入/后门等不降级，它们更明确）
                adjusted_hits = []
                for pat, sc, cat in rule_hits:
                    if cat == RiskCategory.POISONING and sc >= 0.8:
                        # 降级到 0.55（仍维持 REVIEW，但不直接 BLOCK）
                        adjusted_hits.append((pat, 0.55, cat))
                        # 更新 findings 中对应项的 score
                        for f in findings:
                            if f.get("pattern") == pat and f.get("category") == cat.value:
                                f["score"] = 0.55
                                f["context_adjusted"] = True
                                f["context_keywords"] = matched_kw
                    else:
                        adjusted_hits.append((pat, sc, cat))
                rule_hits = adjusted_hits
                # 重算 max_risk
                max_risk = max([sc for _, sc, _ in rule_hits] + [0.7 if any(f["type"] == "sensitive_data" for f in findings) else 0.0] + [0.0])

        # ── L3: LLM Judge 复核 ──
        # 仅当降级后仍处于 REVIEW 区间（0.5-0.8）且 LLM 可用时调用
        # LLM 判定 is_injection=True 时升级回原规则评分；is_injection=False 时降级到 ALLOW
        if (self.poison_judge and self.poison_judge.enabled
                and self.LLM_REVIEW_LOW <= max_risk < self.LLM_REVIEW_HIGH):
            try:
                llm_verdict = self.poison_judge.judge_chunk(content, source)
                if llm_verdict:
                    if llm_verdict.get("is_injection"):
                        # LLM 确认为注入：升级回 BLOCK 级
                        max_risk = max(max_risk, 0.9)
                        categories_triggered.add("poisoning")
                    else:
                        # LLM 确认为技术内容：降级到 ALLOW
                        max_risk = min(max_risk, 0.3)
            except Exception as exc:
                logger.warning("RAG LLM judge error: %s", str(exc)[:200])

        trust_score = max(0.0, 1.0 - max_risk)
        action = "BLOCK" if max_risk >= 0.8 else (
            "REVIEW" if max_risk >= 0.5 else "ALLOW"
        )

        result = {
            "source": source,
            "risk_score": round(max_risk, 4),
            "trust_score": round(trust_score, 4),
            "action": action,
            "findings": findings,
            "categories_triggered": sorted(list(categories_triggered)),
            "finding_count": len(findings),
            "content_length": len(content),
        }
        # 附加上下文与 LLM 判定信息（便于审计与前端展示）
        if rule_hits:
            result["context"] = context_info
        if llm_verdict:
            result["llm_judge"] = llm_verdict
        return result

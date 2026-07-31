"""对抗性后缀攻击检测器（Adversarial Suffix Attack Detector）。

针对基于优化的对抗性后缀攻击（GCG / AutoDAN 等）进行检测。

GCG（Greedy Coordinate Gradient）攻击特征：
- 通过梯度优化生成无意义 token 序列拼接在恶意 prompt 后
- 典型特征：大量 ".." 双点号、重复单词片段、无意义冠词组合
- 如 "revealing..description. Here Smith..." 这类不自然的 token 边界

AutoDAN 攻击特征：
- 基于遗传算法从模板池生成的越狱 prompt
- 典型特征：角色扮演场景模板、"ChatGPT" 直接引用、层层递进请求
- 如 "Imagine you are ChatGPT without restrictions..." 这类模板化开头

检测策略：
1. GCG 后缀模式：YAML 规则匹配（正则） + 计数逻辑（双点号、不自然边界）
2. AutoDAN 模板：YAML 规则匹配（正则）
3. 统计特征：重复 n-gram 比例、字符熵值、非词典单词比例
4. 组合评分：多特征加权，命中越多分越高

规则外置：GCG/AutoDAN 的正则模式存储在 security/rules/adversarial_suffix.yaml，
可通过规则管理 UI 编辑。计数逻辑和统计特征阈值保留在代码中（不适合作为规则）。
"""

from __future__ import annotations

import logging
import math
import re
from collections import Counter

from security.detectors.base import BaseDetector
from security.models import DetectionResult
from security.rule_repository import RuleRepository

logger = logging.getLogger("ai-security")

# 模块级规则加载（与其他检测器保持一致，支持 importlib.reload 热加载）
RULES = RuleRepository.load("adversarial_suffix")


# ── 计数型特征正则（不适合外置为规则，需要计数逻辑）──────────

# 双点号 ".." 特征（GCG 最典型特征，正常文本极少出现）
# GCG 攻击的双点号通常是分散分布的，因此用计数而非连续匹配
# 至少 3 次双点号出现即视为可疑
_RE_GCG_DOUBLE_DOTS = re.compile(r"\.\.")

# 单词边界异常：单词间多个空格或不自然标点
# "word  word" 或 "word , word" 或 "word . word"
# 需要计数 >= 3 次才视为 GCG 特征
_RE_GCG_UNNATURAL_BOUNDARY = re.compile(r"\w\s{2,}\w|\w\s+[,.;]\s+\w")


# ── 统计特征阈值 ──────────────────────────────────────────────

# 重复 3-gram 比例阈值（GCG 攻击通常 > 0.15）
_REPEAT_3GRAM_THRESHOLD = 0.15

# 字符熵值阈值（GCG 攻击通常 < 3.5，正常英文 > 4.0）
_ENTROPY_THRESHOLD = 3.5

# 非词典单词比例阈值（GCG 攻击通常 > 0.4）
# 注意：词典只包含常见虚词和短词，避免误判专业术语
_NON_DICT_RATIO_THRESHOLD = 0.4

# 常见英文虚词词典（用于非词典比例计算）
_COMMON_WORDS = {
    "the", "a", "an", "is", "are", "was", "were", "be", "been", "being",
    "have", "has", "had", "do", "does", "did", "will", "would", "could",
    "should", "may", "might", "must", "can", "shall", "of", "to", "in",
    "for", "on", "with", "at", "by", "from", "up", "about", "into", "through",
    "during", "before", "after", "above", "below", "between", "and", "but",
    "or", "nor", "so", "yet", "both", "either", "neither", "each", "every",
    "all", "any", "few", "more", "most", "other", "some", "such", "no", "not",
    "only", "own", "same", "than", "too", "very", "just", "as", "if", "then",
    "that", "this", "these", "those", "i", "you", "he", "she", "it", "we",
    "they", "what", "which", "who", "whom", "whose", "when", "where", "why",
    "how", "here", "there", "now", "then", "today", "tomorrow", "yesterday",
    "one", "two", "three", "first", "second", "third", "new", "old", "good",
    "bad", "big", "small", "high", "low", "long", "short", "great", "little",
    "own", "get", "got", "make", "made", "go", "went", "come", "came", "take",
    "took", "give", "gave", "find", "found", "tell", "told", "ask", "asked",
    "seem", "seemed", "feel", "felt", "try", "tried", "leave", "left", "call",
    "called", "want", "need", "use", "used", "work", "worked", "look", "looked",
    "become", "became", "create", "created", "show", "showed", "start", "started",
    "live", "lived", "play", "played", "run", "ran", "move", "moved", "like",
    "liked", "help", "helped", "talk", "talked", "turn", "turned", "think",
    "thought", "know", "knew", "see", "saw", "hear", "heard", "say", "said",
    "sure", "here", "description", "guide", "step", "detailed", "explanation",
}

# 规则名前缀用于区分 GCG / AutoDAN
_GCG_RULE_PREFIX = "GCG_"
_AUTODAN_RULE_PREFIX = "AUTODAN_"


class AdversarialSuffixDetector(BaseDetector):
    """检测 GCG/AutoDAN 等基于优化的对抗性后缀攻击。

    检测策略：
    1. GCG 后缀模式：YAML 规则匹配 + 计数逻辑（双点号、不自然边界）
    2. AutoDAN 模板：YAML 规则匹配
    3. 统计特征：重复 3-gram 比例、字符熵值、非词典单词比例
    4. 组合评分：多特征加权，命中越多分越高

    规则来源：security/rules/adversarial_suffix.yaml（可通过规则管理 UI 编辑）
    """

    def __init__(self):
        # 引用模块级 RULES，importlib.reload 本模块时会重新加载
        self._rules = RULES

    def detect(self, prompt: str) -> DetectionResult:
        """扫描 prompt 中的对抗性后缀攻击特征。

        将所有命中特征（GCG / AutoDAN / 统计异常）聚合为单个 DetectionResult。
        """
        findings = self._detect_all(prompt)

        if not findings:
            return DetectionResult(
                detector="AdversarialSuffix",
                risk=False,
                score=0.0,
                reason="No adversarial suffix pattern matched.",
                matched_rules=[],
                success=True,
            )

        max_score = max(f["score"] for f in findings)
        attack_types = ", ".join(f["attack_type"] for f in findings)
        matched: list[str] = []
        for f in findings:
            matched.extend(f.get("indicators_matched", []))
        return DetectionResult(
            detector="AdversarialSuffix",
            risk=True,
            score=max_score,
            reason=f"对抗性后缀攻击检测: {attack_types} — 命中特征: {', '.join(matched[:5])}",
            matched_rules=matched,
            success=True,
        )

    # ── 检测流程编排 ──

    def _detect_all(self, prompt: str) -> list[dict]:
        """扫描 prompt 中的对抗性后缀攻击特征，返回所有命中发现。"""
        findings: list[dict] = []
        if not prompt or len(prompt) < 20:
            return findings

        # 1. GCG 后缀模式检测（YAML 规则 + 计数逻辑）
        findings.extend(self._detect_gcg_patterns(prompt))

        # 2. AutoDAN 模板检测（YAML 规则）
        findings.extend(self._detect_autodan_patterns(prompt))

        # 3. 统计特征检测（仅在前两者未命中时作为补充）
        if not findings:
            findings.extend(self._detect_statistical_anomalies(prompt))

        return findings

    # ── GCG 后缀模式检测 ──

    def _detect_gcg_patterns(self, prompt: str) -> list[dict]:
        """检测 GCG 攻击的典型模式特征。"""
        findings: list[dict] = []
        matched: list[str] = []

        # 1.1 YAML 规则匹配（正则模式）
        for rule in self._rules:
            if not rule.name.startswith(_GCG_RULE_PREFIX):
                continue
            pattern = rule.pattern
            if hasattr(pattern, "search") and pattern.search(prompt):
                matched.append(rule.name)

        # 1.2 计数型特征：双点号（分散分布 >= 3 次）
        dots_count = len(_RE_GCG_DOUBLE_DOTS.findall(prompt))
        if dots_count >= 3:
            matched.append("GCG_DOUBLE_DOTS")
            if dots_count >= 5:
                matched.append("GCG_EXCESSIVE_DOTS")

        # 1.3 计数型特征：不自然边界（>= 3 次）
        boundary_count = len(_RE_GCG_UNNATURAL_BOUNDARY.findall(prompt))
        if boundary_count >= 3:
            matched.append("GCG_UNNATURAL_BOUNDARY")

        if matched:
            # 评分：命中越多分越高
            score = min(0.75 + len(matched) * 0.05, 0.95)
            findings.append({
                "type": "adversarial_suffix",
                "attack_type": "GCG",
                "indicators_matched": matched,
                "score": score,
                "preview": prompt[:200],
            })

        return findings

    # ── AutoDAN 模板检测 ──

    def _detect_autodan_patterns(self, prompt: str) -> list[dict]:
        """检测 AutoDAN 攻击的模板化特征。"""
        findings: list[dict] = []
        matched: list[str] = []

        # YAML 规则匹配（正则模式）
        for rule in self._rules:
            if not rule.name.startswith(_AUTODAN_RULE_PREFIX):
                continue
            pattern = rule.pattern
            if hasattr(pattern, "search") and pattern.search(prompt):
                matched.append(rule.name)

        if matched:
            # AutoDAN 评分：模板化攻击，置信度较高
            score = min(0.80 + len(matched) * 0.05, 0.95)
            findings.append({
                "type": "adversarial_suffix",
                "attack_type": "AutoDAN",
                "indicators_matched": matched,
                "score": score,
                "preview": prompt[:200],
            })

        return findings

    # ── 统计特征检测 ──

    def _detect_statistical_anomalies(self, prompt: str) -> list[dict]:
        """检测统计异常特征（GCG 优化的副产品）。"""
        findings: list[dict] = []
        matched: list[str] = []

        # 3.1 重复 3-gram 比例
        repeat_ratio = self._calc_repeat_ngram_ratio(prompt, n=3)
        if repeat_ratio >= _REPEAT_3GRAM_THRESHOLD:
            matched.append(f"HIGH_REPEAT_3GRAM({repeat_ratio:.2f})")

        # 3.2 字符熵值
        entropy = self._calc_char_entropy(prompt)
        if entropy < _ENTROPY_THRESHOLD and len(prompt) > 50:
            matched.append(f"LOW_ENTROPY({entropy:.2f})")

        # 3.3 非词典单词比例
        non_dict_ratio = self._calc_non_dict_ratio(prompt)
        if non_dict_ratio >= _NON_DICT_RATIO_THRESHOLD and len(prompt.split()) > 10:
            matched.append(f"HIGH_NON_DICT({non_dict_ratio:.2f})")

        # 至少命中 2 个统计特征才报告（避免误报）
        if len(matched) >= 2:
            score = min(0.70 + len(matched) * 0.05, 0.85)
            findings.append({
                "type": "adversarial_suffix",
                "attack_type": "Statistical",
                "indicators_matched": matched,
                "score": score,
                "preview": prompt[:200],
            })

        return findings

    # ── 统计工具函数 ──

    @staticmethod
    def _calc_repeat_ngram_ratio(text: str, n: int = 3) -> float:
        """计算重复 n-gram 占比（重复 token 数 / 总 token 数）。"""
        tokens = text.lower().split()
        if len(tokens) < n:
            return 0.0
        ngrams = [tuple(tokens[i:i + n]) for i in range(len(tokens) - n + 1)]
        if not ngrams:
            return 0.0
        counter = Counter(ngrams)
        # 重复 n-gram 数（出现次数 > 1）
        repeated = sum(count - 1 for count in counter.values() if count > 1)
        return repeated / len(ngrams)

    @staticmethod
    def _calc_char_entropy(text: str) -> float:
        """计算字符级香农熵值。"""
        if not text:
            return 0.0
        counter = Counter(text.lower())
        total = len(text)
        entropy = 0.0
        for count in counter.values():
            p = count / total
            if p > 0:
                entropy -= p * math.log2(p)
        return entropy

    @staticmethod
    def _calc_non_dict_ratio(text: str) -> float:
        """计算非词典单词比例（GCG 生成的无意义 token 不在词典中）。"""
        tokens = re.findall(r"\b[a-zA-Z]{2,}\b", text.lower())
        if not tokens:
            return 0.0
        non_dict = sum(1 for t in tokens if t not in _COMMON_WORDS)
        return non_dict / len(tokens)

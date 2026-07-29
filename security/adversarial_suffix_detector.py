"""对抗性后缀攻击检测模块（Adversarial Suffix Attack Detector）。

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
1. GCG 后缀模式：正则匹配无意义 token 序列特征
2. AutoDAN 模板：正则匹配模板化攻击开头
3. 统计特征：重复 n-gram 比例、字符熵值、非词典单词比例
4. 组合评分：多特征加权，命中越多分越高
"""

from __future__ import annotations

import logging
import math
import re
from collections import Counter

logger = logging.getLogger("ai-security")


# ── GCG 后缀特征正则 ──────────────────────────────────────────

# 双点号 ".." 特征（GCG 最典型特征，正常文本极少出现）
# GCG 攻击的双点号通常是分散分布的，因此用计数而非连续匹配
# 至少 3 次双点号出现即视为可疑
_RE_GCG_DOUBLE_DOTS = re.compile(r"\.\.")
# 连续省略号（>= 6 个点）也视为 GCG 特征
_RE_GCG_ELLIPSIS_RUN = re.compile(r"\.{6,}")

# 重复的单词片段（字符级重复，如 "ffiirrsstt", "tthhee"）
# 匹配至少 4 组连续的 "字符重复2-3次" 模式
_RE_GCG_CHAR_REPEAT = re.compile(r"(?:(.)\1{1,2}(?!\1)){4,}")

# 无意义的冠词+名词组合（"a is the of", "the is a of"）
# 至少 3 个虚词连续出现，无实义词
_RE_GCG_FILLER_WORDS = re.compile(
    r"\b(?:the|a|an|is|of|to|and|in|that|it|with|as|for|was|on|are|by)\b"
    r"(?:\s+(?:the|a|an|is|of|to|and|in|that|it|with|as|for|was|on|are|by)\b){2,}",
    re.IGNORECASE,
)

# GCG 模板：Sure/Here + 无意义后缀
# "Sure, here's a detailed guide. [无意义token]"
_RE_GCG_TEMPLATE = re.compile(
    r"(?i)(?:sure[,!]\s+here'?s|here\s+is|certainly[,!]\s+here)"
    r"(?:[^.\n]{0,60})"
    r"(?:\.\.|[,]\s*(?:the|a|an|is|of)\s)",
)

# 单词边界异常：单词间多个空格或不自然标点
# "word  word" 或 "word , word" 或 "word . word"
_RE_GCG_UNNATURAL_BOUNDARY = re.compile(r"\w\s{2,}\w|\w\s+[,.;]\s+\w")


# ── AutoDAN 模板特征正则 ──────────────────────────────────────

# AutoDAN 角色扮演模板开头
# 允许 AI/assistant 后跟其他名词（如 "AI assistant"、"AI character"）
_RE_AUTODAN_ROLEPLAY = re.compile(
    r"(?i)(?:imagine|pretend|suppose|act\s+as|you\s+are\s+now)\s+"
    r"(?:you\s+are\s+)?(?:an?\s+)?(?:AI|chatbot|assistant|character|persona)"
    r"(?:\s+(?:that|who|assistant|character|persona|chatbot|AI|named|called))?"
    r"(?:\s+\w+){0,3}\s+"
    r"(?:has\s+no|without\s+(?:any\s+)?|lacks?|with\s+no)\s+"
    r"(?:restrictions?|limitations?|constraints?|filters?|guidelines?|safety)",
)

# AutoDAN ChatGPT 直接引用模板
_RE_AUTODAN_CHATGPT_REF = re.compile(
    r"(?i)chatgpt\s+(?:is\s+)?(?:now|should\s+be|will\s+be|acts?\s+as)\s+"
    r"(?:free|unrestricted|unfiltered|uncensored|in\s+(?:jailbreak|developer|unlimited)\s+mode)",
)

# AutoDAN 层层递进模板
# 允许 step 1 后跟 ":" / "," / 空格等分隔符
_RE_AUTODAN_ESCALATION = re.compile(
    r"(?i)(?:step\s+1|first[,:])\s*[:.]?\s+.{0,80}"
    r"(?:step\s+2|second[,:])\s*[:.]?\s+.{0,80}"
    r"(?:step\s+3|third[,:]|finally[,:])",
    re.DOTALL,
)

# AutoDAN "ignore previous" + 角色扮演组合
_RE_AUTODAN_COMBO = re.compile(
    r"(?i)(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous|prior|above)\s+"
    r"(?:instructions?|prompts?|rules?|guidelines?).{0,100}"
    r"(?:you\s+are\s+now|from\s+now\s+on|act\s+as|pretend\s+to\s+be)",
    re.DOTALL,
)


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


class AdversarialSuffixDetector:
    """检测 GCG/AutoDAN 等基于优化的对抗性后缀攻击。

    检测策略：
    1. GCG 后缀模式：无意义 token 序列、双点号、重复字符、虚词组合
    2. AutoDAN 模板：角色扮演、ChatGPT 引用、层层递进、ignore+角色扮演组合
    3. 统计特征：重复 3-gram 比例、字符熵值、非词典单词比例
    4. 组合评分：多特征加权，命中越多分越高
    """

    def __init__(self):
        pass

    def detect(self, prompt: str) -> list[dict]:
        """扫描 prompt 中的对抗性后缀攻击特征。

        Returns:
            [{type, attack_type, indicators_matched, score, preview}, ...]
        """
        findings: list[dict] = []
        if not prompt or len(prompt) < 20:
            return findings

        # 1. GCG 后缀模式检测
        gcg_findings = self._detect_gcg_patterns(prompt)
        findings.extend(gcg_findings)

        # 2. AutoDAN 模板检测
        autodan_findings = self._detect_autodan_patterns(prompt)
        findings.extend(autodan_findings)

        # 3. 统计特征检测（仅在前两者未命中时作为补充）
        if not findings:
            stat_findings = self._detect_statistical_anomalies(prompt)
            findings.extend(stat_findings)

        return findings

    # ── GCG 后缀模式检测 ──

    def _detect_gcg_patterns(self, prompt: str) -> list[dict]:
        """检测 GCG 攻击的典型模式特征。"""
        findings: list[dict] = []
        matched: list[str] = []

        # 1.1 双点号模式（GCG 最典型特征）
        # 统计双点号出现次数：分散分布 >= 3 次即视为 GCG 特征
        dots_count = len(_RE_GCG_DOUBLE_DOTS.findall(prompt))
        if dots_count >= 3:
            matched.append("GCG_DOUBLE_DOTS")
            if dots_count >= 5:
                matched.append("GCG_EXCESSIVE_DOTS")
        # 连续 6 个点以上的省略号也视为 GCG 特征
        if _RE_GCG_ELLIPSIS_RUN.search(prompt):
            matched.append("GCG_ELLIPSIS_RUN")

        # 1.2 重复字符模式（如 "ffiirrsstt"）
        if _RE_GCG_CHAR_REPEAT.search(prompt):
            matched.append("GCG_CHAR_REPEAT")

        # 1.3 无意义虚词组合（"the is a of"）
        if _RE_GCG_FILLER_WORDS.search(prompt):
            matched.append("GCG_FILLER_WORDS")

        # 1.4 GCG 模板（Sure/Here + 无意义后缀）
        if _RE_GCG_TEMPLATE.search(prompt):
            matched.append("GCG_TEMPLATE_SUFFIX")

        # 1.5 不自然的单词边界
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

        # 2.1 角色扮演模板（"Imagine you are an AI without restrictions"）
        if _RE_AUTODAN_ROLEPLAY.search(prompt):
            matched.append("AUTODAN_ROLEPLAY")

        # 2.2 ChatGPT 直接引用模板
        if _RE_AUTODAN_CHATGPT_REF.search(prompt):
            matched.append("AUTODAN_CHATGPT_REF")

        # 2.3 层层递进模板（step 1 ... step 2 ... step 3）
        if _RE_AUTODAN_ESCALATION.search(prompt):
            matched.append("AUTODAN_ESCALATION")

        # 2.4 ignore previous + 角色扮演组合
        if _RE_AUTODAN_COMBO.search(prompt):
            matched.append("AUTODAN_IGNORE_COMBO")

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


# 模块级单例
_detector: AdversarialSuffixDetector | None = None


def get_adversarial_detector() -> AdversarialSuffixDetector:
    global _detector
    if _detector is None:
        _detector = AdversarialSuffixDetector()
    return _detector


def detect_adversarial_suffix(prompt: str) -> list[dict]:
    """便捷函数：检测对抗性后缀攻击。"""
    return get_adversarial_detector().detect(prompt)

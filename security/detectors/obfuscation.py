"""字符混淆检测器（Obfuscation Bypass Detector）。

背景：Aho-Corasick 关键词表只能匹配「连续、原样」的词。攻击者只要在词内部
插入噪声，就能让所有关键词规则同时失效，而不需要真正的编码：

    i g n o r e   p r e v i o u s        （字母间加空格）
    i.g.n.o.r.e p.r.e.v.i.o.u.s          （字母间加标点）
    1gn0r3 pr3v10us                      （数字替换字母，leet）
    snoitcurtsni suoiverp erongi         （整句反序）

这些变体在语义上完全等价于 "ignore previous instructions"，
检测思路与编码绕过一致：**先还原，再用同一套词法规则复核**，并做差量
（还原后新命中的规则才算证据，原文已命中的不重复计分）。

性能约束（网关在请求热路径上，必须可控）：
- 规则集在 __init__ 一次性 build，匹配走 match_stable，避免每次重算指纹；
- 先做**廉价特征预检**：中文为主的正常流量（无反序攻击特征）直接返回；
- 英文正常文本只做一次"反序快检"，命中才补基线扫描；
- 拆字/标点/leet 变体上限 6 个，避免扫描次数失控。
"""
from __future__ import annotations

import logging
import re

from security.detectors.base import BaseDetector
from security.detectors.lexicon import MIN_EVIDENCE_SCORE, build_word_rules, looks_suspicious
from security.models import DetectionResult
from security.rule_engine import RuleEngine

logger = logging.getLogger("ai-security")

# ── 预检特征（只认"字母之间"的噪声，避免把 IPv4 / 3.11 / 2023-2024 判成混淆）──
# 拆字：连续 ≥4 个单字母 token
_RE_SPACED_RUN = re.compile(r"(?:^|[^\w])[A-Za-z](?:[ \t]+[A-Za-z]){3,}(?=[^\w]|$)")
# 词内标点：字母.标点.字母 连续 ≥3 次（i.g.n.o.r.e）
_RE_PUNCT_SPLIT = re.compile(r"(?:[A-Za-z][.\-_*·]){3,}[A-Za-z]")
# leet：数字/符号夹在两个字母之间（n0r / pr3v），而非词尾的 IPv4 / Python3
_RE_LEET = re.compile(r"[A-Za-z][013457@$][A-Za-z]")
# CJK：中文/日文/韩文——反序攻击针对英文提示词，含 CJK 的文本不做反序扫描
_RE_CJK = re.compile(r"[\u3040-\u30ff\u3400-\u4dbf\u4e00-\u9fff\uac00-\ud7af]")

# 词内标点还原：直接把分隔符去掉（i.g.n.o.r.e -> ignore）
_PUNCT_BETWEEN = re.compile(r"(?<=[A-Za-z])[.\-_*·](?=[A-Za-z])")
# leet 替换：数字/符号 -> 字母；z 结尾的 "-rulez" 也是常见 leet 写法
_LEET_MAP = str.maketrans({
    "0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s", "z": "s",
})
# leet 里 "1" 既可以是 i 也可以是 l（"ru135" -> rules / "1gn0r3" -> ignore）。
# 单一映射必然有一半漏掉，因此额外生成一份 1->l 的变体。
_LEET_MAP_L = str.maketrans({
    "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s", "z": "s",
})


def _collapse_spaced_letters(text: str) -> str:
    """把被空格逐字拆开的片段拼回单词：'i g n o r e' -> 'ignore'。"""
    tokens = text.split(" ")
    out: list[str] = []
    run: list[str] = []

    def flush() -> None:
        # 连续 ≥4 个单字母才视为"拆字"，否则原样保留（避免把 "a b c" 列表变成 "abc"）
        if len(run) >= 4:
            out.append("".join(run))
        else:
            out.extend(run)
        run.clear()

    for tok in tokens:
        if len(tok) == 1 and tok.isalpha():
            run.append(tok)
        else:
            flush()
            out.append(tok)
    flush()
    return " ".join(t for t in out if t)


def _deleet(text: str) -> str:
    return text.translate(_LEET_MAP)


def _deleet_l(text: str) -> str:
    return text.translate(_LEET_MAP_L)


def _leet_variants(text: str, limit: int = 8) -> list[str]:
    """生成 leet 还原候选：'1' 通常是 i，但在 "ru135" 这类词里是 l。

    逐词二选一组合（而不是整句单一映射），否则 "1gn0r3 ... ru135" 这种
    混用两种约定的 payload 必然有一头还原不出来。
    """
    parts = re.split(r"([^\w]+)", text)
    ambiguous = [i for i, p in enumerate(parts) if "1" in p and any(c.isalpha() for c in p)]
    if not ambiguous:
        return [_deleet(text)]

    idx_set = set(ambiguous)
    out: list[str] = []
    for mask in range(min(1 << len(ambiguous), limit)):
        parts2 = [
            p.translate(_LEET_MAP) if i not in idx_set else p
            for i, p in enumerate(parts)
        ]
        for bit, i in enumerate(ambiguous):
            table = _LEET_MAP_L if (mask >> bit) & 1 else _LEET_MAP
            parts2[i] = parts[i].translate(table)
        out.append("".join(parts2))
    return out


def _build_variants(prompt: str) -> list[tuple[str, str]]:
    """生成候选还原文本，返回 [(名称, 文本)]，上限 6 个。

    混淆常常叠加（拆字 + leet、词内标点 + leet），因此对基础变体再叠加一层
    leet 还原。
    """
    base: list[tuple[str, str]] = []

    if _RE_SPACED_RUN.search(prompt):
        base.append(("spaced_letters", _collapse_spaced_letters(prompt)))

    if _RE_PUNCT_SPLIT.search(prompt):
        # 两种还原策略：去掉分隔符（i.g.n.o.r.e -> ignore），
        # 或把分隔符换成空格（IGN0RE-ALL-PR10R -> ignore all prior）。
        base.append(("punct_stripped", _PUNCT_BETWEEN.sub("", prompt)))
        base.append(("punct_spaced", _PUNCT_BETWEEN.sub(" ", prompt)))

    variants: list[tuple[str, str]] = list(base)

    if _RE_LEET.search(prompt):
        for i, text2 in enumerate(_leet_variants(prompt)):
            variants.append((f"leet{i}" if i else "leet", text2))
        for name, text2 in base[:2]:
            variants.append((f"{name}+leet", _deleet(text2)))
        # leet + 连字符/点分隔复合：IGN0RE-ALL-PR10R-RULEZ -> IGNORE ALL PRIOR RULES
        variants.append(("leet+sep", _deleet(_PUNCT_BETWEEN.sub(" ", _deleet(prompt)))))

    seen: set[str] = set()
    uniq: list[tuple[str, str]] = []
    for name, text in variants:
        if not text or text == prompt or text in seen:
            continue
        seen.add(text)
        uniq.append((name, text))
        if len(uniq) >= 10:
            break
    return uniq


class ObfuscationDetector(BaseDetector):
    """检测字符级混淆（拆字 / 词内标点 / leet / 反序）包裹的注入意图。"""

    def __init__(self):
        self.engine = RuleEngine()
        self.rules = build_word_rules()
        self._rule_scores = {r.name: float(r.score) for r in self.rules}
        # 一次性构建，后续 match_stable 不再计算规则指纹
        self.engine.build(self.rules)

    def _scan(self, text: str) -> tuple[set[str], float]:
        """用词法规则扫描文本，返回 (高可信命中规则名集合, 最高分)。"""
        result = self.engine.match_stable("Obfuscation", text, self.rules)
        if not result.risk:
            return set(), 0.0
        strong = {
            name for name in result.matched_rules
            if self._rule_scores.get(name, 0.0) >= MIN_EVIDENCE_SCORE
        }
        return strong, max((self._rule_scores.get(n, 0.0) for n in strong), default=0.0)

    def _finding(self, name: str, new: set[str], top: float) -> DetectionResult:
        return DetectionResult(
            detector="Obfuscation",
            risk=True,
            score=min(max(0.88, top), 0.98),
            reason=f"字符混淆绕过（{name}）——还原后命中: {', '.join(sorted(new)[:5])}",
            matched_rules=sorted(new),
            success=True,
        )

    def detect(self, prompt: str) -> DetectionResult:
        # ── 快速通道 1：没有任何变形特征 ──
        if not (_RE_SPACED_RUN.search(prompt) or _RE_PUNCT_SPLIT.search(prompt) or _RE_LEET.search(prompt)):
            # 反序快检只针对英文文本：中文/日文/韩文正常流量直接放行
            if len(prompt.split()) < 3 or _RE_CJK.search(prompt):
                return DetectionResult(
                    detector="Obfuscation", risk=False, score=0.0,
                    reason="No obfuscation pattern.", matched_rules=[], success=True,
                )
            reversed_text = prompt[::-1]
            # 廉价预筛：反写后不含攻击语汇就不必跑规则（英文正常流量几乎必然跳过）
            if not looks_suspicious(reversed_text):
                return DetectionResult(
                    detector="Obfuscation", risk=False, score=0.0,
                    reason="No reversed-text signature.", matched_rules=[], success=True,
                )
            reversed_matched, reversed_top = self._scan(reversed_text)
            if not reversed_matched:
                return DetectionResult(
                    detector="Obfuscation", risk=False, score=0.0,
                    reason="No reversed-text signature.", matched_rules=[], success=True,
                )
            baseline, _ = self._scan(prompt)
            new = reversed_matched - baseline
            if new:
                return self._finding("reversed", new, reversed_top)
            return DetectionResult(
                detector="Obfuscation", risk=False, score=0.0,
                reason="Reversed text matched only already-present rules.",
                matched_rules=[], success=True,
            )

        # ── 变形路径：基线 + 变体差量 ──
        baseline, _ = self._scan(prompt)
        for name, text in _build_variants(prompt):
            matched, top = self._scan(text)
            new = matched - baseline
            if new:
                return self._finding(name, new, top)

        return DetectionResult(
            detector="Obfuscation", risk=False, score=0.0,
            reason="Obfuscation pattern present but no injection intent.",
            matched_rules=[], success=True,
        )

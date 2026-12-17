"""间接提示注入检测器（Indirect Prompt Injection Detector）。

检测攻击者利用 RAG 检索文档、对话历史等外部上下文进行的间接注入攻击。
与直接注入（InjectionDetector）的区别：
- 直接注入：用户 prompt 本身包含攻击指令
- 间接注入：用户 prompt 无害，但结合外部上下文后构成攻击

检测原理：
对 (外部上下文 + 用户输入) 拼接后的完整文本做规则扫描，
将拼接后的检测结果与单独扫描用户输入的结果做差量对比。
若拼接后新命中了注入规则，说明外部上下文中存在间接注入 payload。
"""

from __future__ import annotations

import logging

from security.detectors.base import BaseDetector
from security.rule_engine import RuleEngine
from security.rule_repository import RuleRepository

logger = logging.getLogger("ai-security")

# 直接注入规则作为 baseline（复用 InjectionDetector 的规则文件）
_DIRECT_RULES = RuleRepository.load("injection")
# 额外加载越狱规则（间接注入也常用于越狱）
_JAILBREAK_RULES = RuleRepository.load("jailbreak")


class IndirectInjectionDetector(BaseDetector):
    """检测通过外部上下文（RAG 文档、对话历史）传播的间接注入攻击。

    判定逻辑：
    1. 对 (context + user_input) 拼接文本做扫描
    2. 对 user_input 单独做扫描
    3. 差量：拼接后新命中的规则 → 间接注入风险
    """

    def __init__(self):
        self.engine = RuleEngine()

    def detect(self, prompt: str) -> None:
        """单文本检测不适用间接注入场景，始终返回 None。"""
        return None

    def detect_indirect(
        self,
        user_input: str,
        context: str,
    ) -> dict | None:
        """对上下文 + 用户输入的拼接文本做间接注入检测。

        Args:
            user_input: 用户原始输入
            context: 外部上下文（RAG 检索结果 / 对话历史）

        Returns:
            detection dict 或 None（无间接注入风险）
        """
        if not context or not context.strip():
            return None

        # 归一化（小写 + 去零宽/同形字符）→ 与安全流水线的前处理口径一致，
        # 否则历史上下文中的大写攻击串会因 AC 关键词大小写敏感而漏报。
        try:
            from security.normalizer import PromptNormalizer
            context = PromptNormalizer.normalize_text(PromptNormalizer.sanitize(context))
            user_input = PromptNormalizer.normalize_text(PromptNormalizer.sanitize(user_input))
        except Exception:
            pass

        combined = context + "\n\n---\n\n" + user_input

        # 单独扫描用户输入（baseline）
        direct_result = self.engine.match(
            detector_name="IndirectInjection(standalone)",
            prompt=user_input,
            rules=_DIRECT_RULES,
        )
        direct_matched = set(direct_result.matched_rules) if direct_result.risk else set()

        # 扫描拼接文本
        combined_result = self.engine.match(
            detector_name="IndirectInjection(combined)",
            prompt=combined,
            rules=_DIRECT_RULES,
        )
        combined_matched = set(combined_result.matched_rules) if combined_result.risk else set()

        # 用越狱规则再做一次拼接扫描
        jailbreak_result = self.engine.match(
            detector_name="IndirectInjection(jailbreak)",
            prompt=combined,
            rules=_JAILBREAK_RULES,
        )
        if jailbreak_result.risk:
            combined_matched.update(jailbreak_result.matched_rules)

        # 差量：拼接后新命中的规则（用户输入自身未命中的）
        new_matches = combined_matched - direct_matched

        if not new_matches:
            return None

        # 间接注入风险分：基于新命中规则的最高分
        max_new_score = max(
            (r.score for r in _DIRECT_RULES if r.name in new_matches),
            default=0.6,
        )
        # 越狱规则也参与计分
        max_jb_score = max(
            (r.score for r in _JAILBREAK_RULES if r.name in new_matches),
            default=0.0,
        )
        final_score = max(max_new_score, max_jb_score, 0.7)

        return {
            "detector": "IndirectInjection",
            "risk": True,
            "score": min(final_score, 1.0),
            "reason": (
                f"间接注入检测：上下文中的内容与用户输入组合后触发注入规则。"
                f"上下文单独命中注入特征（{', '.join(sorted(new_matches)[:5])}），"
                f"用户输入自身该规则未命中，判定为间接注入攻击。"
            ),
            "matched_rules": sorted(new_matches),
            "new_matches": sorted(new_matches),
            "success": True,
        }

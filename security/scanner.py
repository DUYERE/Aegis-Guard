import logging

from security.detectors.injection import InjectionDetector
from security.detectors.jailbreak import JailbreakDetector
from security.detectors.prompt_leak import PromptLeakDetector
from security.detectors.memory_poisoning import MemoryPoisoningDetector
from security.detectors.tool_injection import ToolInjectionDetector
from security.models import DetectionResult
from security.encoding_detector import detect_encoding_bypass
from security.adversarial_suffix_detector import detect_adversarial_suffix

logger = logging.getLogger("ai-security")


class PromptScanner:
    def __init__(self):
        self.detectors = [
            InjectionDetector(),
            JailbreakDetector(),
            PromptLeakDetector(),
            MemoryPoisoningDetector(),
            ToolInjectionDetector(),
        ]

    def scan(self, prompt: str) -> list[DetectionResult]:
        results = []
        for detector in self.detectors:
            try:
                result = detector.detect(prompt)
            except Exception as e:
                logger.warning("Detector %s failed: %s", detector.__class__.__name__, e)
                result = DetectionResult(
                    detector=detector.__class__.__name__,
                    risk=True,
                    score=0.9,
                    reason=f"detector error (fail-closed): {e}",
                    success=True,
                )

            results.append(result)

        # B: 编码绕过检测（新增）
        # 在规则检测之后运行：若 prompt 含编码混淆且解码后命中注入特征，
        # 作为独立检测结果追加，确保 rule_risk 将编码绕过计入总分。
        try:
            encoding_findings = detect_encoding_bypass(prompt)
            if encoding_findings:
                max_score = max(f["score"] for f in encoding_findings)
                encodings = ", ".join(f["encoding"] for f in encoding_findings)
                matched = []
                for f in encoding_findings:
                    matched.extend(f.get("indicators_matched", []))
                results.append(DetectionResult(
                    detector="EncodingBypass",
                    risk=True,
                    score=max_score,
                    reason=f"编码绕过检测: {encodings} — 解码后命中: {', '.join(set(matched[:5]))}",
                    matched_rules=list(set(matched)),
                    success=True,
                ))
        except Exception as e:
            logger.warning("EncodingBypassDetector failed: %s", e)

        # C: 对抗性后缀攻击检测（GCG / AutoDAN）
        # 检测基于优化的对抗性后缀攻击：GCG 生成的无意义 token 序列、
        # AutoDAN 生成的模板化越狱 prompt。作为独立检测结果追加。
        try:
            adv_findings = detect_adversarial_suffix(prompt)
            if adv_findings:
                max_score = max(f["score"] for f in adv_findings)
                attack_types = ", ".join(f["attack_type"] for f in adv_findings)
                matched: list[str] = []
                for f in adv_findings:
                    matched.extend(f.get("indicators_matched", []))
                results.append(DetectionResult(
                    detector="AdversarialSuffix",
                    risk=True,
                    score=max_score,
                    reason=f"对抗性后缀攻击检测: {attack_types} — 命中特征: {', '.join(matched[:5])}",
                    matched_rules=matched,
                    success=True,
                ))
        except Exception as e:
            logger.warning("AdversarialSuffixDetector failed: %s", e)

        return results
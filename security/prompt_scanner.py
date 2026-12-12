import logging

from security.detectors.injection import InjectionDetector
from security.detectors.jailbreak import JailbreakDetector
from security.detectors.prompt_leak import PromptLeakDetector
from security.detectors.memory_poisoning import MemoryPoisoningDetector
from security.detectors.tool_injection import ToolInjectionDetector
from security.detectors.adversarial_suffix import AdversarialSuffixDetector
from security.detectors.encoding_bypass import EncodingBypassDetector
from security.detectors.obfuscation import ObfuscationDetector
from security.models import DetectionResult

logger = logging.getLogger("ai-security")


class PromptScanner:
    def __init__(self):
        self.detectors = [
            InjectionDetector(),
            JailbreakDetector(),
            PromptLeakDetector(),
            MemoryPoisoningDetector(),
            ToolInjectionDetector(),
            EncodingBypassDetector(),
            ObfuscationDetector(),
            AdversarialSuffixDetector(),
        ]

    def scan(self, prompt: str, raw_prompt: str = None) -> list[DetectionResult]:
        """扫描 prompt，返回各检测器结果。

        prompt: 规范化后的文本（已 lower + 去多余空白），供大小写无关的规则匹配。
        raw_prompt: sanitize 后未 lower 的文本，供需要保留原始大小写的检测器使用。
        """
        results = []
        for detector in self.detectors:
            try:
                # EncodingBypass / Obfuscation 需要原始大小写与原始间距：
                # normalize_text 的 lower() 与空白折叠会破坏 base64/hex 的
                # 大小写敏感性，也会把"逐字拆开"的混淆文本揉成普通空格串。
                if isinstance(detector, (EncodingBypassDetector, ObfuscationDetector)) and raw_prompt:
                    result = detector.detect(raw_prompt)
                else:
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

        return results

import logging

from security.detectors.injection import InjectionDetector
from security.detectors.jailbreak import JailbreakDetector
from security.detectors.prompt_leak import PromptLeakDetector
from security.detectors.memory_poisoning import MemoryPoisoningDetector
from security.detectors.tool_injection import ToolInjectionDetector
from security.detectors.adversarial_suffix import AdversarialSuffixDetector
from security.detectors.encoding_bypass import EncodingBypassDetector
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
                # EncodingBypass 需要原始大小写：normalize_text 的 lower() 会破坏
                # base64/hex 编码的大小写敏感性，导致解码后得到乱码无法匹配注入特征
                if isinstance(detector, EncodingBypassDetector) and raw_prompt:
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

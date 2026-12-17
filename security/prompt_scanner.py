import logging
import threading

from security.detectors.injection import InjectionDetector
from security.detectors.jailbreak import JailbreakDetector
from security.detectors.prompt_leak import PromptLeakDetector
from security.detectors.memory_poisoning import MemoryPoisoningDetector
from security.detectors.tool_injection import ToolInjectionDetector
from security.detectors.adversarial_suffix import AdversarialSuffixDetector
from security.detectors.encoding_bypass import EncodingBypassDetector
from security.detectors.obfuscation import ObfuscationDetector
from security.models import DetectionResult
from security.normalizer import PromptNormalizer

logger = logging.getLogger("ai-security")


class PromptScanner:
    # 不含 yaml 规则的检测器名称（用于前端统计，无需实例化整套检测器）
    EXTRA_DETECTOR_NAMES = ("EncodingBypass", "Obfuscation")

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

    @classmethod
    def detector_count(cls) -> int:
        """返回已注册检测器总数（不构造检测器实例，避免加载 YAML / 构建 AC）。"""
        from security.rule_repository import DETECTOR_TO_FILE
        return len(DETECTOR_TO_FILE) + len(cls.EXTRA_DETECTOR_NAMES)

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


# ── 单例 scanner + 统一扫描入口 ────────────────────────────────
# 规则热加载（core.utils._reload_security_rules）会调用 reset_scanner()。
_scanner_lock = threading.Lock()
_scanner: "PromptScanner | None" = None


def get_scanner() -> PromptScanner:
    """获取进程内共享的 PromptScanner 单例（避免每次工具调用重建检测器）。"""
    global _scanner
    if _scanner is None:
        with _scanner_lock:
            if _scanner is None:
                _scanner = PromptScanner()
    return _scanner


def reset_scanner() -> None:
    """规则热加载后丢弃旧 scanner，下次访问时按新规则重建。"""
    global _scanner
    with _scanner_lock:
        _scanner = None


def set_scanner(scanner: PromptScanner) -> None:
    """设置进程内共享 scanner（规则热加载后注入新实例，避免重复构建）。"""
    global _scanner
    with _scanner_lock:
        _scanner = scanner


def scan_text(text: str, scanner: PromptScanner | None = None) -> list[DetectionResult]:
    """对任意「原始文本」执行完整的 清洗 → 归一化 → 检测。

    与 SecurityPipeline.run 的前处理保持一致：lowercase/空白折叠后的文本交给
    规则匹配（keyword 规则大小写敏感），sanitize 后未 lower 的文本作为 raw_prompt
    交给编码/混淆检测器。工具参数、RAG 文档等旁路扫描都应走本函数，避免漏掉
    大写绕过与零宽字符。
    """
    raw = PromptNormalizer.sanitize(text or "")
    normalized = PromptNormalizer.normalize_text(raw)
    return (scanner or get_scanner()).scan(normalized, raw_prompt=raw)

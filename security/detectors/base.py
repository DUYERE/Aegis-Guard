"""检测器抽象基类。"""
from abc import ABC, abstractmethod

from security.models import DetectionResult


class BaseDetector(ABC):
    """所有 Prompt 安全检测器的抽象基类。

    子类需实现 detect(prompt) -> DetectionResult。
    """

    @abstractmethod
    def detect(self, prompt: str) -> DetectionResult:
        """对输入 prompt 执行检测，返回检测结果。"""
        raise NotImplementedError

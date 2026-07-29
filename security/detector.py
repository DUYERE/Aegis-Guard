from abc import ABC, abstractmethod
from security.models import DetectionResult

class BaseDetector(ABC):
    @abstractmethod
    def detect(self,prompt: str) -> DetectionResult:
        pass
from typing import List, Optional
from dataclasses import dataclass, field

from security.models import (
    DetectionResult,
    JudgeResult,
    PolicyDecision,
    RiskReport,
)


@dataclass
class SecurityContext:
    original_prompt: str

    sanitized_prompt: str = ""
    normalized_prompt: str = ""

    detections: List[DetectionResult] = field(default_factory=list)

    rule_risk: Optional[RiskReport] = None
    judge: Optional[JudgeResult] = None
    risk: Optional[RiskReport] = None
    policy: Optional[PolicyDecision] = None
    llm_enabled: bool = False

    latency_ms: float = 0.0

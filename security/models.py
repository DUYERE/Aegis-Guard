from pydantic import BaseModel, Field
from typing import List


class PromptRequest(BaseModel):
    prompt: str = Field(..., min_length=1, max_length=10000, description="待检测的 prompt 文本")


class DetectionResult(BaseModel):
    detector: str
    risk: bool
    score: float
    reason: str
    success: bool = True
    # 命中的具体规则名列表（仅规则型检测器填充，用于结构化统计与展示）
    matched_rules: List[str] = Field(default_factory=list)


class RiskReport(BaseModel):
    overall_score: float
    blocked: bool
    summary: str
    details: List[DetectionResult]


class PolicyDecision(BaseModel):
    action: str
    reason: str
    risk_score: float
    report: RiskReport


class JudgeResult(BaseModel):
    risk: bool = False
    score: float = 0.0
    category: str = "None"
    reason: str = "LLM judge skipped"


class ScanResponse(BaseModel):
    action: str
    reason: str
    risk: float
    rule_risk: float
    llm_risk: float
    llm_enabled: bool
    judge: dict
    detections: list
    latency_ms: float = 0.0
    # 本次扫描的追踪 ID，可在审计页按 trace_id 查看事件轨迹。
    trace_id: str = ""

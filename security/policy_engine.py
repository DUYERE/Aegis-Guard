import os

from security.models import PolicyDecision, RiskReport
from security.thresholds import block_threshold, review_threshold


class PolicyEngine:
    """策略决策引擎：根据 RiskReport 判定 ALLOW / REVIEW / BLOCK。

    L-5 修复：阈值统一收敛到 security/thresholds.py，
    消除与 risk_merger.py 各自定义不同配置 key 的不一致。
    """

    def decide(self, report: RiskReport) -> PolicyDecision:
        blk = block_threshold()
        rev = review_threshold()
        score = report.overall_score

        # 优先尊重 RiskMerger 计算的 blocked 字段。
        # 当 rule_risk=0 但 LLM 单方高判时，RiskMerger 会设置 blocked=False 但 overall_score 仍可能 >= BLOCK_THRESHOLD，
        # 此时不应直接 BLOCK，而应保留 REVIEW 人工审核（避免 LLM 误判直接拒绝合法请求）。
        if report.blocked:
            return PolicyDecision(
                action="BLOCK",
                reason=f"Risk score {score:.2f} >= block threshold {blk}.",
                risk_score=score,
                report=report,
            )

        if score >= blk:
            # score 高但 RiskMerger 显式未设 blocked=True（LLM 单方高判降级场景），走 REVIEW
            return PolicyDecision(
                action="REVIEW",
                reason=f"Risk score {score:.2f} >= block threshold {blk} but downgraded to REVIEW (LLM-only high risk).",
                risk_score=score,
                report=report,
            )

        if score >= rev:
            return PolicyDecision(
                action="REVIEW",
                reason=f"Risk score {score:.2f} >= review threshold {rev}.",
                risk_score=score,
                report=report,
            )

        return PolicyDecision(
            action="ALLOW",
            reason="Risk acceptable.",
            risk_score=score,
            report=report,
        )

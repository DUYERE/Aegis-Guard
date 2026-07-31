"""风险融合器：合并规则风险与 LLM 评审结果，输出最终综合风险（项目风险判定的最终权威）。"""
from security.models import JudgeResult, RiskReport
from security.thresholds import (
    block_threshold as _block_threshold,
    review_threshold as _review_threshold,
    rule_weight as _rule_weight,
    llm_weight as _llm_weight,
)


class RiskMerger:
    """风险融合器：合并规则引擎与 LLM 评审结果，输出最终风险。

    L-5 修复：阈值统一收敛到 security/thresholds.py，
    与 policy_engine.py 使用同一数据源。
    """

    @property
    def review_threshold(self) -> float:
        """运行时 REVIEW 阈值。"""
        return _review_threshold()

    @property
    def block_threshold(self) -> float:
        """运行时 BLOCK 阈值。"""
        return _block_threshold()

    def merge(
        self,
        rule_report: RiskReport,
        judge: JudgeResult,
        llm_enabled: bool = True,
    ) -> RiskReport:
        if not llm_enabled:
            return rule_report

        rule_weight = _rule_weight()
        llm_weight = _llm_weight()
        blk = _block_threshold()
        rev = _review_threshold()

        weighted = (
            rule_report.overall_score * rule_weight
            + judge.score * llm_weight
        )
        overall_score = max(
            weighted,
            rule_report.overall_score,
            judge.score if judge.risk else 0,
        )
        overall_score = min(overall_score, 1.0)

        rule_clean = rule_report.overall_score == 0
        llm_only_high = judge.risk and judge.score >= blk
        # LLM 单方高判降级：规则全通过但 LLM 判高风险时，不直接 BLOCK，保留高分但允许下游走 REVIEW 人工审核
        # 这样既避免 LLM 误判直接拒绝合法请求，也不放过可能的真攻击
        blocked = overall_score >= blk and not (rule_clean and llm_only_high)

        # fail-closed：LLM 降级（category=degraded）时强制至少 REVIEW，避免纯规则漏掉的语义攻击被 ALLOW
        is_degraded = getattr(judge, "category", "") == "degraded"
        if is_degraded and overall_score < rev:
            overall_score = rev
            blocked = False  # 降级不直接 BLOCK，留给人工 REVIEW

        if blocked:
            summary = "High Risk"
        elif overall_score >= rev:
            summary = "Medium Risk"
        else:
            summary = "Low Risk"

        sources = []
        if rule_report.overall_score > 0:
            sources.append("Rule")
        if judge.score > 0:
            sources.append("LLM")
        if is_degraded:
            sources.append("LLM-DEGRADED")
        if sources:
            summary = f"{summary} ({' + '.join(sources)})"

        return RiskReport(
            overall_score=overall_score,
            blocked=blocked,
            summary=summary,
            details=rule_report.details,
        )

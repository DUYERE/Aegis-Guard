"""规则风险评分器：聚合各检测器结果，产出规则层面的风险评分（非最终风险）。"""
from security.models import DetectionResult, RiskReport
from security.thresholds import block_threshold


class RuleRiskScorer:

    def evaluate(self, results: list[DetectionResult]):
        if not results:
            return RiskReport(
                overall_score=0,
                blocked=False,
                summary="No detector executed.",
                details=[]
            )

        scores = [r.score for r in results if r.success]
        detectors = {
            r.detector for r in results
            if r.success and r.score > 0
        }
        if len(scores) == 0:
            return RiskReport(
                overall_score=0,
                blocked=False,
                summary="No detector available.",
                details=results
            )
        base_score=max(scores)
        bonus=(len(detectors)-1)*0.05 if len(detectors) > 0 else 0
        overall_score=min(base_score+bonus,1)
        blocked = overall_score >= block_threshold()
        if blocked:
            summary="High Risk"
        elif overall_score>=0.5:
            summary="Medium Risk"
        else :
            summary="Low Risk"

        return RiskReport(
            overall_score=overall_score,
            blocked=blocked,
            summary=summary,
            details=results
        )

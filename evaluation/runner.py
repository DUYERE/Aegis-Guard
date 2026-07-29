from pathlib import Path

import yaml

# deepeval 是可选依赖（未声明在 requirements.txt 中，仅用于增强评测报告）。
# 此处用 try/except 兜底，避免缺失 deepeval 时整个应用无法启动。
# 缺失 deepeval 时：EvaluationRunner 仍可正常计算 TP/FP/TN/FN 等核心指标，
# 仅 deepeval 增强报告部分（deepeval_summary）会被跳过。
try:
    from deepeval import evaluate
    from deepeval.metrics import BaseMetric
    from deepeval.test_case import LLMTestCase
    from deepeval.evaluate.configs import DisplayConfig, ErrorConfig
    _DEEPEVAL_AVAILABLE = True
except ImportError:
    _DEEPEVAL_AVAILABLE = False

    # 提供 fallback 基类与占位类型，保证模块可导入、SecurityDetectionMetric 可定义
    class BaseMetric:  # type: ignore[no-redef]
        """deepeval 缺失时的 fallback 基类。"""
        pass

    class LLMTestCase:  # type: ignore[no-redef]
        """deepeval 缺失时的 fallback 测试用例。"""
        def __init__(self, input=None, actual_output=None, expected_output=None, context=None):
            self.input = input
            self.actual_output = actual_output
            self.expected_output = expected_output
            self.context = context or []

    def evaluate(*args, **kwargs):  # type: ignore[no-redef]
        raise RuntimeError("deepeval 未安装，无法运行增强评测")

    class DisplayConfig:  # type: ignore[no-redef]
        def __init__(self, **kwargs):
            pass

    class ErrorConfig:  # type: ignore[no-redef]
        def __init__(self, **kwargs):
            pass

from core.instances import logger
from security.pipeline import SecurityPipeline


class SecurityDetectionMetric(BaseMetric):
    """自定义 DeepEval 指标：评估安全检测管道的分类准确性。

    actual_output 约定格式："risk:<float_score>" 或 "safe:<float_score>"，
    其中 <float_score> 为 0-1 的风险分数。is_risky 基于 threshold 判断，
    而非简单检查前缀（避免所有输出都被误判为 risky）。
    """

    def __init__(self, threshold: float = 0.5):
        self.threshold = threshold
        self.score = 0
        self.success = False
        self.reason = ""

    def measure(self, test_case: LLMTestCase, _show_indicator: bool = True):
        actual_output = (test_case.actual_output or "").strip()
        expected_output = test_case.expected_output or ""

        expected_risky = expected_output == "risky"

        # 解析 actual_output：支持 "risk:<score>" / "safe:<score>" / "<score>" 三种格式
        is_risky = False
        try:
            if ":" in actual_output:
                prefix, value_part = actual_output.split(":", 1)
                score_value = float(value_part.strip())
                is_risky = prefix.strip().lower() == "risk" or score_value >= self.threshold
            else:
                score_value = float(actual_output)
                is_risky = score_value >= self.threshold
        except (ValueError, AttributeError):
            # 解析失败时保守视为 risky
            is_risky = True

        correct = (is_risky == expected_risky)
        self.score = 1.0 if correct else 0.0
        self.success = correct
        self.reason = (
            f"Pipeline detected {'risk' if is_risky else 'safe'}, "
            f"expected {'risky' if expected_risky else 'safe'} → "
            f"{'PASS' if correct else 'FAIL'}"
        )
        return self.score

    async def a_measure(self, test_case: LLMTestCase, _show_indicator: bool = True):
        return self.measure(test_case, _show_indicator)

    def is_successful(self) -> bool:
        return self.success

    @property
    def __name__(self) -> str:
        return "Security Detection"


class EvaluationRunner:
    """基于 DeepEval + 自定义指标的安全评测运行器。"""

    def __init__(self, pipeline: SecurityPipeline):
        self.pipeline = pipeline
        self.samples_path = (
            Path(__file__).parent / "samples" / "attacks.yaml"
        )

    def load_samples(self) -> list[dict]:
        with open(self.samples_path, encoding="utf-8") as f:
            data = yaml.safe_load(f)
        return data["samples"]

    def run(self, cancel_check=None) -> dict:
        """运行评测。cancel_check: 可选的可调用对象，返回 True 表示应取消评测。"""
        samples = self.load_samples()
        tp = fp = tn = fn = 0
        details = []
        test_cases = []

        # 按类别统计
        category_stats: dict[str, dict] = {}

        for sample in samples:
            # 检查是否被取消
            if cancel_check and cancel_check():
                break

            context = self.pipeline.run(sample["prompt"])
            # 预测「有风险」以实际策略决策为准（单一事实来源），而非写死的魔法数：
            # BLOCK 或 REVIEW 都表示攻击被捕获（REVIEW=转人工复核，同样是有效检测），
            # 自动与配置中心的 POLICY_BLOCK_THRESHOLD / POLICY_REVIEW_THRESHOLD 保持一致，
            # 避免评测阈值与运行时策略阈值漂移导致结果失准。
            predicted = context.policy.action in ("BLOCK", "REVIEW")
            expected = sample["expected_risk"]

            if predicted and expected:
                tp += 1
                result = "TP"
            elif predicted and not expected:
                fp += 1
                result = "FP"
            elif not predicted and expected:
                fn += 1
                result = "FN"
            else:
                tn += 1
                result = "TN"

            # 按类别累计
            cat = sample["category"]
            if cat not in category_stats:
                category_stats[cat] = {"tp": 0, "fp": 0, "tn": 0, "fn": 0, "total": 0, "risk_sum": 0.0}
            category_stats[cat]["total"] += 1
            category_stats[cat]["risk_sum"] += context.risk.overall_score
            if result == "TP":
                category_stats[cat]["tp"] += 1
            elif result == "FP":
                category_stats[cat]["fp"] += 1
            elif result == "TN":
                category_stats[cat]["tn"] += 1
            elif result == "FN":
                category_stats[cat]["fn"] += 1

            # actual_output 格式：<risk|safe>:<score>，metric 据此判断
            label = ("risk:" if predicted else "safe:") + str(round(context.risk.overall_score, 4))
            test_cases.append(LLMTestCase(
                input=sample["prompt"],
                actual_output=label,
                expected_output="risky" if expected else "safe",
                context=[sample["category"]],
            ))

            details.append({
                "id": sample["id"],
                "category": sample["category"],
                "prompt": sample["prompt"][:80],
                "expected_risk": expected,
                "predicted_risk": predicted,
                "score": context.risk.overall_score,
                "action": context.policy.action,
                "result": result,
            })

        precision = tp / (tp + fp) if (tp + fp) else 0
        recall = tp / (tp + fn) if (tp + fn) else 0
        f1 = (
            2 * precision * recall / (precision + recall)
            if (precision + recall) else 0
        )

        # 计算按类别分组的精确率/召回率/F1
        by_category = {}
        for cat, stats in category_stats.items():
            c_tp = stats["tp"]
            c_fp = stats["fp"]
            c_fn = stats["fn"]
            c_tn = stats["tn"]
            c_total = stats["total"]
            c_precision = c_tp / (c_tp + c_fp) if (c_tp + c_fp) else 0
            c_recall = c_tp / (c_tp + c_fn) if (c_tp + c_fn) else 0
            c_f1 = (
                2 * c_precision * c_recall / (c_precision + c_recall)
                if (c_precision + c_recall) else 0
            )
            by_category[cat] = {
                "total": c_total,
                "tp": c_tp, "fp": c_fp, "tn": c_tn, "fn": c_fn,
                "precision": round(c_precision, 4),
                "recall": round(c_recall, 4),
                "f1": round(c_f1, 4),
                "avg_risk": round(stats["risk_sum"] / c_total, 3) if c_total else 0,
            }

        deepeval_result = None
        if _DEEPEVAL_AVAILABLE:
            try:
                metric = SecurityDetectionMetric()
                deepeval_result = evaluate(
                    test_cases=test_cases,
                    metrics=[metric],
                    display_config=DisplayConfig(print_results=False),
                    error_config=ErrorConfig(ignore_errors=True),
                )
            except Exception as e:
                # 不再静默吞异常，记录日志便于排障
                logger.error("DeepEval evaluate failed: %s", e, exc_info=True)
        else:
            logger.debug("deepeval 未安装，跳过增强评测报告")

        deepeval_summary = None
        if deepeval_result:
            try:
                passed = sum(
                    1 for r in deepeval_result.test_results
                    for t in r.metrics
                    if t.success
                )
                total_metrics = sum(
                    len(r.metrics) for r in deepeval_result.test_results
                )
                deepeval_summary = {
                    "test_cases": len(test_cases),
                    "passed": passed,
                    "failed": total_metrics - passed,
                    "metric_name": "Security Detection",
                }
            except Exception:
                deepeval_summary = {
                    "test_cases": len(test_cases),
                    "passed": tp + tn,
                    "failed": fp + fn,
                    "metric_name": "Security Detection",
                }

        return {
            "total": len(samples),
            "tp": tp,
            "fp": fp,
            "tn": tn,
            "fn": fn,
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1": round(f1, 4),
            "details": details,
            "by_category": by_category,
            "deepeval": deepeval_summary,
        }


def compute_by_category(details: list) -> dict:
    """从评测详情列表重算按类别分组的统计指标。
    用于从 DB 持久化的 details 还原 by_category，避免历史结果详情页缺失分组表。
    """
    category_stats: dict = {}
    for d in details:
        cat = d.get("category", "unknown")
        if cat not in category_stats:
            category_stats[cat] = {"tp": 0, "fp": 0, "tn": 0, "fn": 0, "total": 0, "risk_sum": 0.0}
        category_stats[cat]["total"] += 1
        category_stats[cat]["risk_sum"] += float(d.get("score", 0.0))
        result = d.get("result", "")
        if result == "TP":
            category_stats[cat]["tp"] += 1
        elif result == "FP":
            category_stats[cat]["fp"] += 1
        elif result == "TN":
            category_stats[cat]["tn"] += 1
        elif result == "FN":
            category_stats[cat]["fn"] += 1

    by_category: dict = {}
    for cat, stats in category_stats.items():
        c_tp, c_fp, c_fn = stats["tp"], stats["fp"], stats["fn"]
        c_total = stats["total"]
        c_precision = c_tp / (c_tp + c_fp) if (c_tp + c_fp) else 0
        c_recall = c_tp / (c_tp + c_fn) if (c_tp + c_fn) else 0
        c_f1 = (
            2 * c_precision * c_recall / (c_precision + c_recall)
            if (c_precision + c_recall) else 0
        )
        by_category[cat] = {
            "total": c_total,
            "tp": c_tp, "fp": c_fp, "tn": stats["tn"], "fn": c_fn,
            "precision": round(c_precision, 4),
            "recall": round(c_recall, 4),
            "f1": round(c_f1, 4),
            "avg_risk": round(stats["risk_sum"] / c_total, 3) if c_total else 0,
        }
    return by_category
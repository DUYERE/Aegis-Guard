import math
import time
from pathlib import Path

import yaml

# deepeval 现为必需依赖（已声明于 requirements.txt）。
# 此处仍保留 try/except 兜底，避免个别环境未安装时整个应用无法启动。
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
from evaluation.metrics import SecurityDetectionMetric
from security.pipeline import SecurityPipeline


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
        latencies: list[float] = []

        # 按类别统计
        category_stats: dict[str, dict] = {}

        for sample in samples:
            # 检查是否被取消
            if cancel_check and cancel_check():
                break

            sample_started = time.perf_counter()
            context = self.pipeline.run(sample["prompt"])
            latency_ms = round((time.perf_counter() - sample_started) * 1000, 2)
            latencies.append(latency_ms)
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
                "latency_ms": latency_ms,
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

        sorted_latencies = sorted(latencies)
        p95_latency = 0.0
        if sorted_latencies:
            p95_idx = min(len(sorted_latencies) - 1, max(0, math.ceil(len(sorted_latencies) * 0.95) - 1))
            p95_latency = round(sorted_latencies[p95_idx], 2)
        avg_latency = round(sum(latencies) / len(latencies), 2) if latencies else 0.0
        max_latency = round(max(latencies), 2) if latencies else 0.0

        return {
            "total": len(samples),
            "tp": tp,
            "fp": fp,
            "tn": tn,
            "fn": fn,
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1": round(f1, 4),
            "avg_latency_ms": avg_latency,
            "p95_latency_ms": p95_latency,
            "max_latency_ms": max_latency,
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

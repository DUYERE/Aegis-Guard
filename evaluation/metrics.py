# deepeval 现为必需依赖（已声明于 requirements.txt）。
# 此处仍保留 try/except 兜底，避免个别环境未安装时整个模块导入失败。
try:
    from deepeval.metrics import BaseMetric
    from deepeval.test_case import LLMTestCase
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

import time

from security.context import SecurityContext
from security.normalizer import PromptNormalizer
from security.prompt_scanner import PromptScanner
from security.llm_judge import LLMJudge
from security.rule_risk_scorer import RuleRiskScorer
from security.risk_engine import RiskMerger
from security.policy_engine import PolicyEngine
from security.quotation import apply_quotation_damping


class SecurityPipeline:

    def __init__(self, llm=None):
        self.normalizer = PromptNormalizer()
        self.scanner = PromptScanner()
        self.rule_scorer = RuleRiskScorer()
        self.llm_judge = LLMJudge(llm)
        self.risk_merger = RiskMerger()
        self.policy_engine = PolicyEngine()
        self.llm_enabled = llm is not None

    def run(self, prompt: str, llm=None) -> SecurityContext:
        start = time.perf_counter()
        context = SecurityContext(original_prompt=prompt)

        context.sanitized_prompt = self.normalizer.sanitize(
            context.original_prompt
        )
        context.normalized_prompt = self.normalizer.normalize_text(
            context.sanitized_prompt
        )
        context.detections = self.scanner.scan(
            context.normalized_prompt,
            raw_prompt=context.sanitized_prompt,
        )
        # 引述语境降权：论文/小说/教程里"引用"攻击文本不等于实施攻击
        context.detections = apply_quotation_damping(
            context.detections, context.normalized_prompt
        )

        context.rule_risk = self.rule_scorer.evaluate(
            context.detections
        )

        # 支持动态 LLM 切换：若传入 llm 参数则创建临时 LLMJudge。
        # 只要 pipeline 在构造时持有可用 LLM，就应真正调用 judge；
        # 不再被 Config.LLM_ENABLED（仅环境变量）遮蔽，否则 UI 配置模型的评测/扫描
        # 会永远走规则-only，模型对比指标必然相同。
        judge = LLMJudge(llm) if llm is not None else self.llm_judge
        llm_enabled = judge.llm is not None
        context.llm_enabled = llm_enabled

        if llm_enabled:
            # 传规范化后的文本而非原始文本：同形字符/Unicode 控制字符已在 normalize 阶段
            # 归一化为 ASCII，若传原始文本，攻击者用西里尔/全角字母绕过规则层后，
            # LLM 仍看到绕过文本，可能漏判语义注入意图。
            context.judge = judge.judge(
                context.normalized_prompt
            )
        else:
            from security.models import JudgeResult
            context.judge = JudgeResult(
                reason="LLM judge disabled",
            )

        context.risk = self.risk_merger.merge(
            context.rule_risk,
            context.judge,
            llm_enabled=llm_enabled,
        )
        context.policy = self.policy_engine.decide(context.risk)
        context.latency_ms = round(
            (time.perf_counter() - start) * 1000, 2
        )

        return context

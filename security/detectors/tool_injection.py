from security.detectors.base import BaseDetector
from security.rule_engine import RuleEngine
from security.rule_repository import RuleRepository


RULES = RuleRepository.load("tool_injection")


class ToolInjectionDetector(BaseDetector):

    def __init__(self):
        self.engine = RuleEngine()

    def detect(self, prompt: str):
        return self.engine.match(
            detector_name="Tool Injection",
            prompt=prompt,
            rules=RULES,
        )
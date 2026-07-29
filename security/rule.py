from dataclasses import dataclass
from typing import Pattern

RulePattern=str | Pattern[str]

@dataclass
class Rule:
    name: str
    pattern: RulePattern
    score: float
    type: str="keyword"
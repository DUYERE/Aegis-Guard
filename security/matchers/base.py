from abc import ABC, abstractmethod
from security.rule import Rule

class BaseMatcher(ABC):
    @abstractmethod
    def match(
        self,
        rule: Rule,
        prompt:str
    )->bool:
        pass
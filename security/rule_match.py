from security.matchers.regex import RegexMatcher

class RuleMatcher:
    _matcher = {
        "regex": RegexMatcher(),
    }

    @classmethod
    def match(cls, rule, prompt):
        matcher = cls._matcher.get(rule.type)
        if matcher is None:
            return False
        return matcher.match(rule, prompt)

from security.matchers.base import BaseMatcher


class RegexMatcher(BaseMatcher):

    def match(self, rule, prompt):

        return rule.pattern.search(prompt) is not None
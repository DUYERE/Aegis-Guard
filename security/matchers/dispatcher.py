"""规则匹配器分发器：统一 regex 与 Aho-Corasick 匹配入口。

原 security/rule_match.py 的 MatcherDispatcher 仅分发 regex，
Aho-Corasick 在 rule_engine.py 中直接 new，存在"两处做匹配"的混乱。
本模块收敛匹配入口：regex 走 RegexMatcher，keyword 由 rule_engine
预构建 AhoCorasick 后注入 dispatcher 批量查询。

设计说明：
- AC 自动机需批量 build（O(n)），生命周期由 RuleEngine 管理（指纹触发重建），
  故 dispatcher 不持有 AC 实例，而由 rule_engine.match() 调用时传入。
- regex 规则逐条匹配，无批量需求，dispatcher 内部持有 RegexMatcher 单例。
"""
from security.matchers.regex import RegexMatcher
from security.matchers.aho_corasick import AhoCorasick


class MatcherDispatcher:
    """匹配器分发器：按规则类型路由到对应匹配器。

    regex 规则由内部 RegexMatcher 处理；
    keyword 规则由 RuleEngine 预构建 AC 后批量匹配（不经过本分发器）。
    """

    _regex_matcher = RegexMatcher()

    @classmethod
    def match(cls, rule, prompt: str) -> bool:
        """单条规则匹配（regex 等非 keyword 类型）。

        keyword 类型规则由 RuleEngine 通过 AhoCorasick 批量匹配，不走此方法。
        """
        return cls._regex_matcher.match(rule, prompt)

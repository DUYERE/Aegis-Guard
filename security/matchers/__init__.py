"""规则匹配器：Aho-Corasick 多模式匹配 + 正则单条匹配 + 统一分发器。"""
from security.matchers.base import BaseMatcher
from security.matchers.regex import RegexMatcher
from security.matchers.aho_corasick import AhoCorasick
from security.matchers.dispatcher import MatcherDispatcher

__all__ = ["BaseMatcher", "RegexMatcher", "AhoCorasick", "MatcherDispatcher"]

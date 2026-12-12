import threading

from security.models import DetectionResult
from security.matchers.dispatcher import MatcherDispatcher
from security.matchers.aho_corasick import AhoCorasick


class RuleEngine:
    """规则引擎，对 keyword 类型规则使用 Aho-Corasick 批量匹配。

    自动机仅在规则内容变更时重建（通过内容指纹检测），避免每次扫描重建；
    使用线程锁保证并发安全。match() 读取已构建数据的引用快照后无锁执行，
    热加载期间不会读到半成品状态。
    """

    def __init__(self):
        self._ac: AhoCorasick | None = None
        self._keyword_rules: dict[str, list] = {}  # pattern -> list of rules
        self._non_keyword_rules: list = []
        self._built_fingerprint: str | None = None  # 上次构建时规则内容的指纹
        self._lock = threading.Lock()

    @staticmethod
    def _compute_fingerprint(rules: list) -> str:
        """基于规则内容计算指纹，感知原地修改（区别于 id() 只看对象身份）。

        包含每条规则的 name/type/pattern/score，以及规则总数与顺序。
        """
        import hashlib
        h = hashlib.sha256()
        h.update(str(len(rules)).encode("utf-8"))
        for rule in rules:
            h.update(b"|")
            h.update(str(getattr(rule, "name", "")).encode("utf-8", "replace"))
            h.update(b"|")
            h.update(str(getattr(rule, "type", "")).encode("utf-8", "replace"))
            h.update(b"|")
            h.update(str(getattr(rule, "pattern", "")).encode("utf-8", "replace"))
            h.update(b"|")
            h.update(str(getattr(rule, "score", 0.0)).encode("utf-8", "replace"))
        return h.hexdigest()

    def build(self, rules: list) -> None:
        """构建 Aho-Corasick 自动机，分离 keyword 和非 keyword 规则。"""
        keyword_rules: dict[str, list] = {}
        non_keyword_rules: list = []
        keyword_patterns = []

        for rule in rules:
            if rule.type == "keyword":
                pattern = rule.pattern
                if isinstance(pattern, str):
                    keyword_patterns.append(pattern)
                    keyword_rules.setdefault(pattern, []).append(rule)
                else:
                    non_keyword_rules.append(rule)
            else:
                non_keyword_rules.append(rule)

        if keyword_patterns:
            ac = AhoCorasick()
            ac.add_patterns(list(set(keyword_patterns)))
        else:
            ac = None

        # 先构建完成再赋值给实例属性，确保其他线程看到的引用始终是完整构建好的对象
        self._keyword_rules = keyword_rules
        self._non_keyword_rules = non_keyword_rules
        self._ac = ac
        self._built_fingerprint = self._compute_fingerprint(rules)

    def _maybe_rebuild(self, rules: list) -> None:
        """仅当规则内容指纹变化时重建自动机（线程安全）。"""
        fingerprint = self._compute_fingerprint(rules)
        if self._built_fingerprint != fingerprint:
            with self._lock:
                # 双重检查，避免多个线程同时进入临界区后重复构建
                if self._built_fingerprint != fingerprint:
                    self.build(rules)

    def match(
        self,
        detector_name: str,
        prompt: str,
        rules: list,
    ) -> DetectionResult:
        # 仅在规则内容变更时重建自动机
        self._maybe_rebuild(rules)
        return self._match_prebuilt(detector_name, prompt)

    def match_stable(
        self,
        detector_name: str,
        prompt: str,
        rules: list,
    ) -> DetectionResult:
        """匹配调用方"保证规则集在实例生命周期内不变"的场景。

        用于把规则集在 ``__init__`` 里一次性 ``build`` 好的检测器（如编码绕过、
        字符混淆）：每次调用再计算一次全量指纹（O(规则数) 字符串拼接）会成为
        高频路径上的固定开销（387 条规则约 9ms/次）。调用方必须自行调用
        ``build()``，否则会自动机为空、匹配结果恒为无风险。
        """
        return self._match_prebuilt(detector_name, prompt)

    def _match_prebuilt(self, detector_name: str, prompt: str) -> DetectionResult:
        # 在锁内获取引用快照，避免热加载期间读到半成品
        # （Python 引用赋值原子，且 build 完成前不替换实例属性）
        with self._lock:
            ac = self._ac
            keyword_rules = self._keyword_rules
            non_keyword_rules = self._non_keyword_rules

        matched = []
        max_score = 0

        # Aho-Corasick 批量匹配所有 keyword 规则
        if ac and keyword_rules:
            found_patterns = ac.search(prompt)
            for pattern in found_patterns:
                for rule in keyword_rules.get(pattern, []):
                    matched.append(rule.name)
                    max_score = max(max_score, rule.score)

        # 非 keyword 规则（regex 等）逐个匹配
        for rule in non_keyword_rules:
            if MatcherDispatcher.match(rule, prompt):
                matched.append(rule.name)
                max_score = max(max_score, rule.score)

        if not matched:
            return DetectionResult(
                detector=detector_name,
                risk=False,
                score=0,
                reason="No rule matched.",
                matched_rules=[],
            )

        return DetectionResult(
            detector=detector_name,
            risk=True,
            score=max_score,
            reason="Matched: " + ", ".join(matched),
            matched_rules=matched,
        )

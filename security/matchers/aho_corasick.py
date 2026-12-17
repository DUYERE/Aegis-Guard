"""Aho-Corasick 多模式匹配自动机，替代朴素 O(n*m) 子串匹配。"""

import threading
from collections import deque


class AhoCorasick:
    """Aho-Corasick 自动机，支持批量模式匹配，时间复杂度 O(n + m + z)。

    线程安全说明：
    - build() 由内部锁保护，多重检查确保并发只构建一次；
    - 构建完成后 _goto/_fail/_output 为只读，search() 可无锁并发读取；
    - add_pattern/add_patterns 仅在 RuleEngine.build 临界区内调用，外部不直接调用。
    """

    def __init__(self):
        self._goto: dict[tuple[int, str], int] = {}
        self._fail: dict[int, int] = {}
        self._output: dict[int, list[str]] = {}
        self._patterns: list[str] = []
        self._built = False
        self._build_lock = threading.Lock()

    def add_pattern(self, pattern: str) -> None:
        """添加一个模式串。仅在 build 前调用（由 RuleEngine.build 持锁保护）。"""
        node = 0
        for ch in pattern:
            key = (node, ch)
            if key not in self._goto:
                self._goto[key] = len(self._goto) + 1
            node = self._goto[key]
        self._output.setdefault(node, []).append(pattern)
        self._patterns.append(pattern)
        self._built = False

    def add_patterns(self, patterns: list[str]) -> None:
        """批量添加模式串。"""
        for p in patterns:
            self.add_pattern(p)

    def build(self) -> None:
        """构建 failure 和 output 函数（线程安全，幂等）。

        BFS 使用「节点 → 子边」邻接表，避免每个出队节点都遍历全量 _goto
        （原实现是 O(V×E)，规则集较大时首次构建/热加载会卡顿数百毫秒）。
        """
        if self._built:
            return
        with self._build_lock:
            if self._built:
                return
            queue: deque[int] = deque()
            children: dict[int, list[tuple[str, int]]] = {}

            for (n, ch), child in self._goto.items():
                if n == 0:
                    self._fail[child] = 0
                    queue.append(child)
                else:
                    children.setdefault(n, []).append((ch, child))

            while queue:
                r = queue.popleft()
                for ch, s in children.get(r, ()):
                    queue.append(s)
                    state = self._fail.get(r, 0)
                    while state != 0 and (state, ch) not in self._goto:
                        state = self._fail.get(state, 0)
                    if (state, ch) in self._goto:
                        self._fail[s] = self._goto[(state, ch)]
                    else:
                        self._fail[s] = 0
                    # 仅在合并后非空时写入 _output，避免空列表污染字典
                    # （否则 search_first 的 _output[state][0] 会 IndexError）
                    merged = self._output.get(s, []) + self._output.get(self._fail.get(s, 0), [])
                    if merged:
                        self._output[s] = merged

            self._built = True

    def search(self, text: str) -> set[str]:
        """在文本中搜索所有匹配的模式串。"""
        self.build()
        state = 0
        found: set[str] = set()
        for ch in text:
            while state != 0 and (state, ch) not in self._goto:
                state = self._fail.get(state, 0)
            if (state, ch) in self._goto:
                state = self._goto[(state, ch)]
            else:
                state = 0
            if state in self._output:
                found.update(self._output[state])
        return found

    def search_first(self, text: str) -> str | None:
        """返回第一个匹配的模式串（用于快速判断）。"""
        self.build()
        state = 0
        for ch in text:
            while state != 0 and (state, ch) not in self._goto:
                state = self._fail.get(state, 0)
            if (state, ch) in self._goto:
                state = self._goto[(state, ch)]
            else:
                state = 0
            if state in self._output:
                return self._output[state][0]
        return None

    @property
    def pattern_count(self) -> int:
        return len(self._patterns)
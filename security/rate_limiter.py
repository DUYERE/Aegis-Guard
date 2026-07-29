"""基于令牌桶算法的 IP/用户级别速率限制。"""

import time
import threading
from collections import defaultdict


class TokenBucket:
    """令牌桶：容量为 capacity，以 rate 个/秒的速率补充令牌。"""

    def __init__(self, capacity: int, rate: float):
        self.capacity = capacity
        self.rate = rate
        self.tokens = float(capacity)
        self.last_refill = time.monotonic()
        self._lock = threading.Lock()

    def _refill(self) -> None:
        now = time.monotonic()
        elapsed = now - self.last_refill
        self.tokens = min(self.capacity, self.tokens + elapsed * self.rate)
        self.last_refill = now

    def consume(self, tokens: int = 1) -> bool:
        """尝试消费 tokens 个令牌。返回 True 表示允许，False 表示限流。"""
        with self._lock:
            self._refill()
            if self.tokens >= tokens:
                self.tokens -= tokens
                return True
            return False

    @property
    def available(self) -> float:
        with self._lock:
            self._refill()
            return self.tokens


class RateLimiter:
    """多维度速率限制器，支持 IP 和 user_id 两种维度。"""

    def __init__(
        self,
        requests_per_second: int = 10,
        burst: int = 30,
        cleanup_interval: int = 300,
    ):
        self._requests_per_second = requests_per_second
        self._burst = burst
        self._buckets: dict[str, TokenBucket] = {}
        self._lock = threading.Lock()
        self._last_cleanup = time.monotonic()
        self._cleanup_interval = cleanup_interval

    def _get_bucket(self, key: str) -> TokenBucket:
        with self._lock:
            self._maybe_cleanup()
            if key not in self._buckets:
                self._buckets[key] = TokenBucket(
                    capacity=self._burst,
                    rate=self._requests_per_second,
                )
            return self._buckets[key]

    def _maybe_cleanup(self) -> None:
        now = time.monotonic()
        if now - self._last_cleanup < self._cleanup_interval:
            return
        self._last_cleanup = now
        stale = [
            k for k, b in self._buckets.items()
            if b.available >= self._burst * 0.99
        ]
        for k in stale:
            del self._buckets[k]

    def is_allowed(self, key: str, cost: int = 1) -> bool:
        """检查 key 是否允许通过。"""
        return self._get_bucket(key).consume(cost)

    def check(
        self, ip: str = "", user_id: str = "anonymous"
    ) -> dict:
        """检查 IP 和用户级别的速率限制。"""
        checks = []

        if ip:
            ip_allowed = self.is_allowed(f"ip:{ip}")
            checks.append(("ip", ip_allowed))

        if user_id and user_id != "anonymous":
            user_allowed = self.is_allowed(f"user:{user_id}")
            checks.append(("user", user_allowed))

        all_allowed = all(c[1] for c in checks) if checks else True
        return {
            "allowed": all_allowed,
            "checks": [{"scope": s, "allowed": a} for s, a in checks],
            "limit": {
                "rate": self._requests_per_second,
                "burst": self._burst,
            },
        }

    @property
    def active_buckets(self) -> int:
        with self._lock:
            return len(self._buckets)
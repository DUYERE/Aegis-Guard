import json
import logging
import os
from pathlib import Path

from rag.redactor import redact
from rag.vectorstore import ChromaVectorStoreWrapper


logger = logging.getLogger("ai-security")

# 来源屏蔽持久化文件（JSON 列表）
_BLOCKED_SOURCES_FILE = Path(
    os.getenv("BLOCKED_SOURCES_FILE", str(Path(__file__).parent.parent / "data" / "blocked_sources.json"))
)


class SecureRetriever:
    """基于 LlamaIndex + ChromaDB 的安全知识库检索器。"""

    MIN_TRUST_SCORE = 0.3

    def __init__(
        self,
        store: ChromaVectorStoreWrapper,
        blocked_sources_file: str | Path | None = None,
    ):
        self.store = store
        self._blocked_sources_file = Path(blocked_sources_file) if blocked_sources_file else _BLOCKED_SOURCES_FILE
        self.blocked_sources: set[str] = set()
        self._load_blocked_sources()

    def _load_blocked_sources(self) -> None:
        """启动时从持久化文件加载已屏蔽的来源。"""
        try:
            if self._blocked_sources_file.exists():
                data = json.loads(self._blocked_sources_file.read_text(encoding="utf-8"))
                if isinstance(data, list):
                    self.blocked_sources = {str(s) for s in data}
                    logger.info("Loaded %d blocked sources from %s", len(self.blocked_sources), self._blocked_sources_file)
        except Exception as e:
            logger.warning("Failed to load blocked sources: %s", e)

    def _save_blocked_sources(self) -> None:
        """将屏蔽来源列表持久化到文件。"""
        try:
            self._blocked_sources_file.parent.mkdir(parents=True, exist_ok=True)
            self._blocked_sources_file.write_text(
                json.dumps(sorted(self.blocked_sources), ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
        except Exception as e:
            logger.warning("Failed to save blocked sources: %s", e)

    def ingest(self, content: str, source: str = "upload", redact_sensitive: bool = True,
               trusted: bool = False) -> dict:
        if source in self.blocked_sources:
            return {
                "ingested": False,
                "reason": f"Source '{source}' is blocked.",
            }

        # 入库前对内容进行敏感数据脱敏（身份证/AKSK/手机号/邮箱/私钥等）
        # 知识性短号（如 110/120/911）不在脱敏规则范围内，不会被误处理
        redaction_stats = {"total_redactions": 0, "by_rule": {}, "redacted": False}
        if redact_sensitive and content:
            content, redaction_stats = redact(content)
            if redaction_stats["redacted"]:
                logger.info(
                    "RAG ingest redacted %d sensitive items from source='%s': %s",
                    redaction_stats["total_redactions"], source, redaction_stats["by_rule"]
                )

        result = self.store.add_documents(content, source, trusted=trusted)
        # 将脱敏统计附加到入库结果，供上游路由透传给前端
        if isinstance(result, dict):
            result["redaction"] = redaction_stats
        return result

    def retrieve(
        self, query: str, top_k: int = 5,
        source: str | None = None,
        min_trust: float | None = None,
        max_trust: float | None = None,
    ) -> dict:
        results = self.store.search(
            query,
            top_k=top_k,
            min_trust=min_trust if min_trust is not None else self.MIN_TRUST_SCORE,
            source_filter=source,
            max_trust=max_trust,
        )
        filtered = [
            r for r in results
            if r["source"] not in self.blocked_sources
        ]
        return {
            "query": query,
            "results": filtered,
            "total_in_store": self.store.size,
        }

    def block_source(self, source: str) -> None:
        """屏蔽来源并持久化，重启后仍生效。"""
        if source not in self.blocked_sources:
            self.blocked_sources.add(source)
            self._save_blocked_sources()
            logger.info("Blocked source '%s' and persisted", source)

    def unblock_source(self, source: str) -> bool:
        """解除屏蔽并持久化。返回是否实际解除。"""
        if source in self.blocked_sources:
            self.blocked_sources.discard(source)
            self._save_blocked_sources()
            logger.info("Unblocked source '%s'", source)
            return True
        return False

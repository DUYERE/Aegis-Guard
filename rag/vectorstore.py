import os
import logging
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import List, Sequence

import chromadb
from chromadb.config import Settings as ChromaSettings

from llama_index.core import (
    VectorStoreIndex,
    Settings,
    Document,
)
from llama_index.core.embeddings import BaseEmbedding
from llama_index.core.node_parser import SentenceSplitter

logger = logging.getLogger("ai-security")
from llama_index.vector_stores.chroma import ChromaVectorStore

from rag.document_scanner import DocumentScanner
from core.config_store import get_setting

CHROMA_PATH = Path(__file__).parent.parent / "data" / "chroma"

# 中文 Embedding 模型配置（可通过配置中心 / 环境变量覆盖；UI 修改后重启生效）
# 默认 bge-small-zh-v1.5（~100MB，512 维）；需要更高精度可改为 bge-base-zh-v1.5 / bge-m3。
EMBEDDING_MODEL = get_setting("EMBEDDING_MODEL", env_var="EMBEDDING_MODEL") or "BAAI/bge-small-zh-v1.5"
EMBEDDING_DEVICE = get_setting("EMBEDDING_DEVICE", env_var="EMBEDDING_DEVICE") or "cpu"


# 模块级单例：ChromaDB 与 LlamaIndex 共享同一个模型实例，避免重复加载
# 此前同时存在 SentenceTransformerEmbeddingFunction 和 _BgeM3Embedding 两个实例，
# 各自独立加载 bge-m3，导致内存占用翻倍（~4.6GB），现已合并为单例
_BGE_M3_MODEL = None
_BGE_M3_LOAD_LOCK = threading.Lock()

# Embedding 模型白名单：EMBEDDING_MODEL 可由管理员在配置中心修改，
# 若允许任意 HF 仓库名，配合 torch.load / trust_remote_code 会引入任意代码执行风险。
# 仅允许以下受信任的中文向量模型，其余值回退默认模型。
_ALLOWED_EMBEDDING_MODELS = {
    "BAAI/bge-m3",
    "BAAI/bge-small-zh-v1.5",
    "BAAI/bge-base-zh-v1.5",
}


def _resolve_embedding_model_name() -> str:
    name = (EMBEDDING_MODEL or "BAAI/bge-small-zh-v1.5").strip()
    if name not in _ALLOWED_EMBEDDING_MODELS:
        logger.warning(
            "EMBEDDING_MODEL=%r 不在受信任模型白名单中，已回退为 BAAI/bge-small-zh-v1.5", name
        )
        return "BAAI/bge-small-zh-v1.5"
    return name


@contextmanager
def _temporary_torch_load_bypass():
    """仅在加载受信任白名单模型期间临时绕过 transformers 的 torch.load 安全检查，
    加载结束立即恢复原函数，不再全局永久关闭该安全检查。"""
    import transformers.utils.import_utils as _tf_utils
    import transformers.modeling_utils as _tf_model
    orig_utils = getattr(_tf_utils, "check_torch_load_is_safe", None)
    orig_model = getattr(_tf_model, "check_torch_load_is_safe", None)
    _tf_utils.check_torch_load_is_safe = lambda: None
    _tf_model.check_torch_load_is_safe = lambda: None
    try:
        yield
    finally:
        if orig_utils is not None:
            _tf_utils.check_torch_load_is_safe = orig_utils
        if orig_model is not None:
            _tf_model.check_torch_load_is_safe = orig_model


def _get_bge_m3_model():
    """延迟加载并全局共享 Embedding 模型实例（兼容旧函数名）。"""
    global _BGE_M3_MODEL
    if _BGE_M3_MODEL is not None:
        return _BGE_M3_MODEL
    with _BGE_M3_LOAD_LOCK:
        if _BGE_M3_MODEL is not None:
            return _BGE_M3_MODEL
        # HF_HUB_OFFLINE 已在 config.py 启动阶段根据本地缓存状态设置，此处无需重复。
        # bge-m3 仅有 pytorch_model.bin（无 safetensors 格式），transformers 5.x
        # 因 CVE-2025-32434 要求 torch>=2.6 才能 torch.load。仅在受信任白名单模型
        # 且确实触发该检查时才临时绕过，并关闭 trust_remote_code（bge-m3 为标准架构）。
        from sentence_transformers import SentenceTransformer
        model_name = _resolve_embedding_model_name()
        try:
            _BGE_M3_MODEL = SentenceTransformer(
                model_name,
                device=EMBEDDING_DEVICE,
                trust_remote_code=False,
            )
        except Exception as exc:
            msg = str(exc)
            needs_bypass = any(k in msg for k in (
                "CVE-2025-32434", "torch>=2.6", "check_torch_load_is_safe", "torch.load",
            ))
            if not needs_bypass or model_name not in _ALLOWED_EMBEDDING_MODELS:
                raise
            logger.warning(
                "加载受信任模型 %s 时触发 transformers torch.load 版本检查，临时绕过后重试: %s",
                model_name, exc,
            )
            with _temporary_torch_load_bypass():
                _BGE_M3_MODEL = SentenceTransformer(
                    model_name,
                    device=EMBEDDING_DEVICE,
                    trust_remote_code=False,
                )
    return _BGE_M3_MODEL


class _SharedBgeM3ChromaEF:
    """ChromaDB EmbeddingFunction 适配器：复用全局 bge-m3 单例。

    替代 chromadb.utils.embedding_functions.SentenceTransformerEmbeddingFunction，
    后者会独立创建 SentenceTransformer 实例，导致模型重复加载。
    本类将所有 embedding 请求委托给 _get_bge_m3_model() 单例，
    与 LlamaIndex 的 _BgeM3Embedding 共享同一份模型权重。

    name() 返回 "sentence_transformer" 以与 chromadb 内置 EF 名字一致，
    避免历史 collection（旧版用 SentenceTransformerEmbeddingFunction 创建）
    在 validate_embedding_function_conflict_on_get 校验时报错。
    """

    def __call__(self, input: Sequence[str]) -> List[List[float]]:
        model = _get_bge_m3_model()
        # normalize_embeddings=True 与 LlamaIndex 侧保持一致，确保 cosine 相似度可比
        vecs = model.encode(list(input), normalize_embeddings=True)
        return vecs.tolist()

    # ChromaDB 1.5.x 兼容：validate_embedding_function_conflict_on_get
    # 会调用 ef.name() 校验是否与历史 collection 一致，必须是方法而非属性。
    # 返回 "sentence_transformer" 与 chromadb 内置 SentenceTransformerEmbeddingFunction
    # 的 name() 一致，便于复用历史 collection（旧版用内置 EF 创建）。
    def name(self) -> str:
        return "sentence_transformer"


class _BgeM3Embedding(BaseEmbedding):
    """使用 BAAI/bge-m3 中文 Embedding 模型，适配 LlamaIndex BaseEmbedding。

    bge-m3 输出 1024 维向量，支持中英文等多语言，适合中文安全知识库场景。
    模型实例通过模块级单例共享，避免重复加载。
    注意：不能将模型实例作为类属性 `_model`，否则 Pydantic 会将其当作 ModelPrivateAttr。
    """

    @classmethod
    def class_name(cls) -> str:
        return "BgeM3Embedding"

    def _get_text_embedding(self, text: str) -> List[float]:
        model = _get_bge_m3_model()
        vec = model.encode(text, normalize_embeddings=True)
        return vec.tolist()

    def _get_query_embedding(self, query: str) -> List[float]:
        model = _get_bge_m3_model()
        vec = model.encode(query, normalize_embeddings=True)
        return vec.tolist()

    async def _aget_text_embedding(self, text: str) -> List[float]:
        return self._get_text_embedding(text)

    async def _aget_query_embedding(self, query: str) -> List[float]:
        return self._get_query_embedding(query)


class ChromaVectorStoreWrapper:
    """基于 LlamaIndex + ChromaDB 的持久化向量存储，集成文档安全扫描。"""

    def __init__(self, collection_name: str = "rag_docs", llm=None):
        os.makedirs(str(CHROMA_PATH), exist_ok=True)

        self._client = chromadb.PersistentClient(
            path=str(CHROMA_PATH),
            settings=ChromaSettings(anonymized_telemetry=False),
        )
        # ChromaDB embedding function：复用全局 bge-m3 单例，不再独立加载模型
        # 此前使用 embedding_functions.SentenceTransformerEmbeddingFunction 会
        # 独立创建 SentenceTransformer 实例，与 LlamaIndex 侧的 _BgeM3Embedding
        # 各加载一份 ~2.3GB 模型，导致内存翻倍。现在两者共享同一实例。
        self._ef = _SharedBgeM3ChromaEF()
        self._chroma_collection = self._client.get_or_create_collection(
            name=collection_name,
            metadata={"hnsw:space": "cosine"},
            embedding_function=self._ef,
        )
        # 传入 LLM 实例以启用三层融合检测的 L3 复核
        # 不传时仅使用 L1+L2（规则 + 上下文启发式）
        self._scanner = DocumentScanner(llm=llm)

        # 配置 LlamaIndex 全局 Settings — 使用同一个 bge-m3 模型
        Settings.embed_model = _BgeM3Embedding()
        Settings.node_parser = SentenceSplitter(
            chunk_size=500,
            chunk_overlap=50,
        )

        self._vector_store = ChromaVectorStore(
            chroma_collection=self._chroma_collection,
        )
        self._index: VectorStoreIndex | None = None
        # 来源统计缓存：get_sources() 全量拉取 metadatas 并聚合，重复调用时走缓存
        # 在 add_documents / delete_by_id / delete_by_source / clear 时失效
        self._sources_cache: list[dict] | None = None

    def _get_index(self) -> VectorStoreIndex:
        if self._index is None:
            self._index = VectorStoreIndex.from_vector_store(
                vector_store=self._vector_store,
            )
        return self._index

    def add_documents(
        self, content: str, source: str = "upload", trusted: bool = False
    ) -> dict:
        """写入文档。

        trusted 只能由服务端内部种子/运维脚本显式传入，绝不能来自 HTTP 请求体、
        文件名或客户端可控的 source；否则会重现“按 source 名跳过扫描”的绕过。
        """
        if trusted:
            scan_result = {"trust_score": 1.0, "action": "ALLOW", "findings": []}
        else:
            scan_result = self._scanner.scan(content, source)
            if scan_result["action"] == "BLOCK":
                return {
                    "ingested": False,
                    "scan": scan_result,
                    "reason": "Document blocked due to high risk.",
                }

        doc = Document(
            text=content,
            metadata={
                "source": source,
                "trust_score": scan_result["trust_score"],
            },
        )

        index = self._get_index()
        nodes = Settings.node_parser.get_nodes_from_documents([doc])
        for node in nodes:
            node.metadata["source"] = source
            node.metadata["trust_score"] = scan_result["trust_score"]

        index.insert_nodes(nodes)
        self._index = index
        self._sources_cache = None  # 失效来源统计缓存

        return {
            "ingested": True,
            "chunks_added": len(nodes),
            "scan": scan_result,
        }

    def search(
        self,
        query: str,
        top_k: int = 5,
        min_trust: float = 0.0,
        source_filter: str | None = None,
        max_trust: float | None = None,
    ) -> list[dict]:
        index = self._get_index()
        retriever = index.as_retriever(similarity_top_k=top_k)
        nodes = retriever.retrieve(query)

        docs = []
        for node in nodes:
            trust = node.metadata.get("trust_score", 1.0)
            source = node.metadata.get("source", "unknown")

            if trust < min_trust:
                continue
            if max_trust is not None and trust > max_trust:
                continue
            if source_filter is not None and source != source_filter:
                continue

            docs.append({
                "chunk_id": node.node_id,
                "content": node.text,
                "source": source,
                "trust_score": trust,
                "similarity": round(node.score or 0.0, 4),
            })
        return docs

    def get_by_id(self, chunk_id: str) -> dict | None:
        """根据 chunk_id 获取单个文档详情。"""
        try:
            result = self._chroma_collection.get(
                ids=[chunk_id],
                include=["documents", "metadatas"],
            )
        except Exception as e:
            logger.error("ChromaDB get_by_id failed (chunk_id=%s): %s", chunk_id, e, exc_info=True)
            return None
        ids = result.get("ids", [])
        if not ids:
            return None
        meta = result.get("metadatas", [{}])[0] or {}
        content = result.get("documents", [""])[0] or ""
        return {
            "chunk_id": ids[0],
            "content": content,
            "content_preview": content[:200] if len(content) > 200 else content,
            "content_length": len(content),
            "source": meta.get("source", "unknown"),
            "trust_score": meta.get("trust_score", 1.0),
        }

    def get_all(self, source: str | None = None, limit: int = 200) -> list[dict]:
        """获取所有文档列表，支持按来源过滤。

        不拉取 embeddings（列表场景未使用，避免无谓的大数据传输）。
        """
        if source:
            result = self._chroma_collection.get(
                where={"source": source},
                limit=limit,
                include=["documents", "metadatas"],
            )
        else:
            result = self._chroma_collection.get(
                limit=limit,
                include=["documents", "metadatas"],
            )
        docs = []
        for i, doc_id in enumerate(result.get("ids", [])):
            meta = result.get("metadatas", [{}])[i] if i < len(result.get("metadatas", [])) else {}
            content = result.get("documents", [""])[i] if i < len(result.get("documents", [])) else ""
            docs.append({
                "chunk_id": doc_id,
                "content": content,
                "content_preview": content[:200] if len(content) > 200 else content,
                "content_length": len(content),
                "source": meta.get("source", "unknown"),
                "trust_score": meta.get("trust_score", 1.0),
            })
        return docs

    def get_sources(self) -> list[dict]:
        """获取所有来源及其文档数量统计。

        结果缓存在 _sources_cache，避免每次切换标签都全量拉取 metadatas。
        缓存在 add_documents / delete_by_id / delete_by_source / clear 时失效。
        """
        if self._sources_cache is not None:
            return self._sources_cache
        result = self._chroma_collection.get(limit=10000, include=["metadatas"])
        source_counts: dict[str, dict] = {}
        for i, meta in enumerate(result.get("metadatas", [])):
            src = meta.get("source", "unknown")
            if src not in source_counts:
                source_counts[src] = {"source": src, "count": 0, "avg_trust": 0.0, "trust_sum": 0.0}
            source_counts[src]["count"] += 1
            source_counts[src]["trust_sum"] += meta.get("trust_score", 1.0)
        for s in source_counts.values():
            s["avg_trust"] = round(s["trust_sum"] / s["count"], 3) if s["count"] > 0 else 0.0
            del s["trust_sum"]
        self._sources_cache = sorted(source_counts.values(), key=lambda x: x["count"], reverse=True)
        return self._sources_cache

    def delete_by_id(self, chunk_id: str) -> bool:
        """删除指定文档。"""
        try:
            self._chroma_collection.delete(ids=[chunk_id])
            self._index = None
            self._sources_cache = None
            return True
        except Exception as e:
            logger.error("ChromaDB delete_by_id failed (chunk_id=%s): %s", chunk_id, e, exc_info=True)
            return False

    def delete_by_source(self, source: str) -> int:
        """删除指定来源的所有文档。返回删除数量。"""
        # 只拉取 metadatas（不拉 documents），比默认 include 快约 10ms
        result = self._chroma_collection.get(where={"source": source}, limit=10000, include=["metadatas"])
        ids = result.get("ids", [])
        if ids:
            self._chroma_collection.delete(ids=ids)
            self._index = None
            self._sources_cache = None
        return len(ids)

    def clear(self) -> None:
        all_ids = self._chroma_collection.get()["ids"]
        if all_ids:
            self._chroma_collection.delete(ids=all_ids)
        self._index = None
        self._sources_cache = None

    @property
    def size(self) -> int:
        return self._chroma_collection.count()
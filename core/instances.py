"""全局单例对象集中管理。

避免在 app.py 中散落定义，方便路由模块按需导入。
- LLM / Pipeline / RateLimiter / ToolPolicy：启动时即创建（轻量）
- Retriever：延迟初始化（首次 RAG 请求时才创建，避免启动时加载 bge-m3 拖慢启动）
"""
from __future__ import annotations

import asyncio
import logging
import threading
from typing import Optional

from config import Config
from agent.tool_policy import ToolPolicyEngine
from security.pipeline import SecurityPipeline
from security.ops.rate_limiter import RateLimiter
from core.config_store import get_setting

# ── 日志器 ──────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.DEBUG if Config.DEBUG else logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger("ai-security")

# 屏蔽第三方库的 INFO 级别请求/版本检查日志：
# - httpx：每次 HTTP 请求都会输出 "HTTP Request: GET https://huggingface.co/..."
# - huggingface_hub：加载 bge-m3 时会联网检查模型版本、逐一探测可选文件（大量 404 是正常的）
# - sentence_transformers：模型加载/初始化的详细日志
# 调高到 WARNING 后，只有警告和错误才会输出，控制台清爽很多。
for _lib in ("httpx", "huggingface_hub", "sentence_transformers", "urllib3"):
    logging.getLogger(_lib).setLevel(logging.WARNING)

# ── 主事件循环引用（lifespan 中赋值） ─────────────────────────
_event_loop: Optional[asyncio.AbstractEventLoop] = None

# ── 单例锁（double-check locking，防止并发首访问重复创建） ────
# 特别保护 get_retriever()：bge-m3 模型 2.3GB，并发创建会内存翻倍甚至 OOM
_llm_lock = threading.Lock()
_pipeline_lock = threading.Lock()
_rules_pipeline_lock = threading.Lock()
_tool_policy_lock = threading.Lock()
_rate_limiter_lock = threading.Lock()
_retriever_lock = threading.Lock()

# ── LLM 客户端（延迟初始化） ────────────────────────────────
# 无 API Key 时不创建客户端，避免启动报错；LLM 相关功能降级为规则引擎
_llm = None


def get_llm():
    """延迟获取 LLM 客户端单例。

    统一走 llm_provider 的 DB 优先 + env 回退路径，避免双轨配置不一致。
    无可用配置时返回 None（降级模式，仅规则引擎生效）。
    """
    global _llm
    if _llm is None:
        with _llm_lock:
            if _llm is None:  # double-check
                try:
                    from core.llm_provider import get_llm_for_context
                    _llm = get_llm_for_context("scan")
                except RuntimeError:
                    # LLM 未配置，降级模式
                    _llm = None
                except Exception:
                    _llm = None
    return _llm


# ── 安全扫描流水线 ───────────────────────────────────────────
# L-1 修复：延迟初始化，避免在 init_db() 之前（如 CLI 脚本/测试直接 import）
# 访问 DB (get_setting) 导致表不存在异常。首次调用 get_pipeline() 时创建。
_pipeline = None


def get_pipeline():
    """获取 SecurityPipeline 单例（延迟初始化，保障 init_db 先执行）。

    FEATURE_LLM_JUDGE=false 时强制使用 rules-only pipeline，避免每次 /scan
    都触发一次模型调用；Agent 自身的模型调用不受影响。
    """
    global _pipeline
    if _pipeline is None:
        with _pipeline_lock:
            if _pipeline is None:  # double-check
                from core.features import feature_enabled
                llm = get_llm() if feature_enabled("FEATURE_LLM_JUDGE", True) else None
                _pipeline = SecurityPipeline(llm)
    return _pipeline


# ── 规则-only 扫描流水线（网关快路径） ────────────────────────
# 网关默认不应因为 LLM Judge 把每个请求拖慢数秒；这里单独维护一个
# 不持有 LLM 的流水线，规则、阈值与主流水线保持一致。
_rules_pipeline = None


def get_rules_pipeline():
    """获取不启用 LLM Judge 的 SecurityPipeline 单例。"""
    global _rules_pipeline
    if _rules_pipeline is None:
        with _rules_pipeline_lock:
            if _rules_pipeline is None:  # double-check
                _rules_pipeline = SecurityPipeline(None)
    return _rules_pipeline


# ── 工具策略引擎 ─────────────────────────────────────────────
_tool_policy = None


def get_tool_policy():
    """获取 ToolPolicyEngine 单例（延迟初始化）。"""
    global _tool_policy
    if _tool_policy is None:
        with _tool_policy_lock:
            if _tool_policy is None:  # double-check
                _tool_policy = ToolPolicyEngine()
    return _tool_policy


# ── 速率限制器 ───────────────────────────────────────────────
# 速率上限优先读配置中心（UI 修改后重启生效），回退到 Config / 环境变量
_rate_limiter = None


def get_rate_limiter():
    """获取 RateLimiter 单例（延迟初始化）。"""
    global _rate_limiter
    if _rate_limiter is None:
        with _rate_limiter_lock:
            if _rate_limiter is None:  # double-check
                _rate_limiter = RateLimiter(
                    requests_per_second=int(get_setting("RATE_LIMIT", env_var="RATE_LIMIT") or Config.RATE_LIMIT),
                    burst=int(get_setting("RATE_BURST", env_var="RATE_BURST") or Config.RATE_BURST),
                )
    return _rate_limiter

# ── RAG 安全检索器（延迟初始化） ──────────────────────────────
# bge-m3 模型加载耗时 10-30 秒，首次 RAG 请求时才创建，不阻塞应用启动
# 必须加锁：并发首访问会同时加载 2.3GB 模型，导致内存翻倍甚至 OOM
_retriever = None
_test_retriever = None


def get_retriever():
    """延迟获取 RAG 检索器单例。首次调用时初始化 ChromaDB + bge-m3 模型。

    FEATURE_RAG=false 时直接拒绝，避免导入 chromadb / llama-index / torch，
    也避免误触发 2.3GB 嵌入模型加载。
    """
    global _retriever
    from core.features import feature_enabled
    if not feature_enabled("FEATURE_RAG", False):
        raise RuntimeError("RAG 功能已关闭（FEATURE_RAG=false）；仅防护模式无需安装 Chroma。")
    if _retriever is None:
        with _retriever_lock:
            if _retriever is None:  # double-check
                from rag.vectorstore import ChromaVectorStoreWrapper
                from rag.retriever import SecureRetriever
                _retriever = SecureRetriever(ChromaVectorStoreWrapper(llm=get_llm()))
    return _retriever


def get_test_retriever():
    """RAG 验证靶场专用检索器，使用独立 collection 与独立屏蔽来源文件。

    测试文档不会进入生产 `rag_docs`，也不会被 Agent 的 `rag_query` 检索到。
    """
    global _test_retriever
    from pathlib import Path
    from core.features import feature_enabled
    if not feature_enabled("FEATURE_RAG", False):
        raise RuntimeError("RAG 功能已关闭（FEATURE_RAG=false）；仅防护模式无需安装 Chroma。")
    if _test_retriever is None:
        with _retriever_lock:
            if _test_retriever is None:  # double-check
                from rag.vectorstore import ChromaVectorStoreWrapper
                from rag.retriever import SecureRetriever
                blocked_file = Path(__file__).resolve().parent.parent / "data" / "blocked_sources_test.json"
                _test_retriever = SecureRetriever(
                    ChromaVectorStoreWrapper(collection_name="rag_test_docs", llm=get_llm()),
                    blocked_sources_file=blocked_file,
                )
    return _test_retriever


# ── Dashboard 30 秒缓存 ──────────────────────────────────────
_dashboard_cache: dict = {"entries": {}, "ttl": 30}


def set_event_loop(loop: asyncio.AbstractEventLoop) -> None:
    """lifespan 启动时调用，记录主事件循环。"""
    global _event_loop
    _event_loop = loop


def get_event_loop() -> Optional[asyncio.AbstractEventLoop]:
    return _event_loop


def get_dashboard_cache() -> dict:
    return _dashboard_cache

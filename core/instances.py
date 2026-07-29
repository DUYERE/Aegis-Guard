"""全局单例对象集中管理。

避免在 app.py 中散落定义，方便路由模块按需导入。
- LLM / Pipeline / RateLimiter / ToolPolicy：启动时即创建（轻量）
- Retriever：延迟初始化（首次 RAG 请求时才创建，避免启动时加载 bge-m3 拖慢启动）
"""
from __future__ import annotations

import asyncio
import logging
import time as _time
from typing import Optional

from langchain_openai import ChatOpenAI

from config import Config
from agent.tool_policy import ToolPolicyEngine
from security.pipeline import SecurityPipeline
from security.rate_limiter import RateLimiter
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

# ── LLM 客户端（延迟初始化） ────────────────────────────────
# 无 API Key 时不创建客户端，避免启动报错；LLM 相关功能降级为规则引擎
_llm = None


def get_llm():
    """延迟获取 LLM 客户端单例。无 API Key 时返回 None（降级模式）。"""
    global _llm
    if _llm is None and Config.LLM_ENABLED:
        _llm = ChatOpenAI(
            model=Config.MODEL_NAME,
            api_key=Config.DASHSCOPE_API_KEY,
            base_url=Config.DASHSCOPE_BASE_URL,
            streaming=True,
        )
    return _llm


# ── 安全扫描流水线 ───────────────────────────────────────────
# L-1 修复：延迟初始化，避免在 init_db() 之前（如 CLI 脚本/测试直接 import）
# 访问 DB (get_setting) 导致表不存在异常。首次调用 get_pipeline() 时创建。
_pipeline = None


def get_pipeline():
    """获取 SecurityPipeline 单例（延迟初始化，保障 init_db 先执行）。"""
    global _pipeline
    if _pipeline is None:
        _pipeline = SecurityPipeline(get_llm())
    return _pipeline


# ── 工具策略引擎 ─────────────────────────────────────────────
_tool_policy = None


def get_tool_policy():
    """获取 ToolPolicyEngine 单例（延迟初始化）。"""
    global _tool_policy
    if _tool_policy is None:
        _tool_policy = ToolPolicyEngine()
    return _tool_policy


# ── 速率限制器 ───────────────────────────────────────────────
# 速率上限优先读配置中心（UI 修改后重启生效），回退到 Config / 环境变量
_rate_limiter = None


def get_rate_limiter():
    """获取 RateLimiter 单例（延迟初始化）。"""
    global _rate_limiter
    if _rate_limiter is None:
        _rate_limiter = RateLimiter(
            requests_per_second=int(get_setting("RATE_LIMIT", env_var="RATE_LIMIT") or Config.RATE_LIMIT),
            burst=int(get_setting("RATE_BURST", env_var="RATE_BURST") or Config.RATE_BURST),
        )
    return _rate_limiter

# ── RAG 安全检索器（延迟初始化） ──────────────────────────────
# bge-m3 模型加载耗时 10-30 秒，首次 RAG 请求时才创建，不阻塞应用启动
_retriever = None


def get_retriever():
    """延迟获取 RAG 检索器单例。首次调用时初始化 ChromaDB + bge-m3 模型。"""
    global _retriever
    if _retriever is None:
        from rag.vectorstore import ChromaVectorStoreWrapper
        from rag.retriever import SecureRetriever
        _retriever = SecureRetriever(ChromaVectorStoreWrapper(llm=get_llm()))
    return _retriever


# ── Dashboard 30 秒缓存 ──────────────────────────────────────
_dashboard_cache: dict = {"data": None, "timestamp": 0.0, "ttl": 30}


def set_event_loop(loop: asyncio.AbstractEventLoop) -> None:
    """lifespan 启动时调用，记录主事件循环。"""
    global _event_loop
    _event_loop = loop


def get_event_loop() -> Optional[asyncio.AbstractEventLoop]:
    return _event_loop


def get_dashboard_cache() -> dict:
    return _dashboard_cache

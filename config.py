import os
import re
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()


def _apply_proxy() -> None:
    """从环境变量 HTTP_PROXY/HTTPS_PROXY 设置代理。"""
    http_proxy = os.getenv("HTTP_PROXY") or os.getenv("http_proxy")
    https_proxy = os.getenv("HTTPS_PROXY") or os.getenv("https_proxy")
    if http_proxy:
        os.environ["HTTP_PROXY"] = http_proxy
        os.environ["http_proxy"] = http_proxy
    if https_proxy:
        os.environ["HTTPS_PROXY"] = https_proxy
        os.environ["https_proxy"] = https_proxy


_apply_proxy()


def _maybe_enable_hf_offline() -> None:
    """bge-m3 已在本地缓存时，提前启用 HF_HUB_OFFLINE 跳过联网验证。

    必须在 huggingface_hub / sentence_transformers 被 import 之前执行：
    huggingface_hub 的 httpx client 在模块导入时即创建，运行时再设环境变量
    无法影响已创建的 client。在防火墙/断网环境下，联网 HEAD 验证会触发
    WinError 10013，重试耗尽后 client 被关闭，最终 RuntimeError:
    Cannot send a request, as the client has been closed —— RAG 文档注入
    因此返回 500。

    若显式设置 HF_HUB_OFFLINE=0（如 Docker 首次部署需联网下载），尊重该配置。
    """
    if os.getenv("HF_HUB_OFFLINE", "0") == "1":
        return  # 已显式启用
    # 配置中心可覆盖 Embedding 模型名，未配置时默认 bge-small-zh-v1.5
    model_id = os.getenv("EMBEDDING_MODEL", "BAAI/bge-small-zh-v1.5")
    hf_home = (
        os.getenv("HF_HOME")
        or os.getenv("TRANSFORMERS_CACHE")
        or os.path.join(os.path.expanduser("~"), ".cache", "huggingface")
    )
    repo_dir = "models--" + re.sub(r"[^A-Za-z0-9._-]", "--", model_id).replace("/", "--")
    snapshots = Path(hf_home) / "hub" / repo_dir / "snapshots"
    if snapshots.is_dir() and any(snapshots.iterdir()):
        os.environ["HF_HUB_OFFLINE"] = "1"
        os.environ["TRANSFORMERS_OFFLINE"] = "1"


_maybe_enable_hf_offline()


class Config:
    HOST = os.getenv("HOST", "127.0.0.1")
    PORT = int(os.getenv("PORT", "8989"))
    # 默认 False（生产安全），开发时在 .env 中显式 DEBUG=True
    DEBUG = os.getenv("DEBUG", "False").lower() in ("true", "1", "yes")

    # ── LLM 配置（通用，支持所有供应商） ──
    # 优先使用 LLM_* 通用变量；未设置时回退到旧的 DASHSCOPE_* 变量（向后兼容）
    LLM_PROVIDER = os.getenv("LLM_PROVIDER") or os.getenv("DASHSCOPE_PROVIDER", "Qwen（百炼）")
    LLM_API_KEY = os.getenv("LLM_API_KEY") or os.getenv("DASHSCOPE_API_KEY", "")
    LLM_BASE_URL = os.getenv("LLM_BASE_URL") or os.getenv("DASHSCOPE_BASE_URL", "")
    LLM_MODEL_NAME = os.getenv("LLM_MODEL_NAME") or os.getenv("MODEL_NAME", "qwen-plus")

    DATABASE_URL = os.getenv(
        "DATABASE_URL",
        "sqlite:///./data/platform.db",
    )

    # 占位符检测：排除示例/占位 Key，避免误判为已配置
    _PLACEHOLDER_KEYS = {
        "",
        "your-api-key-here",
        "your-dashscope-api-key-here",
        "your_api_key_here",
        "sk-your-api-key",
        "placeholder",
    }
    LLM_ENABLED = bool(LLM_API_KEY) and LLM_API_KEY.strip().lower() not in _PLACEHOLDER_KEYS

    # 速率限制
    RATE_LIMIT = int(os.getenv("RATE_LIMIT", "10"))
    RATE_BURST = int(os.getenv("RATE_BURST", "30"))

    # CORS 配置：默认收紧为本地开发白名单，生产环境应在 .env 显式配置
    # 注意：包含 "*" 时强制不允许 credentials（浏览器规范也禁止此组合）
    CORS_ORIGINS = [
        o.strip() for o in os.getenv(
            "CORS_ORIGINS", "http://localhost:8989,http://127.0.0.1:8989"
        ).split(",") if o.strip()
    ]
    # 仅当显式配置 CORS_ALLOW_CREDENTIALS=True 且不含通配 "*" 时才允许携带凭据
    _has_wildcard = "*" in CORS_ORIGINS
    CORS_ALLOW_CREDENTIALS = (
        os.getenv("CORS_ALLOW_CREDENTIALS", "false").lower() in ("true", "1", "yes")
        and not _has_wildcard
    )

    # 注：RAG Embedding 模型配置（EMBEDDING_MODEL / EMBEDDING_DEVICE）已统一走
    # core/config_store.py 的 system_settings 表（运行时可变），不再在此声明静态属性。

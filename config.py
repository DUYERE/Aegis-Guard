import os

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

    # 向后兼容别名（外部代码可能仍引用 DASHSCOPE_*）
    DASHSCOPE_API_KEY = LLM_API_KEY
    DASHSCOPE_BASE_URL = LLM_BASE_URL
    MODEL_NAME = LLM_MODEL_NAME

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

    # RAG 中文 Embedding 模型配置（BAAI/bge-m3，1024 维）
    EMBEDDING_MODEL = os.getenv("EMBEDDING_MODEL", "BAAI/bge-m3")
    EMBEDDING_DEVICE = os.getenv("EMBEDDING_DEVICE", "cpu")

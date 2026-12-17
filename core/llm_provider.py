"""LLM 配置提供器：动态获取模型配置。

配置优先级：
  1. 数据库中启用的配置（通过前端管理）
  2. 环境变量（LLM_* 或 DASHSCOPE_*，适用于 Docker / 无前端场景）
  3. 无可用配置时返回空配置，调用方自行处理降级

Docker 部署建议：
  - 通过环境变量注入：LLM_PROVIDER / LLM_API_KEY / LLM_BASE_URL / LLM_MODEL_NAME
  - 或部署后通过前端「大模型配置」页面添加

模型选择机制：
  - 每个上下文（scan / agent）独立维护当前选中的模型 ID
  - 通过 set_active_model_for_context / get_active_model_for_context 管理
  - 前端模型选择器调用 /llm/active-model 接口切换
"""
from __future__ import annotations
import threading

from config import Config
from database.models import LLMConfig, SessionLocal, SystemSetting

# ── 上下文模型选择（按 scan / agent 独立维护，持久化到 DB） ─────
# 内存缓存仅作加速；写入即落库，保证多实例部署一致。
# 缓存 key 前缀，避免与其他系统设置冲突。
_ACTIVE_MODEL_PREFIX = "active_model:"
_active_models_cache: dict[str, int | None] = {}
_active_models_lock = threading.Lock()
_active_models_loaded = False


def _load_active_models_from_db() -> None:
    """从数据库加载所有 active_model:* 设置到内存缓存（仅加载一次）。"""
    global _active_models_loaded
    if _active_models_loaded:
        return
    with _active_models_lock:
        if _active_models_loaded:
            return
        try:
            db = SessionLocal()
            try:
                rows = db.query(SystemSetting).filter(
                    SystemSetting.key.like(f"{_ACTIVE_MODEL_PREFIX}%")
                ).all()
                for row in rows:
                    ctx = row.key[len(_ACTIVE_MODEL_PREFIX):]
                    if row.value:
                        try:
                            _active_models_cache[ctx] = int(row.value)
                        except (ValueError, TypeError):
                            _active_models_cache[ctx] = None
                    else:
                        _active_models_cache[ctx] = None
            finally:
                db.close()
        except Exception:
            pass
        _active_models_loaded = True


def get_active_model_for_context(context: str = "scan") -> int | None:
    """获取指定上下文当前选中的模型 ID。

    优先读内存缓存，未命中则查库并回填缓存。
    """
    _load_active_models_from_db()
    if context in _active_models_cache:
        return _active_models_cache[context]
    # 缓存未命中，查库
    try:
        db = SessionLocal()
        try:
            row = db.query(SystemSetting).filter(
                SystemSetting.key == f"{_ACTIVE_MODEL_PREFIX}{context}"
            ).first()
            model_id = int(row.value) if (row and row.value) else None
        finally:
            db.close()
    except Exception:
        model_id = None
    with _active_models_lock:
        _active_models_cache[context] = model_id
    return model_id


def set_active_model_for_context(context: str, model_id: int | None) -> None:
    """设置指定上下文当前选中的模型 ID（同时更新内存缓存与数据库）。"""
    key = f"{_ACTIVE_MODEL_PREFIX}{context}"
    value = str(model_id) if model_id is not None else ""
    # 先落库，保证多实例一致
    try:
        db = SessionLocal()
        try:
            row = db.query(SystemSetting).filter(SystemSetting.key == key).first()
            if row is None:
                row = SystemSetting(key=key, value=value)
                db.add(row)
            else:
                row.value = value
            db.commit()
        finally:
            db.close()
    except Exception:
        pass
    # 再更新缓存
    with _active_models_lock:
        _active_models_cache[context] = model_id


def _normalize_base_url(base_url: str) -> str:
    """规范化 base_url，移除末尾的 /chat/completions，保留 /v1 前缀。"""
    if not base_url:
        return base_url
    url = base_url.strip()
    for suffix in ["/chat/completions"]:
        if url.endswith(suffix):
            url = url[: -len(suffix)]
    return url.rstrip("/")


def _is_valid_key(api_key: str) -> bool:
    """检查 API Key 是否为有效值（非空、非占位符）。"""
    if not api_key or api_key.strip() in ("", "***", "test-api-key", "placeholder"):
        return False
    return True


def get_active_llm_config():
    """获取当前启用的 LLM 配置。

    优先级：
      1. 数据库第一个启用的有效配置
      2. 环境变量 LLM_*（或兼容的 DASHSCOPE_*）
      3. 均无时返回空配置（api_key 为空字符串）
    """
    # 尝试从数据库获取：遍历所有已启用配置，跳过占位符/空 Key 的条目，
    # 避免第一条是占位符时直接回退环境变量而忽略后面的有效配置。
    try:
        db = SessionLocal()
        try:
            configs = (
                db.query(LLMConfig)
                .filter(LLMConfig.enabled == 1)
                .order_by(LLMConfig.id.asc())
                .all()
            )
            for config in configs:
                if config and _is_valid_key(config.api_key):
                    return {
                        "provider": config.provider,
                        "api_key": (config.api_key or "").strip(),
                        "api_base_url": _normalize_base_url(config.api_base_url),
                        "model_name": config.model_name,
                        "source": "database",
                    }
        finally:
            db.close()
    except Exception:
        pass

    # 回退到环境变量
    env_key = (Config.LLM_API_KEY or "").strip()
    if _is_valid_key(env_key):
        return {
            "provider": Config.LLM_PROVIDER,
            "api_key": env_key,
            "api_base_url": _normalize_base_url(Config.LLM_BASE_URL),
            "model_name": Config.LLM_MODEL_NAME,
            "source": "env",
        }

    # 无可用配置
    return {
        "provider": "",
        "api_key": "",
        "api_base_url": "",
        "model_name": "",
        "source": "none",
    }


def is_llm_configured() -> bool:
    """检查是否已配置可用的 LLM。"""
    config = get_active_llm_config()
    return config["source"] != "none" and bool(config["api_key"])


def get_llm_config_by_id(model_id: int) -> dict | None:
    """根据 ID 获取指定的已启用 LLM 配置（已禁用的配置不可再被选用）。"""
    try:
        db = SessionLocal()
        try:
            config = (
                db.query(LLMConfig)
                .filter(LLMConfig.id == model_id, LLMConfig.enabled == 1)
                .first()
            )
            if config:
                return {
                    "provider": config.provider,
                    "api_key": (config.api_key or "").strip(),
                    "api_base_url": _normalize_base_url(config.api_base_url),
                    "model_name": config.model_name,
                    "source": "database",
                    "id": config.id,
                }
        finally:
            db.close()
    except Exception:
        pass
    return None


def get_llm_for_context(context: str = "scan"):
    """获取指定上下文（scan/agent）的 LLM 客户端。

    优先使用用户选中的模型，否则回退到第一个启用的配置。
    """
    model_id = get_active_model_for_context(context)
    if model_id:
        config = get_llm_config_by_id(model_id)
        if config and config.get("api_key"):
            return get_llm_client(config)
    return get_llm_client()  # fallback to default


def check_llm_on_startup():
    """启动时检查 LLM 配置状态，输出日志。"""
    import logging
    logger = logging.getLogger("ai-security")

    config = get_active_llm_config()
    if config["source"] == "none":
        logger.warning(
            "LLM 未配置！请通过以下方式之一配置：\n"
            "  1. 前端「大模型配置」页面添加（推荐）\n"
            "  2. 环境变量：LLM_PROVIDER / LLM_API_KEY / LLM_BASE_URL / LLM_MODEL_NAME\n"
            "  3. 兼容旧变量：DASHSCOPE_API_KEY / DASHSCOPE_BASE_URL / MODEL_NAME"
        )
    else:
        logger.info(
            "LLM 配置已就绪: provider=%s model=%s source=%s",
            config["provider"], config["model_name"], config["source"],
        )


def get_llm_client(config=None, *, disable_thinking: bool = False):
    """获取 LLM 客户端。

    Args:
        config: 可选配置字典，包含 api_key, api_base_url, model_name
                若不提供，自动调用 get_active_llm_config() 获取
        disable_thinking: 仅作用于 DeepSeek 思考模型。工具调用续轮必须把
                reasoning_content 原样回传，而 langchain-openai 当前版本会丢弃该字段，
                导致第二次调用 400。禁用思考模式可让工具循环稳定工作。

    Raises:
        RuntimeError: 当 LLM 未配置时
    """
    if config is None:
        config = get_active_llm_config()

    if config["source"] == "none":
        raise RuntimeError(
            "LLM 未配置。请通过前端「大模型配置」页面或环境变量 LLM_API_KEY 等配置。"
        )

    # 延迟导入：langchain_openai 会连带加载 OpenAI 的完整 Pydantic 类型树，
    # 在 Windows + Python 3.10 上导入耗时可达数十秒。应用启动时不应该为
    # 一个可能未配置的 LLM 阻塞全部路由注册。
    from langchain_openai import ChatOpenAI

    extra = {}
    provider = str(config.get("provider") or "").lower()
    model_name = str(config.get("model_name") or "").lower()
    if disable_thinking and ("deepseek" in provider or "deepseek" in model_name):
        # DeepSeek V3.2 思考模式开关；普通 deepseek-chat 会忽略该字段。
        extra["extra_body"] = {"thinking": {"type": "disabled"}}

    return ChatOpenAI(
        model=config["model_name"],
        api_key=config["api_key"],
        base_url=config["api_base_url"],
        streaming=True,
        timeout=30,
        **extra,
    )


def get_openai_client(config=None):
    """获取 OpenAI 原生客户端（用于测试连接）。"""
    if config is None:
        config = get_active_llm_config()

    if config["source"] == "none":
        raise RuntimeError("LLM 未配置，无法创建客户端。")

    from openai import OpenAI
    return OpenAI(
        api_key=config["api_key"] or "",
        base_url=config["api_base_url"],
    )


def test_llm_connection(config=None):
    """测试 LLM 连接是否正常。

    错误信息脱敏：不向调用方透传原始异常字符串（可能含 base_url / 模型名），
    仅返回分类后的通用原因，详细错误记入日志。
    """
    if config is None:
        config = get_active_llm_config()

    if config["source"] == "none":
        return {
            "status": "failed",
            "message": "LLM 未配置，请先通过前端「大模型配置」页面或环境变量添加配置。",
        }

    try:
        client = get_openai_client(config)
        response = client.chat.completions.create(
            model=config["model_name"],
            messages=[{"role": "user", "content": "Hello"}],
            max_tokens=10,
            timeout=5,
        )
        return {
            "status": "success",
            "message": "连接成功",
            "response": response.choices[0].message.content[:50] if response.choices else "OK",
        }
    except Exception as e:
        # 使用本地 logger，避免引用未定义的模块级 logger（test_llm_connection 作用域内未定义）
        import logging
        logging.getLogger("ai-security").warning("LLM connection test failed: %s", e)
        return {
            "status": "failed",
            "message": _sanitize_llm_error(e),
        }


def test_llm_connection_by_config(
    api_key: str,
    api_base_url: str,
    model_name: str,
    max_tokens: int = 50,
    timeout: int = 15,
) -> dict:
    """按显式参数测试 LLM 连接（供 /llm/configs/{id}/test 与评测批量测试复用）。

    统一了 routers/llm.py.test_llm_config 与 routers/evaluation.py._test_single_connection
    两处近乎重复的连接测试逻辑，并对错误信息脱敏。
    """
    import logging
    log = logging.getLogger("ai-security")
    base_url = _normalize_base_url(api_base_url)
    try:
        from openai import OpenAI
        client = OpenAI(api_key=api_key or "", base_url=base_url)
        # 使用更大的 max_tokens 避免推理模型 token 全部用于思考
        response = client.chat.completions.create(
            model=model_name,
            messages=[{"role": "user", "content": "Hello"}],
            max_tokens=max_tokens,
            timeout=timeout,
        )
        # 兼容推理模型：content 可能为空，取 reasoning_content 兜底
        msg = response.choices[0].message if response.choices else None
        content = (msg.content or "") if msg else ""
        reasoning = getattr(msg, "reasoning_content", "") or ""
        display = content or reasoning or "OK"
        return {
            "status": "success",
            "message": "连接成功",
            "response": display[:100],
        }
    except Exception as e:
        log.warning("LLM connection test failed for model=%s: %s", model_name, e)
        return {
            "status": "failed",
            "message": _sanitize_llm_error(e),
        }


def _sanitize_llm_error(exc: Exception) -> str:
    """将 LLM 异常脱敏为通用错误消息，避免向客户端泄露 base_url / 模型名等内部信息。

    按异常类型分类，仅返回语义化的失败原因；详细堆栈已由调用方记入日志。
    """
    import logging
    log = logging.getLogger("ai-security")
    exc_type = type(exc).__name__
    exc_str = str(exc)
    log.debug("LLM error detail (type=%s): %s", exc_type, exc_str)

    # 常见异常类型映射为用户可理解的中文提示
    msg_lower = exc_str.lower()
    if "timeout" in msg_lower or "timed out" in msg_lower:
        return "连接失败：请求超时，请检查网络或服务可用性"
    if "unauthorized" in msg_lower or "invalid api key" in msg_lower or "401" in msg_lower:
        return "连接失败：API Key 无效或未授权"
    if "model" in msg_lower and ("not found" in msg_lower or "does not exist" in msg_lower):
        return "连接失败：模型不存在或无权访问"
    if "connection" in msg_lower or "resolve" in msg_lower or "getaddrinfo" in msg_lower:
        return "连接失败：无法连接到服务地址，请检查 API 地址"
    if "rate" in msg_lower and "limit" in msg_lower:
        return "连接失败：触发速率限制，请稍后重试"
    # 兜底：仅返回异常类型，不暴露详情
    return f"连接失败：{exc_type}"

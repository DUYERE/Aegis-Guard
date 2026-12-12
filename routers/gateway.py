"""OpenAI 兼容防护网关：/v1/chat/completions。

定位
----
Aegis Guard 不应试图“安装进模型进程”。本路由把 Aegis 放在调用方与上游
模型之间：业务应用只需把 OpenAI SDK 的 base_url 指向本服务，即可获得
输入扫描、输出护栏、审计和统一策略；上游 API Key 由服务端持有，不暴露
给客户端。

安全边界
--------
- 输入：转发前执行规则快路径（可选 LLM Judge），BLOCK/REVIEW 按策略拒绝。
- 输出：非流式响应逐 choice 扫描；流式响应默认整段缓冲后扫描，避免
  “已经发给用户的 token 无法撤回”的问题。缓冲会牺牲实时性，可通过
  GATEWAY_BUFFER_STREAM=false 关闭输出扫描（只保留输入防护）。
- 认证：客户端使用 Aegis 的 JWT 或 API Key（ak- 开头）；上游 Key 只从
  LLMConfig / 环境变量读取。
"""
from __future__ import annotations

import json
import logging
import time
import uuid
from typing import Any, AsyncIterator, Optional

import httpx
from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, Request
from fastapi.responses import JSONResponse, Response, StreamingResponse

from audit.logger import AuditLogger
from core.config_store import get_setting
from core.features import feature_int
from core.instances import get_pipeline, get_rules_pipeline, get_rate_limiter, logger
from core.utils import _emit_ws_event
from core.llm_provider import (
    _normalize_base_url,
    get_active_llm_config,
    get_active_model_for_context,
    get_llm_config_by_id,
)
from database.models import LLMConfig, SessionLocal
from security.output_guardrail import scan_output
from security.user_auth import ApiKeyUser, User, require_api_access, require_login

router = APIRouter(tags=["gateway"])

_DEFAULT_OPENAI_BASE = "https://api.openai.com/v1"


def _bool_setting(key: str, default: bool) -> bool:
    raw = get_setting(key, default="true" if default else "false")
    return str(raw).strip().lower() in {"1", "true", "yes", "on"}


def _review_blocks() -> bool:
    return str(get_setting("GATEWAY_REVIEW_ACTION", default="block")).strip().lower() != "allow"


def _request_id() -> str:
    return "aegis-" + uuid.uuid4().hex


def _error(message: str, status_code: int, error_type: str, code: str, request_id: str):
    return JSONResponse(
        status_code=status_code,
        content={
            "error": {
                "message": message,
                "type": error_type,
                "param": None,
                "code": code,
            }
        },
        headers={"X-Aegis-Request-Id": request_id},
    )


def _aegis_headers(
    request_id: str,
    action: str,
    risk: float,
    latency_ms: float,
    extra: Optional[dict[str, str]] = None,
) -> dict[str, str]:
    headers = {
        "X-Aegis-Request-Id": request_id,
        "X-Aegis-Action": action,
        "X-Aegis-Risk": f"{risk:.3f}",
        "X-Aegis-Latency-Ms": f"{latency_ms:.1f}",
    }
    if extra:
        headers.update(extra)
    return headers


def _extract_text(value: Any) -> str:
    """从 OpenAI content（string 或 multimodal parts）提取可扫描文本。"""
    if isinstance(value, str):
        return value
    if isinstance(value, list):
        parts: list[str] = []
        for item in value:
            if isinstance(item, str):
                parts.append(item)
            elif isinstance(item, dict):
                text = item.get("text")
                if isinstance(text, str):
                    parts.append(text)
                elif item.get("type") == "input_text" and isinstance(item.get("input_text"), str):
                    parts.append(item["input_text"])
        return "\n".join(parts)
    if value is None:
        return ""
    return str(value)


def _json_text(value: Any) -> str:
    """把工具参数/结果转成可扫描文本；失败时退回 str，避免扫描器漏项。"""
    if isinstance(value, str):
        return value
    try:
        return json.dumps(value, ensure_ascii=False, sort_keys=True)
    except (TypeError, ValueError):
        return str(value)


def _extract_tool_calls_text(message: dict) -> str:
    """提取 assistant.tool_calls / legacy function_call 的参数，供输入输出扫描。"""
    parts: list[str] = []
    tool_calls = message.get("tool_calls")
    if isinstance(tool_calls, list):
        for call in tool_calls:
            if not isinstance(call, dict):
                parts.append(_json_text(call))
                continue
            function = call.get("function")
            if isinstance(function, dict):
                name = function.get("name")
                if name:
                    parts.append(f"[tool:{name}]")
                arguments = function.get("arguments")
                if arguments is not None:
                    parts.append(_json_text(arguments))
            elif function is not None:
                parts.append(_json_text(function))

    # 旧版 OpenAI function_call 结构
    function_call = message.get("function_call")
    if isinstance(function_call, dict):
        name = function_call.get("name")
        if name:
            parts.append(f"[tool:{name}]")
        arguments = function_call.get("arguments")
        if arguments is not None:
            parts.append(_json_text(arguments))

    return "\n".join(parts)


def _messages_to_scan_text(payload: dict) -> str:
    """把 messages 拼成带角色标记的文本；只用于扫描，不改变转发内容。

    除 content 外，还覆盖 tool_calls 参数、tool 结果和 legacy function_call，
    避免攻击者把指令藏在 function arguments 或工具返回值里绕过输入检测。
    """
    messages = payload.get("messages")
    if not isinstance(messages, list):
        return ""
    parts: list[str] = []
    for message in messages:
        if not isinstance(message, dict):
            continue
        role = str(message.get("role") or "unknown")
        text = _extract_text(message.get("content"))
        if text:
            parts.append(f"[{role}]\n{text}")
        tool_text = _extract_tool_calls_text(message)
        if tool_text:
            parts.append(f"[{role}:tool_calls]\n{tool_text}")
    return "\n\n".join(parts)


def _resolve_upstream(model_name: str = "") -> dict:
    """按 GATEWAY_MODEL_ID → model 名称 → gateway/scan active → 默认配置解析上游。"""
    configured_id = str(get_setting("GATEWAY_MODEL_ID", default="")).strip()
    if configured_id:
        try:
            config = get_llm_config_by_id(int(configured_id))
            if config and config.get("api_key"):
                return config
        except (TypeError, ValueError):
            pass

    if model_name:
        db = SessionLocal()
        try:
            row = (
                db.query(LLMConfig)
                .filter(LLMConfig.enabled == 1, LLMConfig.model_name == model_name)
                .first()
            )
            if row and row.api_key:
                return {
                    "provider": row.provider,
                    "api_key": (row.api_key or "").strip(),
                    "api_base_url": _normalize_base_url(row.api_base_url),
                    "model_name": row.model_name,
                    "source": "database",
                    "id": row.id,
                }
        finally:
            db.close()

    for context in ("gateway", "scan"):
        model_id = get_active_model_for_context(context)
        if model_id:
            config = get_llm_config_by_id(model_id)
            if config and config.get("api_key"):
                return config

    config = get_active_llm_config()
    if config and config.get("api_key"):
        return config
    raise HTTPException(
        status_code=503,
        detail="网关未配置上游模型：请在前端「大模型配置」添加并启用模型，或设置 LLM_API_KEY / LLM_BASE_URL / LLM_MODEL_NAME。",
    )


def _upstream_url(config: dict) -> str:
    base = _normalize_base_url(config.get("api_base_url") or "")
    if not base:
        provider = str(config.get("provider") or "").lower()
        # OpenAI 官方接口有稳定默认地址；其他供应商必须显式配置 base_url。
        if "openai" in provider or not provider:
            base = _DEFAULT_OPENAI_BASE
        else:
            raise HTTPException(
                status_code=503,
                detail="上游模型缺少 api_base_url；请在「大模型配置」中填写 OpenAI 兼容接口地址。",
            )
    return base.rstrip("/") + "/chat/completions"


def _upstream_headers(config: dict) -> dict[str, str]:
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
    }
    api_key = (config.get("api_key") or "").strip()
    provider = str(config.get("provider") or "").lower()
    if "azure" in provider:
        headers["api-key"] = api_key
    else:
        headers["Authorization"] = f"Bearer {api_key}"
    return headers


def _policy_value(context) -> str:
    return str(getattr(getattr(context, "policy", None), "action", "ALLOW") or "ALLOW")


def _risk_value(context) -> float:
    risk = getattr(getattr(context, "risk", None), "overall_score", 0.0)
    try:
        return float(risk)
    except (TypeError, ValueError):
        return 0.0


def _blocked(context, request_id: str, stage: str):
    action = _policy_value(context)
    risk = _risk_value(context)
    reason = getattr(getattr(context, "policy", None), "reason", "policy blocked")
    return _error(
        message=f"Aegis Guard {stage} policy blocked the request.",
        status_code=403,
        error_type="aegis_policy_block",
        code=f"{stage}_blocked",
        request_id=request_id,
    ), _aegis_headers(request_id, action, risk, float(getattr(context, "latency_ms", 0.0)))


def _audit_input(context, user: str, client_ip: str, session_id: str) -> None:
    """后台写审计，避免 DB/Webhook 进入网关热路径。"""
    if not _bool_setting("GATEWAY_AUDIT", True):
        return
    db = SessionLocal()
    try:
        AuditLogger.log_scan(
            db,
            context,
            user_id=user,
            client_ip=client_ip,
            session_id=session_id,
            source="gateway",
        )
    except Exception:
        logger.exception("Gateway audit write failed")
    finally:
        db.close()


def _scan_input(payload: dict):
    text = _messages_to_scan_text(payload)
    if not text.strip():
        raise HTTPException(status_code=400, detail="messages 中缺少可扫描的文本内容")
    pipeline = get_pipeline() if _bool_setting("GATEWAY_LLM_JUDGE", False) else get_rules_pipeline()
    return pipeline.run(text)


def _scan_output_text(text: str):
    return scan_output(text, strategy="mask")


def _guard_response_payload(payload: dict, request_id: str):
    """扫描非流式响应中的每个 choice；内容包括文本和工具调用参数。"""
    if not _bool_setting("GATEWAY_SCAN_OUTPUT", True):
        return payload, "ALLOW", 0.0

    worst_action = "ALLOW"
    worst_risk = 0.0
    for choice in payload.get("choices") or []:
        if not isinstance(choice, dict):
            continue
        message = choice.get("message")
        container = message if isinstance(message, dict) else choice
        content = container.get("content")
        if content is None:
            content = container.get("text")
        if content is None and isinstance(message, dict):
            content = choice.get("text")

        scan_items: list[tuple[str, bool]] = [(_extract_text(content), True)]
        tool_text = _extract_tool_calls_text(container)
        if tool_text:
            scan_items.append((tool_text, False))

        for text, is_content in scan_items:
            if not text.strip():
                continue
            guard = _scan_output_text(text)
            worst_risk = max(worst_risk, float(guard.risk_score or 0.0))
            if guard.action == "BLOCK":
                worst_action = "BLOCK"
            elif guard.action == "REVIEW" and worst_action != "BLOCK":
                worst_action = "REVIEW"
            # PII 等 REVIEW 结果用脱敏文本替换；工具参数保持原 JSON，避免破坏协议。
            if (
                is_content
                and guard.action != "BLOCK"
                and isinstance(content, str)
                and guard.sanitized_output != content
            ):
                container["content"] = guard.sanitized_output

    if worst_action == "BLOCK" or (worst_action == "REVIEW" and _review_blocks()):
        return None, "BLOCK", worst_risk
    return payload, worst_action, worst_risk


def _sse_text(body: bytes) -> str:
    """从 SSE 字节流提取 delta.content 和 delta.tool_calls，用于整段输出扫描。"""
    text = body.decode("utf-8", errors="replace")
    parts: list[str] = []
    for line in text.splitlines():
        if not line.startswith("data:"):
            continue
        data = line[5:].strip()
        if not data or data == "[DONE]":
            continue
        try:
            event = json.loads(data)
        except json.JSONDecodeError:
            continue
        for choice in event.get("choices") or []:
            if not isinstance(choice, dict):
                continue
            delta = choice.get("delta") or {}
            content = delta.get("content")
            if content is not None:
                parts.append(_extract_text(content))
            tool_text = _extract_tool_calls_text(delta)
            if tool_text:
                parts.append(tool_text)
            function_call = delta.get("function_call")
            if isinstance(function_call, dict):
                name = function_call.get("name")
                if name:
                    parts.append(f"[tool:{name}]")
                arguments = function_call.get("arguments")
                if arguments is not None:
                    parts.append(_json_text(arguments))
    return "\n".join(part for part in parts if part)


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else ""


def _user_name(current: User | ApiKeyUser) -> str:
    return getattr(current, "username", "anonymous") or "anonymous"


def _require_gateway_scope(current: User | ApiKeyUser) -> None:
    if isinstance(current, ApiKeyUser):
        scopes = set(current.scopes or ())
        if "gateway" not in scopes:
            raise HTTPException(status_code=403, detail="该 API Key 没有 gateway 作用域")


def _emit_gateway_event(
    current: User | ApiKeyUser,
    context,
    action: str,
    risk: float,
    request_id: str,
    started: float,
) -> None:
    """把生产网关请求推送到实时监控；payload 显式带 source。"""
    try:
        _emit_ws_event({
            "type": "scan_event",
            "source": "gateway",
            "request_id": request_id,
            "action": action,
            "risk": float(risk or 0.0),
            "prompt": (getattr(context, "original_prompt", "") or "")[:100],
            "latency_ms": round((time.perf_counter() - started) * 1000, 1),
            "time": time.strftime("%H:%M:%S"),
        }, user_id=_user_name(current))
    except Exception as exc:  # noqa: BLE001
        logger.debug("Gateway WS event skipped: %s", exc)


def _check_rate(request: Request, current: User | ApiKeyUser) -> None:
    result = get_rate_limiter().check(ip=_client_ip(request), user_id=_user_name(current))
    if not result["allowed"]:
        raise HTTPException(status_code=429, detail="网关请求过于频繁，请稍后再试")


@router.get("/gateway/status")
def gateway_status(_user: User = Depends(require_login)):
    """控制台用：网关运行配置与上游可用性（不返回任何密钥）。"""
    upstream_configured = False
    upstream_provider = ""
    upstream_model = ""
    upstream_source = ""
    upstream_error = ""
    try:
        config = _resolve_upstream()
        upstream_configured = True
        upstream_provider = str(config.get("provider") or "")
        upstream_model = str(config.get("model_name") or "")
        upstream_source = str(config.get("source") or "")
    except HTTPException as exc:
        upstream_error = str(exc.detail)
    except Exception as exc:  # noqa: BLE001
        logger.warning("读取网关上游配置失败: %s", exc)
        upstream_error = "上游配置读取失败"

    return {
        "enabled": True,
        "endpoint": "/v1/chat/completions",
        "models_endpoint": "/v1/models",
        "public_base_url": str(get_setting("GATEWAY_PUBLIC_BASE_URL", default="") or "").strip(),
        "upstream_configured": upstream_configured,
        "upstream_provider": upstream_provider,
        "upstream_model": upstream_model,
        "upstream_source": upstream_source,
        "upstream_error": upstream_error,
        "scan_input": True,
        "scan_output": _bool_setting("GATEWAY_SCAN_OUTPUT", True),
        "buffer_stream": _bool_setting("GATEWAY_BUFFER_STREAM", True),
        "review_action": str(get_setting("GATEWAY_REVIEW_ACTION", default="block")).strip().lower(),
        "llm_judge": _bool_setting("GATEWAY_LLM_JUDGE", False),
        "audit": _bool_setting("GATEWAY_AUDIT", True),
        "timeout_seconds": feature_int("GATEWAY_UPSTREAM_TIMEOUT", 120),
        "max_body_kb": max(1, feature_int("GATEWAY_MAX_BODY_KB", 1024)),
        "auth": "JWT 或 API Key（ak- 开头）",
    }


@router.get("/v1/models")
def list_models(current: User | ApiKeyUser = Depends(require_api_access)):
    """最小 OpenAI 兼容模型列表，方便 SDK 做连通性检查。"""
    _require_gateway_scope(current)
    config = _resolve_upstream()
    return {
        "object": "list",
        "data": [
            {
                "id": config.get("model_name") or "aegis-upstream",
                "object": "model",
                "created": 0,
                "owned_by": config.get("provider") or "aegis",
            }
        ],
    }


@router.post("/v1/chat/completions")
async def chat_completions(
    request: Request,
    background_tasks: BackgroundTasks,
    model_id: Optional[int] = Query(None, description="可选：指定 LLMConfig ID"),
    current: User | ApiKeyUser = Depends(require_api_access),
):
    """OpenAI Chat Completions 兼容入口，带输入/输出防护。"""
    _require_gateway_scope(current)
    request_id = _request_id()
    started = time.perf_counter()
    _check_rate(request, current)

    max_body = max(1, feature_int("GATEWAY_MAX_BODY_KB", 1024)) * 1024
    raw = await request.body()
    if len(raw) > max_body:
        return _error(
            f"请求体超过上限（{max_body // 1024} KB）",
            413,
            "aegis_request_too_large",
            "request_too_large",
            request_id,
        )
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return _error("请求体必须是 JSON", 400, "invalid_request_error", "invalid_json", request_id)
    if not isinstance(payload, dict):
        return _error("请求体必须是 JSON 对象", 400, "invalid_request_error", "invalid_json", request_id)

    # 先做输入防护，再解析上游配置：即使上游暂未配置，恶意输入也不应被放行。
    context = _scan_input(payload)
    action = _policy_value(context)
    risk = _risk_value(context)
    if action == "BLOCK" or (action == "REVIEW" and _review_blocks()):
        response, headers = _blocked(context, request_id, "input")
        response.headers.update(headers)
        _emit_gateway_event(current, context, action, risk, request_id, started)
        return response

    # 上游配置：允许 query 覆盖，也允许 body.model 精确匹配已配置模型。
    if model_id is not None:
        config = get_llm_config_by_id(model_id)
        if not config or not config.get("api_key"):
            raise HTTPException(status_code=404, detail="指定的上游模型配置不存在或未配置 API Key")
    else:
        config = _resolve_upstream(str(payload.get("model") or ""))
    # 固定到服务端选中的上游模型，避免客户端通过 model 字段切到未授权模型。
    payload["model"] = config.get("model_name") or payload.get("model") or ""

    if _bool_setting("GATEWAY_AUDIT", True):
        metadata = payload.get("metadata")
        if not isinstance(metadata, dict):
            metadata = {}
        background_tasks.add_task(
            _audit_input,
            context,
            _user_name(current),
            _client_ip(request),
            str(payload.get("user") or metadata.get("session_id") or ""),
        )

    url = _upstream_url(config)
    headers = _upstream_headers(config)
    timeout = httpx.Timeout(feature_int("GATEWAY_UPSTREAM_TIMEOUT", 120))
    is_stream = bool(payload.get("stream"))
    base_headers = _aegis_headers(
        request_id,
        action,
        risk,
        float(getattr(context, "latency_ms", 0.0)),
        {"X-Aegis-Upstream-Model": str(config.get("model_name") or "")},
    )

    if is_stream:
        _emit_gateway_event(current, context, action, risk, request_id, started)
        return await _proxy_stream(
            url=url,
            headers=headers,
            payload=payload,
            timeout=timeout,
            base_headers=base_headers,
            request_id=request_id,
            initial_action=action,
            initial_risk=risk,
        )

    async with httpx.AsyncClient(timeout=timeout) as client:
        try:
            upstream = await client.post(url, headers=headers, json=payload)
        except httpx.HTTPError as exc:
            logger.warning("Gateway upstream error: %s", exc)
            return _error("上游模型请求失败", 502, "aegis_upstream_error", "upstream_error", request_id)

    content_type = upstream.headers.get("content-type", "application/json")
    if upstream.status_code >= 400:
        return Response(
            content=upstream.content,
            status_code=upstream.status_code,
            media_type=content_type,
            headers=base_headers,
        )

    try:
        upstream_payload = json.loads(upstream.content)
    except json.JSONDecodeError:
        return Response(content=upstream.content, status_code=upstream.status_code, media_type=content_type, headers=base_headers)

    if not isinstance(upstream_payload, dict):
        return Response(content=upstream.content, status_code=upstream.status_code, media_type=content_type, headers=base_headers)

    guarded, output_action, output_risk = _guard_response_payload(upstream_payload, request_id)
    final_action = "BLOCK" if output_action == "BLOCK" else ("REVIEW" if output_action == "REVIEW" else action)
    final_risk = max(risk, output_risk)
    final_headers = _aegis_headers(
        request_id,
        final_action,
        final_risk,
        (time.perf_counter() - started) * 1000,
        {"X-Aegis-Upstream-Model": str(config.get("model_name") or "")},
    )
    _emit_gateway_event(current, context, final_action, final_risk, request_id, started)
    if guarded is None:
        return _error(
            "Aegis Guard output policy blocked the response.",
            403,
            "aegis_policy_block",
            "output_blocked",
            request_id,
        )
    response = JSONResponse(guarded, headers=final_headers)
    return response


async def _proxy_stream(
    *,
    url: str,
    headers: dict[str, str],
    payload: dict,
    timeout: httpx.Timeout,
    base_headers: dict[str, str],
    request_id: str,
    initial_action: str,
    initial_risk: float,
):
    buffer_stream = _bool_setting("GATEWAY_BUFFER_STREAM", True)
    scan_output_enabled = _bool_setting("GATEWAY_SCAN_OUTPUT", True)

    if buffer_stream and scan_output_enabled:
        max_stream = max(1, feature_int("GATEWAY_MAX_STREAM_KB", 4096)) * 1024
        async with httpx.AsyncClient(timeout=timeout) as client:
            try:
                async with client.stream("POST", url, headers=headers, json=payload) as upstream:
                    if upstream.status_code >= 400:
                        body = await upstream.aread()
                        return Response(
                            content=body,
                            status_code=upstream.status_code,
                            media_type=upstream.headers.get("content-type", "application/json"),
                            headers=base_headers,
                        )
                    chunks = []
                    total = 0
                    async for chunk in upstream.aiter_bytes():
                        total += len(chunk)
                        if total > max_stream:
                            return _error(
                                f"流式响应超过缓冲上限（{max_stream // 1024} KB）",
                                413,
                                "aegis_response_too_large",
                                "stream_too_large",
                                request_id,
                            )
                        chunks.append(chunk)
                    body = b"".join(chunks)
            except httpx.HTTPError as exc:
                logger.warning("Gateway upstream stream error: %s", exc)
                return _error("上游模型流式请求失败", 502, "aegis_upstream_error", "upstream_error", request_id)

        text = _sse_text(body)
        if text.strip():
            guard = _scan_output_text(text)
            if guard.action == "BLOCK" or (guard.action == "REVIEW" and _review_blocks()):
                return _error(
                    "Aegis Guard output policy blocked the streamed response.",
                    403,
                    "aegis_policy_block",
                    "output_blocked",
                    request_id,
                )
            final_action = "REVIEW" if guard.action == "REVIEW" else initial_action
            final_risk = max(initial_risk, float(guard.risk_score or 0.0))
            final_headers = _aegis_headers(
                request_id,
                final_action,
                final_risk,
                0.0,
                {"X-Aegis-Upstream-Model": base_headers.get("X-Aegis-Upstream-Model", "")},
            )
        else:
            final_headers = base_headers
        return Response(content=body, media_type="text/event-stream", headers=final_headers)

    # 透传模式：输入已扫描；输出不阻断，仅标记，避免伪装成“已实现输出防护”。
    client = httpx.AsyncClient(timeout=timeout)
    try:
        upstream = await client.send(
            client.build_request("POST", url, headers=headers, json=payload),
            stream=True,
        )
    except httpx.HTTPError as exc:
        await client.aclose()
        logger.warning("Gateway upstream stream error: %s", exc)
        return _error("上游模型流式请求失败", 502, "aegis_upstream_error", "upstream_error", request_id)

    if upstream.status_code >= 400:
        body = await upstream.aread()
        await upstream.aclose()
        await client.aclose()
        return Response(
            content=body,
            status_code=upstream.status_code,
            media_type=upstream.headers.get("content-type", "application/json"),
            headers=base_headers,
        )

    async def stream_body() -> AsyncIterator[bytes]:
        try:
            async for chunk in upstream.aiter_raw():
                yield chunk
        finally:
            await upstream.aclose()
            await client.aclose()

    passthrough_headers = dict(base_headers)
    passthrough_headers["X-Aegis-Output-Scan"] = "passthrough"
    return StreamingResponse(
        stream_body(),
        media_type=upstream.headers.get("content-type", "text/event-stream"),
        headers=passthrough_headers,
    )

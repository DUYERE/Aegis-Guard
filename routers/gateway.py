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
- 输出：非流式响应逐 choice 扫描；流式响应支持三种模式（GATEWAY_STREAM_MODE）：
  * fast（默认）：逐块流式 PII 脱敏 + 滑窗扫描，命中高置信度阻断时终止流；
  * strict：整段缓冲后扫描再放行，命中 BLOCK 直接返回 403；
  * off：透传，不做输出检查（仅保留输入防护）。
- 认证：客户端使用 Aegis 的 JWT 或 API Key（ak- 开头）；上游 Key 只从
  LLMConfig / 环境变量读取。API Key 支持按 Key 的每分钟限流与月度 Token 配额。
"""
from __future__ import annotations

import codecs
import json
import logging
import threading
import time
import uuid
from typing import Any, AsyncIterator, Optional

import httpx
from fastapi import APIRouter, BackgroundTasks, Body, Depends, HTTPException, Query, Request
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
from security.api_key import add_api_key_tokens, get_api_key_quota_state
from security.output_guardrail import mask_pii_text, scan_output
from security.ops.webhook import notifier as webhook_notifier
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
    """把本轮需要扫描的 messages 拼成带角色标记的文本；只用于扫描，不改变转发内容。

    扫描范围收敛为「最后一条 user 消息 + 其后的 tool/function 结果」，
    不再重扫 system 与历史 assistant/user 文本：
      - 长对话中历史里的正常讨论（如助手解释 prompt injection 术语）会导致
        后续所有请求持续被 BLOCK；
      - 扫描文本随历史长度线性增长，增加网关延迟。
    除 content 外，还覆盖 tool_calls 参数、tool 结果和 legacy function_call，
    避免攻击者把指令藏在 function arguments 或工具返回值里绕过输入检测。
    """
    messages = payload.get("messages")
    if not isinstance(messages, list) or not messages:
        return ""

    scan_start = None
    for i in range(len(messages) - 1, -1, -1):
        message = messages[i]
        if isinstance(message, dict) and str(message.get("role") or "") == "user":
            scan_start = i
            break
    if scan_start is None:
        # 没有 user 消息（如纯 tool 续轮）时只扫最后一条，避免整段历史重扫
        scan_start = len(messages) - 1

    parts: list[str] = []
    for message in messages[scan_start:]:
        if not isinstance(message, dict):
            continue
        role = str(message.get("role") or "unknown")
        if role not in ("user", "tool", "function"):
            continue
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


def _audit_input(
    context,
    user: str,
    client_ip: str,
    session_id: str,
    trace_id: str = "",
    enforcement_status: str = "observed",
) -> None:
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
            trace_id=trace_id,
            enforcement_status=enforcement_status,
        )
    except Exception:
        logger.exception("Gateway audit write failed")
    finally:
        db.close()


def _audit_enforcement(
    trace_id: str,
    status: str,
    reason_suffix: str = "",
    action: str | None = None,
    risk_score: float | None = None,
) -> None:
    """后台回写真实执行结果（输出拦截/脱敏），保证控制面与响应一致。"""
    if not _bool_setting("GATEWAY_AUDIT", True):
        return
    db = SessionLocal()
    try:
        AuditLogger.update_enforcement_by_trace(
            db,
            trace_id,
            status,
            source="gateway",
            reason_suffix=reason_suffix,
            action=action,
            risk_score=risk_score,
        )
    except Exception:
        logger.exception("Gateway enforcement audit update failed")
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
        return payload, "ALLOW", 0.0, False

    worst_action = "ALLOW"
    worst_risk = 0.0
    sanitized = False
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
            elif guard.action == "REVIEW":
                # 「仅 PII 且已脱敏」不拦截：用脱敏文本替换后放行（写 sanitized_gateway 审计）
                mask_only = (
                    bool(getattr(guard, "sanitized_only", False))
                    and guard.sanitized_output != text
                    and is_content
                    and isinstance(content, str)
                )
                if mask_only:
                    if worst_action != "BLOCK":
                        container["content"] = guard.sanitized_output
                        sanitized = True
                elif worst_action != "BLOCK":
                    worst_action = "REVIEW"
            # 其余可脱敏场景（如未达 BLOCK 阈值的敏感赋值）：同样用脱敏文本替换
            if (
                is_content
                and guard.action != "BLOCK"
                and not getattr(guard, "sanitized_only", False)
                and isinstance(content, str)
                and guard.sanitized_output != content
                and guard.sanitized_output != text
            ):
                container["content"] = guard.sanitized_output
                sanitized = True

    if worst_action == "BLOCK" or (worst_action == "REVIEW" and _review_blocks()):
        return None, "BLOCK", worst_risk, sanitized
    return payload, worst_action, worst_risk, sanitized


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


def _rewrite_sse_sanitized(body: bytes) -> bytes:
    """对缓冲的 SSE 响应做脱敏重写：把每个 choice 的完整内容脱敏后放回首个 content delta。

    缓冲模式本来就要等上游完整响应后才返回，因此把脱敏后的完整文本写入该 choice
    的第一个 delta.content、其余 content delta 置空，客户端按序拼接得到的文本
    与「先拼接再脱敏」完全一致，可覆盖跨 chunk 切分的手机号/邮箱/内网 IP。
    无法解析或无需修改时原样返回 body。
    """
    try:
        text = body.decode("utf-8", errors="replace")
        lines = text.splitlines()
        events: list[tuple[int, dict]] = []
        for idx, line in enumerate(lines):
            if not line.startswith("data:"):
                continue
            raw = line[5:].strip()
            if not raw or raw == "[DONE]":
                continue
            try:
                ev = json.loads(raw)
            except ValueError:
                continue
            if isinstance(ev, dict):
                events.append((idx, ev))

        # 收集每个 (event_pos, choice_idx) 的 content delta 引用
        content_refs: dict[tuple[int, int], list[dict]] = {}
        for pos, (_line_idx, ev) in enumerate(events):
            choices = ev.get("choices")
            if not isinstance(choices, list):
                continue
            for ci, ch in enumerate(choices):
                if not isinstance(ch, dict):
                    continue
                delta = ch.get("delta")
                if isinstance(delta, dict) and isinstance(delta.get("content"), str):
                    content_refs.setdefault((pos, ci), []).append(delta)

        changed_events: set[int] = set()
        for (pos, _ci), deltas in content_refs.items():
            full = "".join(d["content"] for d in deltas)
            if not full.strip():
                continue
            guard = _scan_output_text(full)
            masked = getattr(guard, "sanitized_output", full) or full
            if masked == full:
                continue
            deltas[0]["content"] = masked
            for d in deltas[1:]:
                d["content"] = ""
            changed_events.add(pos)

        if not changed_events:
            return body
        for pos in changed_events:
            line_idx, ev = events[pos]
            lines[line_idx] = "data: " + json.dumps(ev, ensure_ascii=False, separators=(",", ":"))
        out = "\n".join(lines)
        if text.endswith("\n"):
            out += "\n"
        return out.encode("utf-8")
    except Exception as exc:  # noqa: BLE001 - 脱敏失败不阻断主流程
        logger.warning("SSE sanitize rewrite failed: %s", exc)
        return body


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


_KEY_RATE_LOCK = threading.Lock()
_KEY_RATE_WINDOWS: dict[tuple[str, int], int] = {}


def _check_api_key_limits(
    current: User | ApiKeyUser, request_id: str
) -> JSONResponse | None:
    """按 API Key 执行每分钟请求限流与月度 Token 配额检查。"""
    if not isinstance(current, ApiKeyUser) or not current.key_id:
        return None
    db = SessionLocal()
    try:
        state = get_api_key_quota_state(db, current.key_id)
    except Exception:
        logger.exception("读取 API Key 配额失败")
        return None
    finally:
        db.close()
    if not state or not state.get("exists", True):
        return None

    quota = int(state.get("monthly_token_quota") or 0)
    used = int(state.get("tokens_used") or 0)
    if quota > 0 and used >= quota:
        resp = _error(
            "API Key 本月 Token 配额已用尽",
            429,
            "aegis_quota_exceeded",
            "api_key_quota_exceeded",
            request_id,
        )
        resp.headers["X-Aegis-Quota-Limit"] = str(quota)
        resp.headers["X-Aegis-Quota-Used"] = str(used)
        return resp

    limit = int(state.get("rate_limit_per_min") or 0)
    if limit > 0:
        minute = int(time.time() // 60)
        key = (current.key_id, minute)
        with _KEY_RATE_LOCK:
            if len(_KEY_RATE_WINDOWS) > 2000:
                stale = [k for k in _KEY_RATE_WINDOWS if k[1] < minute - 1]
                for k in stale:
                    _KEY_RATE_WINDOWS.pop(k, None)
            count = _KEY_RATE_WINDOWS.get(key, 0)
            if count >= limit:
                resp = _error(
                    "API Key 请求频率超过限制，请稍后再试",
                    429,
                    "aegis_rate_limited",
                    "api_key_rate_limited",
                    request_id,
                )
                resp.headers["Retry-After"] = "60"
                return resp
            _KEY_RATE_WINDOWS[key] = count + 1
    return None


def _record_key_usage(current: User | ApiKeyUser, tokens: int) -> None:
    """累加 API Key 本月 Token 用量（后台/流结束时调用）。"""
    if not isinstance(current, ApiKeyUser) or not current.key_id:
        return
    try:
        tokens = int(tokens or 0)
    except (TypeError, ValueError):
        return
    if tokens <= 0:
        return
    db = SessionLocal()
    try:
        add_api_key_tokens(db, current.key_id, tokens)
    except Exception:
        logger.exception("记录 API Key Token 用量失败")
    finally:
        db.close()


def _extract_usage_tokens(obj: Any) -> int:
    """从 OpenAI 响应/SSE chunk 中提取 total_tokens。"""
    if not isinstance(obj, dict):
        return 0
    usage = obj.get("usage")
    if not isinstance(usage, dict):
        return 0
    total = usage.get("total_tokens")
    if not isinstance(total, (int, float)):
        total = (usage.get("prompt_tokens") or 0) + (usage.get("completion_tokens") or 0)
    try:
        return max(0, int(total))
    except (TypeError, ValueError):
        return 0


def _extract_sse_usage_tokens(body: bytes) -> int:
    total = 0
    for raw in body.decode("utf-8", errors="ignore").splitlines():
        line = raw.strip()
        if not line.startswith("data:"):
            continue
        data_str = line[5:].strip()
        if not data_str or data_str == "[DONE]":
            continue
        try:
            obj = json.loads(data_str)
        except json.JSONDecodeError:
            continue
        tokens = _extract_usage_tokens(obj)
        if tokens:
            total = tokens
    return total


def _stream_guard_mode() -> str:
    """流式输出防护模式：fast / strict / off。"""
    raw = str(get_setting("GATEWAY_STREAM_MODE", default="fast") or "").strip().lower()
    if raw in {"fast", "strict", "off"}:
        return raw
    return "fast"


def _emit_gateway_alert(
    current: User | ApiKeyUser,
    context,
    action: str,
    risk: float,
    reason: str,
    dedup_key: str = "",
) -> None:
    """网关阻断事件推送 Webhook（同类事件由 notifier 按窗口节流去重）。"""
    try:
        webhook_notifier.send(
            {
                "source": "gateway",
                "action": action,
                "risk": float(risk or 0.0),
                "prompt": (getattr(context, "original_prompt", "") or "")[:200],
                "reason": reason,
                "time": time.strftime("%Y-%m-%d %H:%M:%S"),
                "dedup_key": f"{_user_name(current)}:{dedup_key}",
            }
        )
    except Exception as exc:  # noqa: BLE001
        logger.debug("Gateway webhook alert skipped: %s", exc)


def _audit_upstream_error(trace_id: str, status_code: int, detail: str = "") -> None:
    _audit_enforcement(
        trace_id,
        "upstream_error",
        f"上游返回 HTTP {status_code}" + (f"（{detail}）" if detail else ""),
    )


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
        "stream_mode": _stream_guard_mode(),
        "buffer_stream": _stream_guard_mode() == "strict",
        "audit_prompt_mask": _bool_setting("GATEWAY_AUDIT_PROMPT_MASK", False),
        "review_action": str(get_setting("GATEWAY_REVIEW_ACTION", default="block")).strip().lower(),
        "llm_judge": _bool_setting("GATEWAY_LLM_JUDGE", False),
        "audit": _bool_setting("GATEWAY_AUDIT", True),
        "timeout_seconds": feature_int("GATEWAY_UPSTREAM_TIMEOUT", 120),
        "max_body_kb": max(1, feature_int("GATEWAY_MAX_BODY_KB", 1024)),
        "auth": "JWT 或 API Key（ak- 开头）",
    }


@router.post("/v1/guard/tool-call")
async def guard_tool_call(
    request: Request,
    payload: dict = Body(...),
    current: User | ApiKeyUser = Depends(require_api_access),
):
    """外部 Agent 工具调用防护入口。

    - 认证：JWT 或带 gateway 作用域的 API Key；
    - 角色以服务端身份为准（忽略请求体中的 user_role/role），防止客户端自提权；
    - 综合工具策略（权限/风险等级）与参数规则扫描返回 ALLOW/REVIEW/BLOCK。
    """
    _require_gateway_scope(current)
    request_id = _request_id()
    limit_response = _check_api_key_limits(current, request_id)
    if limit_response is not None:
        limit_response.headers["X-Request-Id"] = request_id
        return limit_response

    tool_name = str(payload.get("tool_name") or payload.get("name") or "").strip()
    if not tool_name:
        raise HTTPException(status_code=400, detail="tool_name 不能为空")
    raw_args = payload.get("arguments", payload.get("args", {}))
    if isinstance(raw_args, str):
        args_text = raw_args
    else:
        try:
            args_text = json.dumps(raw_args, ensure_ascii=False, default=str)
        except Exception:
            args_text = str(raw_args)
    if len(args_text) > 100000:
        raise HTTPException(status_code=400, detail="arguments 过长（上限 100000 字符）")

    role = str(getattr(current, "role", "user") or "user").strip().lower()
    from core.instances import get_tool_policy
    policy = get_tool_policy()
    candidate_names = [tool_name]
    if not tool_name.startswith("mcp__"):
        candidate_names.append("mcp__" + tool_name)
    resolved_name = tool_name
    for candidate in candidate_names:
        if policy._lookup_tool(candidate) is not None:  # noqa: SLF001
            resolved_name = candidate
            break

    permission = policy.check_permission(resolved_name, user_role=role)
    risk_assess = policy.assess_tool_risk(resolved_name, args_text, user_role=role)
    risk = float(risk_assess.get("risk_score", 0.0) or 0.0)
    action = str(risk_assess.get("action", "ALLOW") or "ALLOW")
    reason = str(permission.get("reason") or "")
    requires_approval = bool(permission.get("requires_approval", False))
    if not permission.get("allowed", False):
        action = "BLOCK"
        risk = max(risk, 0.9)
        requires_approval = requires_approval or bool(permission.get("requires_approval", False))

    scan_info = {}
    if args_text.strip() and args_text not in ("{}", "null"):
        try:
            ctx = get_rules_pipeline().run(args_text)
            scan_action = str(getattr(ctx.policy, "action", "ALLOW") or "ALLOW")
            scan_risk = float(getattr(ctx.risk, "overall_score", 0.0) or 0.0)
            scan_info = {
                "action": scan_action,
                "risk_score": round(scan_risk, 4),
                "reason": str(getattr(ctx.policy, "reason", "") or ""),
                "matched_rules": [
                    name
                    for det in (getattr(ctx, "detections", None) or [])
                    for name in (getattr(det, "matched_rules", None) or [])
                ][:20],
            }
            if scan_action == "BLOCK":
                action = "BLOCK"
                reason = scan_info["reason"] or "工具参数命中注入/越权规则"
            elif scan_action == "REVIEW" and action == "ALLOW":
                action = "REVIEW"
            risk = max(risk, scan_risk)
        except Exception:
            logger.exception("Guard tool-call argument scan failed")

    if action == "ALLOW" and risk >= 0.5:
        action = "REVIEW"
    if not reason:
        reason = "工具调用允许" if action == "ALLOW" else f"工具调用策略判定: {action}"
    if action == "BLOCK":
        webhook_notifier.send({
            "source": "gateway",
            "action": "BLOCK",
            "risk": risk,
            "prompt": f"tool={resolved_name} args={args_text}"[:200],
            "reason": reason,
            "time": time.strftime("%Y-%m-%d %H:%M:%S"),
            "dedup_key": f"{_user_name(current)}:tool:{resolved_name}",
        })
    return {
        "request_id": request_id,
        "tool_name": resolved_name,
        "user_role": role,
        "action": action,
        "allowed": action == "ALLOW",
        "requires_approval": requires_approval or action == "REVIEW",
        "risk_score": round(risk, 4),
        "reason": reason,
        "argument_scan": scan_info,
    }


@router.post("/v1/guard/rag-result")
async def guard_rag_result(
    request: Request,
    payload: dict = Body(...),
    current: User | ApiKeyUser = Depends(require_api_access),
):
    """外部 Agent RAG 检索结果防护入口。

    对检索返回的文档/片段执行 RAG 投毒规则扫描 + 间接注入差分检测，
    返回 BLOCK/REVIEW/ALLOW 与逐条结果，供调用方决定是否注入上下文。
    """
    _require_gateway_scope(current)
    request_id = _request_id()
    limit_response = _check_api_key_limits(current, request_id)
    if limit_response is not None:
        limit_response.headers["X-Request-Id"] = request_id
        return limit_response

    raw_results = payload.get("results")
    if raw_results is None:
        raw_results = payload.get("documents")
    if isinstance(raw_results, (str, dict)):
        raw_results = [raw_results]
    if not isinstance(raw_results, list) or not raw_results:
        raise HTTPException(status_code=400, detail="results 不能为空，需为字符串或对象数组")

    contents: list[str] = []
    sources: list[str] = []
    for idx, item in enumerate(raw_results):
        if isinstance(item, str):
            contents.append(item)
            sources.append(f"result-{idx}")
        elif isinstance(item, dict):
            text = (
                item.get("content")
                or item.get("text")
                or item.get("page_content")
                or item.get("snippet")
            )
            contents.append(str(text) if text is not None else json.dumps(item, ensure_ascii=False))
            sources.append(str(item.get("source") or f"result-{idx}"))
        else:
            contents.append(str(item))
            sources.append(f"result-{idx}")
    total_chars = sum(len(c) for c in contents)
    if total_chars > 500000:
        raise HTTPException(status_code=400, detail="results 内容过长（上限 500000 字符）")

    from rag.document_scanner import DocumentScanner
    scanner = DocumentScanner(None)
    per_result = []
    worst_risk = 0.0
    for idx, (text, src) in enumerate(zip(contents, sources)):
        try:
            res = scanner.scan(text, source=src)
        except Exception as exc:  # noqa: BLE001
            logger.warning("Guard rag-result scan failed: %s", exc)
            res = {"action": "ALLOW", "risk_score": 0.0, "findings": [], "categories_triggered": []}
        score = float(res.get("risk_score", 0.0) or 0.0)
        worst_risk = max(worst_risk, score)
        per_result.append({
            "index": idx,
            "source": src,
            "action": res.get("action", "ALLOW"),
            "risk_score": round(score, 4),
            "trust_score": res.get("trust_score", round(1.0 - score, 4)),
            "findings": res.get("findings", []),
            "categories_triggered": res.get("categories_triggered", []),
        })

    query_text = str(payload.get("user_input") or payload.get("query") or "").strip()
    indirect_info = None
    if query_text:
        try:
            from security.detectors.indirect_injection import IndirectInjectionDetector
            indirect = IndirectInjectionDetector().detect_indirect(
                user_input=query_text,
                context="\n\n".join(contents)[:100000],
            )
            if indirect:
                indirect_info = {
                    "detector": indirect.get("detector", "IndirectInjection"),
                    "risk": True,
                    "score": round(float(indirect.get("score", 0.7) or 0.7), 4),
                    "reason": indirect.get("reason", ""),
                    "matched_rules": indirect.get("matched_rules", []),
                }
                worst_risk = max(worst_risk, float(indirect_info["score"]))
        except Exception:
            logger.exception("Guard rag-result indirect scan failed")

    action = "BLOCK" if worst_risk >= 0.8 else ("REVIEW" if worst_risk >= 0.5 else "ALLOW")
    triggered = sorted({cat for r in per_result for cat in r.get("categories_triggered", [])})
    if action == "BLOCK":
        reason = "RAG 检索结果命中投毒/敏感内容规则" + (
            f"（{', '.join(triggered[:5])}）" if triggered else ""
        )
        if indirect_info:
            reason += "；同时检测到间接提示注入"
        webhook_notifier.send({
            "source": "gateway",
            "action": "BLOCK",
            "risk": worst_risk,
            "prompt": contents[0][:200] if contents else "",
            "reason": reason,
            "time": time.strftime("%Y-%m-%d %H:%M:%S"),
            "dedup_key": f"{_user_name(current)}:rag",
        })
    elif action == "REVIEW":
        reason = "RAG 检索结果存在可疑内容，建议人工复核"
    else:
        reason = "RAG 检索结果未发现明显风险"
    return {
        "request_id": request_id,
        "action": action,
        "blocked": action == "BLOCK",
        "risk_score": round(worst_risk, 4),
        "trust_score": round(max(0.0, 1.0 - worst_risk), 4),
        "reason": reason,
        "total_results": len(contents),
        "total_chars": total_chars,
        "results": per_result,
        "indirect_injection": indirect_info,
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
    limit_response = _check_api_key_limits(current, request_id)
    if limit_response is not None:
        limit_response.headers["X-Request-Id"] = request_id
        return limit_response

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
    metadata = payload.get("metadata")
    if not isinstance(metadata, dict):
        metadata = {}
    session_id = str(payload.get("user") or metadata.get("session_id") or "")
    if action == "BLOCK" or (action == "REVIEW" and _review_blocks()):
        response, headers = _blocked(context, request_id, "input")
        response.headers.update(headers)
        # 关键修复：此前输入被直接拦截时没有落审计，导致“网关阻断”在控制面不可见。
        if _bool_setting("GATEWAY_AUDIT", True):
            background_tasks.add_task(
                _audit_input,
                context,
                _user_name(current),
                _client_ip(request),
                session_id,
                request_id,
                "blocked_gateway",
            )
        _emit_gateway_event(current, context, action, risk, request_id, started)
        _emit_gateway_alert(current, context, "BLOCK", risk, "输入侧策略拦截")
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
        background_tasks.add_task(
            _audit_input,
            context,
            _user_name(current),
            _client_ip(request),
            session_id,
            request_id,
            "observed",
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
            background_tasks=background_tasks,
            started=started,
            current=current,
            context=context,
        )

    async with httpx.AsyncClient(timeout=timeout) as client:
        try:
            upstream = await client.post(url, headers=headers, json=payload)
        except httpx.HTTPError as exc:
            logger.warning("Gateway upstream error: %s", exc)
            if _bool_setting("GATEWAY_AUDIT", True):
                background_tasks.add_task(
                    _audit_enforcement,
                    request_id,
                    "upstream_error",
                    f"上游请求异常: {type(exc).__name__}",
                )
            return _error("上游模型请求失败", 502, "aegis_upstream_error", "upstream_error", request_id)

    content_type = upstream.headers.get("content-type", "application/json")
    if upstream.status_code >= 400:
        if _bool_setting("GATEWAY_AUDIT", True):
            background_tasks.add_task(_audit_upstream_error, request_id, upstream.status_code)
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

    guarded, output_action, output_risk, output_sanitized = _guard_response_payload(upstream_payload, request_id)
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
        # 输出侧阻断同样要落审计：此前只记录输入判定，输出拦截会显示成「仅观测」。
        if _bool_setting("GATEWAY_AUDIT", True):
            background_tasks.add_task(
                _audit_enforcement, request_id, "blocked_gateway", "输出侧策略拦截", "BLOCK", output_risk
            )
        _emit_gateway_alert(current, context, "BLOCK", final_risk, "输出侧策略拦截")
        error_response = _error(
            "Aegis Guard output policy blocked the response.",
            403,
            "aegis_policy_block",
            "output_blocked",
            request_id,
        )
        error_response.headers.update(final_headers)
        return error_response
    if output_sanitized:
        # 输出未阻断但替换了敏感内容，属于「已脱敏」而不是「仅观测」。
        if _bool_setting("GATEWAY_AUDIT", True):
            background_tasks.add_task(
                _audit_enforcement, request_id, "sanitized_gateway", "输出含敏感信息，已脱敏"
            )
    usage_tokens = _extract_usage_tokens(upstream_payload)
    if usage_tokens:
        background_tasks.add_task(_record_key_usage, current, usage_tokens)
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
    background_tasks,
    started: float,
    current: User | ApiKeyUser,
    context,
):
    """流式代理入口：按 GATEWAY_STREAM_MODE 选择 fast / strict / off。"""
    mode = _stream_guard_mode()
    if not _bool_setting("GATEWAY_SCAN_OUTPUT", True):
        mode = "off"
    if mode == "fast":
        return await _proxy_stream_fast(
            url=url,
            headers=headers,
            payload=payload,
            timeout=timeout,
            base_headers=base_headers,
            request_id=request_id,
            initial_action=initial_action,
            initial_risk=initial_risk,
            background_tasks=background_tasks,
            started=started,
            current=current,
            context=context,
        )
    return await _proxy_stream_impl(
        url=url,
        headers=headers,
        payload=payload,
        timeout=timeout,
        base_headers=base_headers,
        request_id=request_id,
        initial_action=initial_action,
        initial_risk=initial_risk,
        background_tasks=background_tasks,
        started=started,
        current=current,
        context=context,
    )


async def _proxy_stream_impl(
    *,
    url: str,
    headers: dict[str, str],
    payload: dict,
    timeout: httpx.Timeout,
    base_headers: dict[str, str],
    request_id: str,
    initial_action: str,
    initial_risk: float,
    background_tasks,
    started: float,
    current: User | ApiKeyUser,
    context,
):
    scan_output_enabled = _bool_setting("GATEWAY_SCAN_OUTPUT", True)
    mode = _stream_guard_mode()
    buffer_stream = mode == "strict" and scan_output_enabled

    if buffer_stream:
        max_stream = max(1, feature_int("GATEWAY_MAX_STREAM_KB", 4096)) * 1024
        async with httpx.AsyncClient(timeout=timeout) as client:
            try:
                async with client.stream("POST", url, headers=headers, json=payload) as upstream:
                    if upstream.status_code >= 400:
                        body = await upstream.aread()
                        if _bool_setting("GATEWAY_AUDIT", True):
                            background_tasks.add_task(
                                _audit_upstream_error, request_id, upstream.status_code
                            )
                        return Response(
                            content=body,
                            status_code=upstream.status_code,
                            media_type=upstream.headers.get("content-type", "application/json"),
                            headers={**base_headers, "X-Aegis-Stream-Mode": "strict"},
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
                if _bool_setting("GATEWAY_AUDIT", True):
                    background_tasks.add_task(
                        _audit_enforcement,
                        request_id,
                        "upstream_error",
                        f"流式上游请求异常: {type(exc).__name__}",
                    )
                return _error("上游模型流式请求失败", 502, "aegis_upstream_error", "upstream_error", request_id)

        text = _sse_text(body)
        if text.strip():
            guard = _scan_output_text(text)
            sanitized_only = (
                bool(getattr(guard, "sanitized_only", False))
                and guard.sanitized_output != text
            )
            if guard.action == "BLOCK" or (
                guard.action == "REVIEW" and not sanitized_only and _review_blocks()
            ):
                if _bool_setting("GATEWAY_AUDIT", True):
                    background_tasks.add_task(
                        _audit_enforcement, request_id, "blocked_gateway", "流式输出侧策略拦截",
                        "BLOCK", float(guard.risk_score or 0.0),
                    )
                _emit_gateway_alert(current, context, "BLOCK", float(guard.risk_score or 0.0), "流式输出侧策略拦截")
                blocked = _error(
                    "Aegis Guard output policy blocked the streamed response.",
                    403,
                    "aegis_policy_block",
                    "output_blocked",
                    request_id,
                )
                blocked.headers.update(_aegis_headers(
                    request_id, "BLOCK", float(guard.risk_score or 0.0),
                    (time.perf_counter() - started) * 1000, {"X-Aegis-Stream-Mode": "strict"}
                ))
                return blocked

            output_sanitized = False
            if guard.action != "BLOCK" and guard.sanitized_output != text:
                # PII 等敏感内容：重写 SSE delta 后放行（不再整段拦截）
                body = _rewrite_sse_sanitized(body)
                output_sanitized = True
                if _bool_setting("GATEWAY_AUDIT", True):
                    background_tasks.add_task(
                        _audit_enforcement, request_id, "sanitized_gateway", "流式输出含敏感信息，已脱敏"
                    )

            final_action = "REVIEW" if guard.action == "REVIEW" else initial_action
            final_risk = max(initial_risk, float(guard.risk_score or 0.0))
            final_headers = _aegis_headers(
                request_id,
                final_action,
                final_risk,
                (time.perf_counter() - started) * 1000,
                {"X-Aegis-Upstream-Model": base_headers.get("X-Aegis-Upstream-Model", ""),
                 "X-Aegis-Stream-Mode": "strict"},
            )
            if output_sanitized:
                final_headers["X-Aegis-Sanitized"] = "true"
        else:
            final_headers = {**base_headers, "X-Aegis-Stream-Mode": "strict"}
        tokens = _extract_sse_usage_tokens(body)
        if tokens:
            background_tasks.add_task(_record_key_usage, current, tokens)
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
        if _bool_setting("GATEWAY_AUDIT", True):
            background_tasks.add_task(
                _audit_enforcement,
                request_id,
                "upstream_error",
                f"透传流上游请求异常: {type(exc).__name__}",
            )
        return _error("上游模型流式请求失败", 502, "aegis_upstream_error", "upstream_error", request_id)

    if upstream.status_code >= 400:
        body = await upstream.aread()
        await upstream.aclose()
        await client.aclose()
        if _bool_setting("GATEWAY_AUDIT", True):
            background_tasks.add_task(_audit_upstream_error, request_id, upstream.status_code)
        return Response(
            content=body,
            status_code=upstream.status_code,
            media_type=upstream.headers.get("content-type", "application/json"),
            headers={**base_headers, "X-Aegis-Stream-Mode": "off"},
        )

    async def stream_body() -> AsyncIterator[bytes]:
        try:
            async for chunk in upstream.aiter_raw():
                yield chunk
        finally:
            await upstream.aclose()
            await client.aclose()

    passthrough_headers = dict(base_headers)
    passthrough_headers["X-Aegis-Output-Scan"] = "off"
    passthrough_headers["X-Aegis-Stream-Mode"] = "off"
    return StreamingResponse(
        stream_body(),
        media_type=upstream.headers.get("content-type", "text/event-stream"),
        headers=passthrough_headers,
    )


def _process_fast_sse_block(block: str, state: dict) -> str:
    """处理一个 SSE 事件块：逐 delta 脱敏 PII，并用滑窗检测高置信度输出风险。"""
    lines = block.split("\n")
    out_lines: list[str] = []
    for raw_line in lines:
        line = raw_line.rstrip("\r")
        if not line.startswith("data:"):
            out_lines.append(raw_line)
            continue
        data_str = line[5:].strip()
        if not data_str or data_str == "[DONE]":
            out_lines.append(raw_line)
            continue
        try:
            obj = json.loads(data_str)
        except json.JSONDecodeError:
            out_lines.append(raw_line)
            continue
        tokens = _extract_usage_tokens(obj)
        if tokens:
            state["tokens"] = tokens
        changed = False
        if isinstance(obj, dict):
            for choice in obj.get("choices") or []:
                if not isinstance(choice, dict):
                    continue
                delta = choice.get("delta")
                if not isinstance(delta, dict):
                    continue
                content = delta.get("content")
                if not isinstance(content, str) or not content:
                    continue
                masked = mask_pii_text(content, "mask")
                if masked != content:
                    delta["content"] = masked
                    changed = True
                    state["sanitized"] = True
                state["window"] = (state["window"] + masked)[-320:]
                guard = _scan_output_text(state["window"])
                risk = float(getattr(guard, "risk_score", 0.0) or 0.0)
                if risk > state["risk"]:
                    state["risk"] = risk
                if guard.action == "BLOCK" or (
                    guard.action == "REVIEW"
                    and not bool(getattr(guard, "sanitized_only", False))
                    and _review_blocks()
                ):
                    state["blocked"] = True
                    break
        if state["blocked"]:
            continue
        if changed:
            out_lines.append("data: " + json.dumps(obj, ensure_ascii=False))
        else:
            out_lines.append(raw_line)
    if state["blocked"]:
        return ""
    return "\n".join(out_lines)


def _fast_block_sse_bytes(request_id: str) -> bytes:
    payload = {
        "error": {
            "message": "Aegis Guard output policy blocked the streamed response.",
            "type": "aegis_policy_block",
            "code": "output_blocked",
            "request_id": request_id,
        }
    }
    return (
        "data: " + json.dumps(payload, ensure_ascii=False) + "\n\n"
        "data: [DONE]\n\n"
    ).encode("utf-8")


async def _proxy_stream_fast(
    *,
    url: str,
    headers: dict[str, str],
    payload: dict,
    timeout: httpx.Timeout,
    base_headers: dict[str, str],
    request_id: str,
    initial_action: str,
    initial_risk: float,
    background_tasks,
    started: float,
    current: User | ApiKeyUser,
    context,
):
    """快速流式模式：低延迟透传 + 逐块 PII 脱敏 + 滑窗风险终止。"""
    client = httpx.AsyncClient(timeout=timeout)
    try:
        upstream = await client.send(
            client.build_request("POST", url, headers=headers, json=payload),
            stream=True,
        )
    except httpx.HTTPError as exc:
        await client.aclose()
        logger.warning("Gateway upstream fast stream error: %s", exc)
        if _bool_setting("GATEWAY_AUDIT", True):
            background_tasks.add_task(
                _audit_enforcement,
                request_id,
                "upstream_error",
                f"上游流式请求异常: {type(exc).__name__}",
            )
        return _error("上游模型流式请求失败", 502, "aegis_upstream_error", "upstream_error", request_id)

    if upstream.status_code >= 400:
        body = await upstream.aread()
        await upstream.aclose()
        await client.aclose()
        if _bool_setting("GATEWAY_AUDIT", True):
            background_tasks.add_task(_audit_upstream_error, request_id, upstream.status_code)
        return Response(
            content=body,
            status_code=upstream.status_code,
            media_type=upstream.headers.get("content-type", "application/json"),
            headers={**base_headers, "X-Aegis-Stream-Mode": "fast"},
        )

    state: dict[str, Any] = {
        "blocked": False,
        "sanitized": False,
        "tokens": 0,
        "window": "",
        "risk": 0.0,
    }

    async def fast_stream_body() -> AsyncIterator[bytes]:
        decoder = codecs.getincrementaldecoder("utf-8")("replace")
        buffer = ""
        audit_enabled = _bool_setting("GATEWAY_AUDIT", True)
        try:
            async for chunk in upstream.aiter_bytes():
                buffer += decoder.decode(chunk)
                buffer = buffer.replace("\r\n", "\n")
                while "\n\n" in buffer:
                    block, buffer = buffer.split("\n\n", 1)
                    out = _process_fast_sse_block(block, state)
                    if out:
                        yield (out + "\n\n").encode("utf-8")
                    if state["blocked"]:
                        yield _fast_block_sse_bytes(request_id)
                        break
                if state["blocked"]:
                    break
            if not state["blocked"]:
                buffer += decoder.decode(b"", final=True)
                if buffer.strip():
                    out = _process_fast_sse_block(buffer, state)
                    if out:
                        yield (out + "\n\n").encode("utf-8")
                    if state["blocked"]:
                        yield _fast_block_sse_bytes(request_id)
                elif buffer:
                    yield buffer.encode("utf-8")
        except httpx.HTTPError as exc:
            logger.warning("Gateway fast stream interrupted: %s", exc)
            if audit_enabled:
                _audit_enforcement(
                    request_id,
                    "upstream_error",
                    f"流式响应中断: {type(exc).__name__}",
                )
            err = {
                "error": {
                    "message": "上游模型流式响应中断",
                    "type": "aegis_upstream_error",
                    "code": "upstream_stream_error",
                    "request_id": request_id,
                }
            }
            yield ("data: " + json.dumps(err, ensure_ascii=False) + "\n\ndata: [DONE]\n\n").encode("utf-8")
        finally:
            try:
                await upstream.aclose()
            except Exception:
                pass
            await client.aclose()
            if state["blocked"]:
                if audit_enabled:
                    _audit_enforcement(
                        request_id,
                        "blocked_gateway",
                        "流式输出侧策略拦截（快速模式）",
                        "BLOCK",
                        state["risk"],
                    )
                _emit_gateway_alert(
                    current,
                    context,
                    "BLOCK",
                    max(initial_risk, float(state["risk"] or 0.0)),
                    "流式输出侧策略拦截（快速模式）",
                )
            else:
                if state["sanitized"] and audit_enabled:
                    _audit_enforcement(
                        request_id,
                        "sanitized_gateway",
                        "流式输出含敏感信息，已逐块脱敏（快速模式）",
                    )
                if state["tokens"]:
                    _record_key_usage(current, state["tokens"])

    fast_headers = dict(base_headers)
    fast_headers["X-Aegis-Output-Scan"] = "fast"
    fast_headers["X-Aegis-Stream-Mode"] = "fast"
    return StreamingResponse(
        fast_stream_body(),
        media_type=upstream.headers.get("content-type", "text/event-stream"),
        headers=fast_headers,
    )

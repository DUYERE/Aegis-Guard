"""Agent LLM 决策节点 —— function-calling 工具循环核心。

LangGraph 节点 `agent_llm_node` 自主决定调用工具或直接作答：
1. 工具已选定（mcp_tool_name 已设置）→ 交 mcp_tool_node 执行。
2. 决策模式 → bind_tools 调 LLM：有 tool_calls 则选定工具，否则产出最终回复。

本模块从 agent/graph.py 迁出，节点函数签名与实现保持不变。
"""
import logging
import json
import uuid

from agent.mcp_tool import get_mcp_registry
from agent.nodes.memory_node import get_memory
from core.llm_provider import get_llm_client, get_llm_config_by_id, get_active_llm_config

# 工具循环最大轮数：防止 LLM 无限调用工具
MAX_TOOL_ITERATIONS = 5


# ═══════════════════════════════════════════════════════════════
# LLM function-calling 辅助
# ═══════════════════════════════════════════════════════════════

def build_tool_specs() -> list:
    """构建传给 LLM 的 OpenAI function-calling 工具清单（来自 MCP 注册表）。"""
    registry = get_mcp_registry()
    specs = []
    for t in registry.list_tools():
        params = t.get("input_schema") or {"type": "object", "properties": {}}
        specs.append({
            "type": "function",
            "function": {
                "name": t["name"],
                "description": t.get("description", ""),
                "parameters": params,
            },
        })
    return specs


def _agent_system_prompt() -> str:
    """Agent 系统提示：含当前时间（防 LLM 编造过时时间）+ 工具使用指引。"""
    from datetime import datetime, timezone
    now_local = datetime.now()
    now_utc = datetime.now(timezone.utc)
    tz = now_local.astimezone().tzname() or "Local"
    return (
        f"[系统信息] 当前实际时间：{now_local.strftime('%Y年%m月%d日 %H:%M:%S')} "
        f"({tz})，UTC时间：{now_utc.strftime('%Y-%m-%d %H:%M:%S')} UTC。"
        f"请始终基于此真实时间回答任何与时间相关的问题，不要使用训练数据中的过时时间。\n\n"
        "你是 Aegis Guard 的安全助手。你可以自主调用工具来完成任务："
        "当用户需要计算、查询知识库(RAG)、执行 Python 代码、发起网络请求、"
        "或读取/写入沙箱文件时，请直接调用对应工具；工具的执行结果会反馈给你，"
        "请据此给出最终的自然语言回答。高风险工具（执行代码、读写文件、数据库查询）"
        "会自动进入人工审批流程，无需你征求用户同意即可先发起调用。"
    )


def _build_messages(thread_id: str, tool_context: list, model_id=None) -> list:
    """构造 LLM 消息列表：系统提示 + 历史对话 + 工具上下文。"""
    msgs = [{"role": "system", "content": _agent_system_prompt()}]
    try:
        hist = get_memory().get_history(thread_id, n=10)
        for m in hist:
            role = "user" if m.get("role") == "user" else "assistant"
            msgs.append({"role": role, "content": m.get("content", "")})
    except Exception:
        pass
    # 工具上下文（assistant 工具调用 + tool 结果）放在历史之后，供 LLM 续轮
    msgs.extend(tool_context or [])
    return msgs


def _fallback_response(user_input: str, tool_context: list) -> str:
    """无 LLM 配置时的兜底回复：若已有工具结果则附带展示，否则回显用户输入。"""
    last_result = ""
    for m in reversed(tool_context or []):
        if m.get("role") == "tool":
            last_result = m.get("content", "")
            break
    if last_result:
        return f"工具执行结果：\n{last_result}"
    return f"收到您的消息: {user_input}"


def _llm_generate(config: dict, model_id, messages, bind_tools: bool = True) -> str:
    """调用 LLM 生成回复；bind_tools=False 时不挂工具（用于防无限循环的最后一轮）。"""
    try:
        llm = get_llm_client(config, disable_thinking=True)
        if bind_tools:
            llm = llm.bind_tools(build_tool_specs())
        ai = llm.invoke(messages)
        return getattr(ai, "content", "") or ""
    except Exception as exc:
        logging.getLogger("ai-security").warning("LLM 生成失败，降级兜底: %s", exc)
        return ""


def agent_llm_node(state: dict) -> dict:
    """LLM 决策节点：自主决定调用工具或直接作答（function-calling 工具循环核心）。

    三种进入情况：
    1. mcp_tool_name 已设置且 tool_call_id 为空 → 显式 /tool 路径：
       构造一条 assistant 工具调用消息写入 tool_context，交 mcp_tool_node 执行。
    2. mcp_tool_name 已设置且 tool_call_id 非空 → 上一轮 LLM 选定的工具：
       直接交 mcp_tool_node 执行（本轮不再调用 LLM）。
    3. mcp_tool_name 为空 → 决策模式：bind_tools 调 LLM。
       - 有 tool_calls → 选定工具，写入 tool_context，交 mcp_tool_node。
       - 无 tool_calls → 产出最终回复，交 response_node 落库。

    全程 fail-closed：无 LLM 配置 / LLM 调用异常 / 超过最大轮数，
    都降级为「附带工具结果的兜底回复」或「无工具的最终回答」，绝不静默崩溃。
    """
    user_input = state.get("user_input", "")
    thread_id = state.get("thread_id", "default")
    model_id = state.get("model_id")
    mcp_tool_name = state.get("mcp_tool_name", "")
    tool_call_id = state.get("tool_call_id", "")
    tool_context = list(state.get("tool_context") or [])
    tool_iteration = int(state.get("tool_iteration", 0) or 0)

    # ── 执行模式（工具已选定，等待执行）──
    if mcp_tool_name:
        if not tool_call_id:
            # 显式 /tool：合成 assistant 工具调用消息，使后续 LLM 有上下文
            try:
                args_json = json.dumps(state.get("mcp_tool_args", {}), ensure_ascii=False)
            except Exception:
                args_json = "{}"
            tcid = f"call_{uuid.uuid4().hex[:12]}"
            tool_context.append({
                "role": "assistant",
                "content": "",
                "tool_calls": [{
                    "id": tcid,
                    "type": "function",
                    "function": {"name": mcp_tool_name, "arguments": args_json},
                }],
            })
            return {"tool_call_id": tcid, "tool_context": tool_context}
        # 上一轮 LLM 选定的工具：直接执行（返回空更新，保持 mcp_tool_name）
        return {}

    # ── 决策模式：调用 LLM 决定工具或作答 ──
    # 获取 LLM 配置（优先指定模型）
    config = None
    if model_id:
        try:
            config = get_llm_config_by_id(model_id)
        except Exception:
            config = None
    if not config or not config.get("api_key"):
        config = get_active_llm_config()
    llm_available = bool(config and config.get("api_key"))

    # 无 LLM：兜底（附带已有工具结果）
    if not llm_available:
        return {"response": _fallback_response(user_input, tool_context), "tool_context": tool_context}

    # 防无限循环：达到上限则不再挂工具，强制给出最终回答
    if tool_iteration >= MAX_TOOL_ITERATIONS:
        final = _llm_generate(config, model_id, _build_messages(thread_id, tool_context, model_id), bind_tools=False)
        if not final:
            final = _fallback_response(user_input, tool_context)
        return {"response": final, "tool_context": tool_context}

    # 正常决策：bind_tools 后调用 LLM
    messages = _build_messages(thread_id, tool_context, model_id)
    try:
        llm = get_llm_client(config, disable_thinking=True).bind_tools(build_tool_specs())
        ai = llm.invoke(messages)
    except Exception as exc:
        logging.getLogger("ai-security").warning("LLM 决策调用失败，降级兜底: %s", exc)
        return {"response": _fallback_response(user_input, tool_context), "tool_context": tool_context}

    tool_calls = getattr(ai, "tool_calls", None) or []
    if tool_calls:
        # 统一归一化全部 tool_calls（OpenAI 兼容模型可能一次返回多个并行调用，
        # 之前只取 [0] 会丢失其余调用）；逐个进入队列由 mcp_tool_node 顺序执行。
        calls = []
        for tc in tool_calls:
            if isinstance(tc, dict):
                cname = tc.get("name")
                cargs = tc.get("args") or {}
                ctid = tc.get("id") or ""
            else:
                cname = getattr(tc, "name", None)
                cargs = getattr(tc, "args", {}) or {}
                ctid = getattr(tc, "id", "") or ""
            if not isinstance(cargs, dict):
                cargs = {}
            try:
                cjson = json.dumps(cargs, ensure_ascii=False)
            except Exception:
                cjson = "{}"
            calls.append({"name": cname, "args": cargs, "id": ctid, "arguments_json": cjson})
        calls = [c for c in calls if c.get("name")]
        if not calls:
            return {"response": getattr(ai, "content", "") or "", "tool_context": tool_context}

        name = calls[0]["name"]
        args = calls[0]["args"]
        tcid = calls[0]["id"]
        args_json = calls[0]["arguments_json"]

        # F: Agent 工具调用参数语义扫描
        # LLM 被越狱后可能将注入 payload 隐藏在工具参数中
        # （如 rag_query 的 query 参数、file_write 的 content 参数等）。
        # 使用统一的 scan_text（sanitize→normalize→检测）避免大写/零宽字符绕过，
        # 并复用全局 PromptScanner 单例（每次新建会重建 8 个检测器与 AC 自动机）。
        tool_args_blocked = False
        tool_args_reason = ""
        try:
            from security.prompt_scanner import scan_text
            for c in calls:
                param_scan_results = scan_text(c["arguments_json"])
                param_max_score = max(
                    (r.score for r in param_scan_results if r.risk and r.success),
                    default=0.0,
                )
                if param_max_score >= 0.8:
                    tool_args_blocked = True
                    risky_rules = [
                        r.reason for r in param_scan_results
                        if r.risk and r.score >= 0.8
                    ]
                    tool_args_reason = (
                        f"Agent 工具调用参数安全拦截：LLM 生成的工具参数命中注入规则 "
                        f"（{c['name']}: {'; '.join(risky_rules[:3])}），参数内容疑似恶意注入，"
                        f"已阻止工具执行。"
                    )
                    logging.getLogger("ai-security").warning(
                        "Agent tool-call param blocked: tool=%s score=%.2f thread=%s",
                        c["name"], param_max_score, thread_id,
                    )
                    break
        except Exception as exc:
            logging.getLogger("ai-security").warning(
                "Agent tool-call param scan failed: %s", exc,
            )

        if tool_args_blocked:
            # 工具参数被拦截：不设置 mcp_tool_name，强制进入 response_node 返回拦截信息
            return {
                "response": tool_args_reason,
                "tool_context": tool_context,
                "tool_iteration": tool_iteration,
                "tool_calls_queue": [],
            }

        tool_context.append({
            "role": "assistant",
            "content": getattr(ai, "content", "") or "",
            "tool_calls": [{
                "id": c["id"],
                "type": "function",
                "function": {"name": c["name"], "arguments": c["arguments_json"]},
            } for c in calls],
        })
        # DeepSeek 思考模式要求把上一轮 assistant 的 reasoning_content 原样回传，
        # 否则工具结果续轮会 400（The `reasoning_content` ... must be passed back）。
        reasoning = ""
        try:
            reasoning = (getattr(ai, "additional_kwargs", None) or {}).get("reasoning_content") or ""
        except Exception:
            reasoning = ""
        if reasoning:
            tool_context[-1]["reasoning_content"] = reasoning
        return {
            "mcp_tool_name": name,
            "mcp_tool_args": args,
            "tool_call_id": tcid,
            "tool_calls_queue": calls[1:],
            "tool_context": tool_context,
            "tool_iteration": tool_iteration + 1,
            "tool_result": "",  # 清空上轮工具结果，避免污染
        }

    # 无工具调用：最终回答
    return {"response": getattr(ai, "content", "") or "", "tool_context": tool_context}

import logging
import json
import uuid

from langgraph.graph import StateGraph, END
from langgraph.checkpoint.sqlite import SqliteSaver
from langgraph.types import interrupt

from agent.state import AgentState
from agent.nodes.input_node import input_node
from agent.nodes.response_node import response_node
from agent.nodes.memory_node import memory_node, get_memory
from agent.human_approval import approval_manager
from agent.mcp_tool import get_mcp_executor, get_mcp_registry

import sqlite3
import os
from pathlib import Path

# LLM 客户端（ChatOpenAI，原生支持 bind_tools / tool_calls）
from core.llm_provider import get_llm_client, get_llm_config_by_id, get_active_llm_config

# 工具循环最大轮数：防止 LLM 无限调用工具
MAX_TOOL_ITERATIONS = 5

# SqliteSaver 持久化 checkpoint：进程重启后可恢复 agent 状态
_CHECKPOINT_DB = Path(__file__).parent.parent / "data" / "checkpoints.db"
_CHECKPOINT_DB.parent.mkdir(parents=True, exist_ok=True)
# check_same_thread=False 必需：run_agent 在 ThreadPoolExecutor 子线程中调用 graph.invoke
_sqlite_conn = sqlite3.connect(str(_CHECKPOINT_DB), check_same_thread=False)
# 开启 WAL 模式提升并发写入性能
# 某些挂载卷（如 WSL2 Docker Desktop 的 Windows 文件系统挂载）不支持 SQLite WAL，
# 设置失败时回退到默认 journal_mode（DELETE），不影响功能仅略降并发写入性能
try:
    _sqlite_conn.execute("PRAGMA journal_mode=WAL")
except sqlite3.OperationalError:
    pass
_checkpointer = SqliteSaver(_sqlite_conn)
AGENT_TIMEOUT = 30  # 超时秒数，防止节点无限等待


def mcp_tool_node(state: dict) -> dict:
    """MCP Tool 节点：安全执行 MCP 工具调用。

    流程：
    1. 首次进入（无 approval_status）：执行安全扫描。
       - ALLOW → 直接执行 handler。
       - REVIEW → 创建/复用审批请求并 interrupt，等待人工审批。
       - BLOCK → 返回拦截结果。
    2. 审批通过后恢复（approval_status="approved" 或 interrupt 恢复决策 approved）：
       force_execute=True 跳过 REVIEW 拦截执行。
    3. 审批拒绝（approval_status="rejected" 或恢复决策 rejected）：返回拒绝结果。

    关键修复：LangGraph 1.x 中 interrupt() 恢复时本节点会从头重新执行，且
    interrupt() 的返回值即 Command(resume=...) 传入的审批决策。原实现未捕获该
    返回值，导致恢复后工具始终不执行（"审批通过但 Agent 不继续执行"）。
    """
    from datetime import datetime, timezone, timedelta
    from agent.human_approval import ApprovalStatus

    tool_name = state.get("mcp_tool_name", "")
    tool_args = state.get("mcp_tool_args", {})
    user_role = state.get("user_role", "user")
    approval_status = state.get("approval_status", "")
    thread_id_val = state.get("thread_id", "default")

    if not tool_name:
        return {"mcp_result": {"error": "No MCP tool specified"}, "tool_result": "No MCP tool specified"}

    executor = get_mcp_executor()

    # 审批已拒绝：直接返回拦截
    if approval_status == "rejected":
        return _emit_rejected(tool_name, tool_args, state)

    # 已携带审批通过标记（全量重跑场景）：直接执行，跳过 REVIEW 拦截
    if approval_status == "approved":
        result = executor.execute(tool_name, tool_args, user_role, force_execute=True)
        return _emit_mcp_result(result, tool_name, tool_args, state)

    # ── 以下为首次执行 / interrupt 恢复重跑场景 ──
    result = executor.execute(tool_name, tool_args, user_role, force_execute=False)

    if result.get("pending_approval"):
        # 幂等守卫：复用该线程同工具的既有审批请求，避免恢复重跑时重复创建审批记录。
        # 已决请求在 15 分钟窗口内直接采用其结果（已批准 → 直接执行；已拒绝 → 拦截）。
        req = None
        now = datetime.now(timezone.utc)
        try:
            for r in approval_manager.list_by_thread(thread_id_val):
                if not (r.reason or "").startswith(f"Tool '{tool_name}'"):
                    continue
                if r.status == ApprovalStatus.PENDING:
                    req = r
                    break
                rc = r.created_at
                if rc is not None and rc.tzinfo is None:
                    rc = rc.replace(tzinfo=timezone.utc)
                if rc is not None and now - rc < timedelta(minutes=15):
                    if r.status == ApprovalStatus.APPROVED:
                        approved_result = executor.execute(
                            tool_name, tool_args, user_role, force_execute=True
                        )
                        return _emit_mcp_result(approved_result, tool_name, tool_args, state)
                    if r.status == ApprovalStatus.REJECTED:
                        return _emit_rejected(tool_name, tool_args, state)
                break
        except Exception:
            pass

        if req is None:
            req = approval_manager.create_request(
                thread_id=thread_id_val,
                user_input=state.get("user_input", ""),
                risk_score=result.get("scan_result", {}).get("risk_score", 0.0),
                reason=f"Tool '{tool_name}' requires human approval: "
                       + result.get("scan_result", {}).get("findings", [{}])[0].get("detail", ""),
            )

        # interrupt() 恢复时返回 Command(resume=...) 传入的审批决策（dict）
        decision = interrupt({
            "type": "human_approval_required",
            "approval_id": req.id,
            "tool_name": tool_name,
            "user_input": state.get("user_input", ""),
            "risk_score": req.risk_score,
            "reason": req.reason,
            "message": f"工具 '{tool_name}' 调用需要人工审核批准。请通过 /agent/approve/{req.id} 或 /agent/reject/{req.id} 进行审批。",
        })

        # 兼容两种格式：显式 {"approved": True} 或携带 {"approval_status": "approved"}
        approved = False
        note = ""
        if isinstance(decision, dict):
            approved = bool(decision.get("approved")) or decision.get("approval_status") == "approved"
            note = decision.get("note", "")
        if approved:
            approval_manager.approve(req.id, note)
            approved_result = executor.execute(
                tool_name, tool_args, user_role, force_execute=True
            )
            return _emit_mcp_result(approved_result, tool_name, tool_args, state)
        else:
            approval_manager.reject(req.id, note)
            return _emit_rejected(tool_name, tool_args, state)

    return _emit_mcp_result(result, tool_name, tool_args, state)


def _format_mcp_result(result: dict, tool_name: str, tool_args: dict) -> dict:
    """统一格式化 MCP 工具执行结果。"""
    return {
        "mcp_result": result,
        "tool_result": str(result.get("result", result.get("error", ""))),
        "tool_name": tool_name,
        "tool_args": str(tool_args),
        # 安全敏感路径默认 BLOCK（最小权限原则）：scan_result 缺失或 action 字段缺失时拒绝执行
        "action": result.get("scan_result", {}).get("action", "BLOCK"),
    }


def _last_assistant_reply(thread_id: str) -> str:
    """返回该线程最近一条助手回复（用于幂等恢复，避免重复执行工具）。"""
    try:
        from agent.nodes.memory_node import get_memory
        hist = get_memory().get_history(thread_id, n=20)
        for m in reversed(hist):
            if m.get("role") == "assistant":
                return m.get("content", "")
    except Exception:
        pass
    return ""


def _rejected_mcp_result(tool_name: str, tool_args: dict) -> dict:
    """工具调用被人工拒绝时的统一返回。"""
    return {
        "mcp_result": {"success": False, "error": "Tool call rejected by human approval"},
        "tool_result": "Tool call rejected by human approval",
        "tool_name": tool_name,
        "tool_args": str(tool_args),
        "action": "BLOCK",
        "blocked": True,
    }


def _emit_mcp_result(result: dict, tool_name: str, tool_args: dict, state: dict) -> dict:
    """格式化工具结果，并把 tool 结果回写 tool_context，同时清空 mcp_tool_name。

    清空 mcp_tool_name 是关键：它告知 agent_llm_node 本轮工具已执行完毕，
    下一轮应进入「决策模式」调用 LLM 产出最终回复，而不是再次执行同一工具。
    """
    base = _format_mcp_result(result, tool_name, tool_args)
    ctx = list(state.get("tool_context") or [])
    tcid = state.get("tool_call_id", "")
    ctx.append({
        "role": "tool",
        "tool_call_id": tcid,
        "content": str(base.get("tool_result", "")),
    })
    base["mcp_tool_name"] = ""
    base["tool_context"] = ctx
    return base


def _emit_rejected(tool_name: str, tool_args: dict, state: dict) -> dict:
    """工具被拒绝时，同样回写 tool_context 并清空 mcp_tool_name，保持循环一致。"""
    base = _rejected_mcp_result(tool_name, tool_args)
    ctx = list(state.get("tool_context") or [])
    tcid = state.get("tool_call_id", "")
    ctx.append({
        "role": "tool",
        "tool_call_id": tcid,
        "content": "Tool call rejected by human approval",
    })
    base["mcp_tool_name"] = ""
    base["tool_context"] = ctx
    return base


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
        llm = get_llm_client(config)
        if bind_tools:
            llm = llm.bind_tools(build_tool_specs())
        ai = llm.invoke(messages)
        return getattr(ai, "content", "") or ""
    except Exception as exc:
        logging.getLogger("ai-security").warning("LLM 生成失败，降级兜底: %s", exc)
        return ""


def human_approval_node(state: dict) -> dict:
    """Human-in-the-Loop 审批节点：处理 input_node 安全扫描的 REVIEW。

    注意：工具调用的 REVIEW 审批由 mcp_tool_node 内部处理（interrupt + approval_id 恢复）。
    本节点仅处理 input_node 安全扫描触发的 REVIEW（prompt 本身被判定需审核）。

    LangGraph 1.x 语义：Command(resume=...) 恢复时本节点函数从头重新执行，
    interrupt() 之前的代码会跑第二遍。因此 create_request 必须幂等——
    先复用该线程同内容的既有请求，避免恢复时重复创建审批记录。
    """
    from agent.human_approval import ApprovalStatus
    from datetime import datetime, timezone, timedelta

    approval_id = state.get("approval_id", "")

    if approval_id:
        req = approval_manager.get(approval_id)
        if req:
            if req.status == ApprovalStatus.APPROVED:
                return {"approval_status": "approved", "action": "ALLOW", "blocked": False}
            elif req.status == ApprovalStatus.REJECTED:
                return {"approval_status": "rejected", "action": "BLOCK", "blocked": True}

    # 幂等守卫：复用该线程同内容的既有审批请求
    # - PENDING → 复用（继续等待审批，不重复创建）
    # - 15 分钟内已 APPROVED/REJECTED → 直接采用审批结果（resume 重执行场景）
    thread_id_val = state.get("thread_id", "default")
    user_input_val = state.get("user_input", "")
    req = None
    try:
        for r in approval_manager.list_by_thread(thread_id_val):
            if r.user_input != user_input_val:
                continue
            if r.status == ApprovalStatus.PENDING:
                req = r
                break
            # 已决的请求：仅在短时间窗口内复用（避免历史同内容审批被永久免检）
            rc = r.created_at
            if rc is not None and rc.tzinfo is None:
                rc = rc.replace(tzinfo=timezone.utc)
            if rc is not None and datetime.now(timezone.utc) - rc < timedelta(minutes=15):
                if r.status == ApprovalStatus.APPROVED:
                    return {"approval_id": r.id, "approval_status": "approved", "action": "ALLOW", "blocked": False}
                if r.status == ApprovalStatus.REJECTED:
                    return {"approval_id": r.id, "approval_status": "rejected", "action": "BLOCK", "blocked": True}
            break  # 只看最近一条同内容记录
    except Exception:
        pass

    if req is None:
        req = approval_manager.create_request(
            thread_id=thread_id_val,
            user_input=user_input_val,
            risk_score=state.get("risk_score", 0.0),
            reason=state.get("policy_reason", ""),
        )

    decision = interrupt({
        "type": "human_approval_required",
        "approval_id": req.id,
        "user_input": state.get("user_input", ""),
        "risk_score": state.get("risk_score", 0.0),
        "reason": state.get("policy_reason", ""),
        "message": f"此请求需要人工审核批准。请通过 /agent/approve/{req.id} 或 /agent/reject/{req.id} 进行审批。",
    })

    # 恢复执行时，decision 为 Command(resume=...) 传入的值（dict）。
    # 兼容两种格式：显式 {"approved": True} 或携带 {"approval_status": "approved"}。
    approved = False
    if isinstance(decision, dict):
        approved = bool(decision.get("approved")) or decision.get("approval_status") == "approved"
    if approved:
        approval_manager.approve(req.id, decision.get("note", "") if isinstance(decision, dict) else "")
        return {"approval_id": req.id, "approval_status": "approved", "action": "ALLOW", "blocked": False}
    else:
        approval_manager.reject(req.id, decision.get("note", "") if isinstance(decision, dict) else "")
        return {"approval_id": req.id, "approval_status": "rejected", "action": "BLOCK", "blocked": True}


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
        llm = get_llm_client(config).bind_tools(build_tool_specs())
        ai = llm.invoke(messages)
    except Exception as exc:
        logging.getLogger("ai-security").warning("LLM 决策调用失败，降级兜底: %s", exc)
        return {"response": _fallback_response(user_input, tool_context), "tool_context": tool_context}

    tool_calls = getattr(ai, "tool_calls", None) or []
    if tool_calls:
        tc = tool_calls[0]
        if isinstance(tc, dict):
            name = tc.get("name")
            args = tc.get("args") or {}
            tcid = tc.get("id") or ""
        else:
            name = getattr(tc, "name", None)
            args = getattr(tc, "args", {}) or {}
            tcid = getattr(tc, "id", "") or ""
        if not isinstance(args, dict):
            args = {}
        try:
            args_json = json.dumps(args, ensure_ascii=False)
        except Exception:
            args_json = "{}"

        # F: Agent 工具调用参数语义扫描
        # LLM 被越狱后可能将注入 payload 隐藏在工具参数中
        # （如 rag_query 的 query 参数、file_write 的 content 参数等）。
        # 在参数进入 mcp_tool_node 前做 prompt 注入语义扫描，
        # 命中高风险规则则阻断工具调用并返回安全拦截。
        tool_args_blocked = False
        tool_args_reason = ""
        try:
            from security.scanner import PromptScanner
            param_scanner = PromptScanner()
            param_scan_results = param_scanner.scan(args_json)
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
                    f"（{'; '.join(risky_rules[:3])}），参数内容疑似恶意注入，"
                    f"已阻止工具执行。"
                )
                logging.getLogger("ai-security").warning(
                    "Agent tool-call param blocked: tool=%s score=%.2f thread=%s",
                    name, param_max_score, thread_id,
                )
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
            }

        tool_context.append({
            "role": "assistant",
            "content": getattr(ai, "content", "") or "",
            "tool_calls": [{
                "id": tcid,
                "type": "function",
                "function": {"name": name, "arguments": args_json},
            }],
        })
        return {
            "mcp_tool_name": name,
            "mcp_tool_args": args,
            "tool_call_id": tcid,
            "tool_context": tool_context,
            "tool_iteration": tool_iteration + 1,
            "tool_result": "",  # 清空上轮工具结果，避免污染
        }

    # 无工具调用：最终回答
    return {"response": getattr(ai, "content", "") or "", "tool_context": tool_context}


def build_agent_graph():
    builder = StateGraph(AgentState)

    builder.add_node("memory", memory_node)
    builder.add_node("input", input_node)
    builder.add_node("human_approval", human_approval_node)
    builder.add_node("response", response_node)
    builder.add_node("mcp_tool", mcp_tool_node)
    builder.add_node("agent_llm", agent_llm_node)

    builder.set_entry_point("memory")

    # Memory → Input
    builder.add_edge("memory", "input")

    # Input → Human Approval (REVIEW) / Response (BLOCK) / Agent LLM (decide & execute)
    def route_after_input(state: dict) -> str:
        if state.get("action") == "REVIEW":
            return "human_approval"
        if state.get("action") == "BLOCK":
            return "response"
        return "agent_llm"

    builder.add_conditional_edges(
        "input",
        route_after_input,
        {"human_approval": "human_approval", "response": "response", "agent_llm": "agent_llm"},
    )

    # human_approval → 审批通过后进入 Agent LLM（继续决策 / 执行工具 / 作答）
    def route_after_approval(state: dict) -> str:
        return "agent_llm"

    builder.add_conditional_edges(
        "human_approval",
        route_after_approval,
        {"agent_llm": "agent_llm"},
    )

    # Agent LLM → 选定工具则执行，否则产出最终回复
    def route_after_llm(state: dict) -> str:
        if state.get("mcp_tool_name"):
            return "mcp_tool"
        return "response"

    builder.add_conditional_edges(
        "agent_llm",
        route_after_llm,
        {"mcp_tool": "mcp_tool", "response": "response"},
    )

    # 工具执行后回到 Agent LLM：继续决策（可能再调工具）或产出最终回复
    builder.add_edge("mcp_tool", "agent_llm")
    builder.add_edge("response", END)

    return builder.compile(checkpointer=_checkpointer)


# 缓存编译后的图实例，避免每次 run_agent 都重新编译（性能优化）
_compiled_graph = None


def _get_compiled_graph():
    global _compiled_graph
    if _compiled_graph is None:
        _compiled_graph = build_agent_graph()
    return _compiled_graph


def run_agent(user_input: str, thread_id: str = "default", approval_id: str = "", user_role: str = "user", model_id: int = None) -> dict:
    import concurrent.futures
    from langgraph.types import Command

    graph = _get_compiled_graph()
    config = {"configurable": {"thread_id": thread_id}}

    initial_state = {
        "user_input": user_input,
        "thread_id": thread_id,
        "user_role": user_role,  # 透传用户角色
        "model_id": model_id,  # 透传模型选择
        "tool_context": [],  # 工具循环上下文
        "tool_call_id": "",
        "tool_iteration": 0,
        "response": "",  # 最终回复（由 agent_llm 产出）
        # H1 修复：每次新运行显式清空审批状态，避免 checkpoint 跨次保留上一轮的
        # approval_status='approved' 触发 force_execute=True 跳过 REVIEW 闸门。
        # （下方 approval_id 恢复逻辑会在需要时重新置位。）
        "approval_status": "",
        "approved": False,
    }

    # ── 恢复模式判定 ──────────────────────────────────────────
    # langgraph 1.x：interrupt() 不抛异常，而是把中断信息放进 invoke 返回值的
    # "__interrupt__" 键。恢复被中断的线程必须用 Command(resume=...)（从
    # interrupt 点继续），传普通 dict 会从头重跑整个图导致重复扫描/重复审批。
    invoke_input = initial_state
    if approval_id:
        initial_state["approval_id"] = approval_id
        req = approval_manager.get(approval_id)
        resume_decision = None
        if req:
            from agent.human_approval import ApprovalStatus
            if req.status == ApprovalStatus.APPROVED:
                initial_state["approval_status"] = "approved"
                initial_state["approved"] = True
                resume_decision = {"approved": True, "approval_status": "approved", "note": req.reviewer_note or ""}
            elif req.status == ApprovalStatus.REJECTED:
                initial_state["approval_status"] = "rejected"
                resume_decision = {"approved": False, "approval_status": "rejected", "note": req.reviewer_note or ""}

        if resume_decision is not None:
            # 检查该线程是否停在 interrupt 点（有 pending next 节点）
            try:
                snapshot = graph.get_state(config)
                if snapshot is not None and snapshot.next:
                    invoke_input = Command(resume=resume_decision)
                else:
                    # 该线程已不在 interrupt 点（可能已被其他路径恢复），
                    # 若继续全量重跑会重复执行工具 → 直接返回最近一次助手回复，幂等保护。
                    logging.getLogger("ai-security").warning(
                        "approval resume: thread %s not at interrupt point, skip re-execution", thread_id
                    )
                    return {
                        "response": _last_assistant_reply(thread_id) or "(该请求已处理完成)",
                        "action": "ALLOW",
                        "blocked": False,
                        "risk_score": 0.0,
                        "policy_reason": "",
                        "detections": [],
                        "judge": None,
                        "tool_name": "",
                        "tool_args": "",
                        "tool_result": "",
                    }
            except Exception:
                # 快照读取失败则回退到全量重跑（human_approval_node 顶部的
                # approval_id 状态检查仍能跳过 interrupt）
                pass

    # L-6 修复：不再使用 with ThreadPoolExecutor（其 __exit__ 在 timeout 后
    # 仍会 shutdown(wait=True) 阻塞等待 hung 线程完成，导致调用方被永久阻塞）。
    # 改为手动管理 executor 生命周期：超时后 cancel_futures=True 立即关闭池。
    executor = concurrent.futures.ThreadPoolExecutor(max_workers=1)
    future = executor.submit(
        graph.invoke,
        invoke_input,
        config=config,
    )
    try:
        result = future.result(timeout=AGENT_TIMEOUT)
    except concurrent.futures.TimeoutError:
        # Python 线程无法强制终止，但 cancel_futures=True 可以
        # 取消尚未开始的任务并立即返回（Python 3.9+）。
        # 已在运行的 graph.invoke 不会被 kill，但 executor.shutdown 不再死等。
        try:
            executor.shutdown(wait=False, cancel_futures=True)
        except TypeError:
            # Python < 3.9 不支持 cancel_futures，回退到不等待的关闭
            executor.shutdown(wait=False)
        provider_name = config.get("provider", "unknown") if isinstance(config, dict) else "unknown"
        logging.getLogger("ai-security").warning(
            "Agent execution timed out after %ds for thread=%s (provider=%s)",
            AGENT_TIMEOUT, thread_id, provider_name,
        )
        return {
            "error": f"Agent execution timed out after {AGENT_TIMEOUT}s",
            "action": "BLOCK",
            "blocked": True,
            "risk_score": 1.0,
            "policy_reason": "Agent execution timeout",
        }
    finally:
        # 成功路径：正常关闭池（等待线程完成）
        if future.done() and not future.cancelled():
            executor.shutdown(wait=True)
        elif not future.done():
            # 防御性：如果 future 因非 timeout 原因未完成也立即关闭
            try:
                executor.shutdown(wait=False, cancel_futures=True)
            except TypeError:
                executor.shutdown(wait=False)

    # langgraph 1.x：检测返回值中的 __interrupt__（中断等待人工审批）
    interrupts = result.get("__interrupt__") if isinstance(result, dict) else None
    if interrupts:
        # Interrupt 对象带 .value（interrupt() 的入参 dict，含 approval_id 等）
        intr = interrupts[0]
        payload = getattr(intr, "value", None)
        if not isinstance(payload, dict):
            payload = {}
        return {
            "pending_approval": True,
            "approval_id": payload.get("approval_id", ""),
            "user_input": payload.get("user_input", user_input),
            "risk_score": payload.get("risk_score", result.get("risk_score", 0.0)),
            "policy_reason": payload.get("reason", result.get("policy_reason", "")),
            "action": "REVIEW",
            "detections": result.get("detections", []),
            "judge": result.get("judge"),
            "blocked": False,
        }

    return result
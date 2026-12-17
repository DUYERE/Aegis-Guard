"""MCP Tool 节点 —— 安全执行 MCP 工具调用。

LangGraph 节点 `mcp_tool_node` 负责：
1. 首次进入时执行安全扫描（ALLOW / REVIEW / BLOCK）。
2. REVIEW 命中时创建审批请求并 interrupt，等待人工审批后恢复执行。
3. 审批通过则 force_execute 跳过 REVIEW 闸门执行工具；拒绝则返回拦截结果。

本模块从 agent/graph.py 迁出，节点函数签名与实现保持不变。
"""
from langgraph.types import interrupt

import hashlib
import json
import logging

from agent.human_approval import approval_manager
from agent.mcp_tool import get_mcp_executor


def _args_hash(tool_args: dict) -> str:
    """对工具参数做稳定哈希，审批只能放行「同一工具 + 同一参数」。"""
    payload = json.dumps(
        tool_args or {},
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _record_matches_tool(req, tool_name: str, tool_args: dict, user_input: str | None = None) -> bool:
    """审批记录是否精确绑定当前工具调用。

    user_input 传入时同时比对发起审批的 prompt：避免同线程同工具同参数、
    但 prompt 已变化时复用旧审批，导致管理员在审批页看到旧 prompt。
    """
    return (
        getattr(req, "scope", "") == "tool"
        and getattr(req, "tool_name", "") == tool_name
        and getattr(req, "args_hash", "") == _args_hash(tool_args)
        and (user_input is None or getattr(req, "user_input", "") == user_input)
    )


def mcp_tool_node(state: dict) -> dict:
    """MCP Tool 节点：安全执行 MCP 工具调用。

    流程：
    1. 首次进入（无 approval_status）：执行安全扫描。
       - ALLOW → 直接执行 handler。
       - REVIEW → 创建/复用审批请求并 interrupt，等待人工审批。
       - BLOCK → 返回拦截结果。
    2. 审批通过后恢复（approval_status="tool_approved" 且工具名/参数哈希匹配）：
       force_execute=True 跳过 REVIEW 拦截执行。
    3. 审批拒绝（approval_status="rejected" 或恢复决策 rejected）：返回拒绝结果。
    prompt 级审批（prompt_approved）不会放行任何工具调用。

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
    args_hash = _args_hash(tool_args)

    if not tool_name:
        return {"mcp_result": {"error": "No MCP tool specified"}, "tool_result": "No MCP tool specified"}

    executor = get_mcp_executor()

    # 审批已拒绝：直接返回拦截
    if approval_status == "rejected":
        return _emit_rejected(tool_name, tool_args, state)

    # 只有「工具审批」且工具名、参数哈希完全匹配时才允许跳过 REVIEW。
    # prompt 审批（prompt_approved）绝不能透传到工具执行；旧的 approved 标记也不再信任。
    if approval_status == "tool_approved":
        approved_tool = state.get("approved_tool", "")
        approved_hash = state.get("approved_args_hash", "")
        if approved_tool == tool_name and approved_hash == args_hash:
            result = executor.execute(tool_name, tool_args, user_role, force_execute=True)
            return _emit_mcp_result(result, tool_name, tool_args, state)
        # 审批与当前调用不匹配：不执行，按首次调用重新走扫描/审批
        logging.getLogger("ai-security").warning(
            "tool approval scope mismatch: tool=%s expected_tool=%s hash_match=%s",
            tool_name, approved_tool, approved_hash == args_hash,
        )

    # ── 以下为首次执行 / interrupt 恢复重跑场景 ──
    result = executor.execute(tool_name, tool_args, user_role, force_execute=False)

    if result.get("pending_approval"):
        # 幂等守卫：只复用「同线程 + 同工具 + 同参数」的审批记录。
        # 已拒绝的请求在 15 分钟窗口内直接复用拒绝结果；已批准的工具审批
        # 不复用，必须为本次调用重新发起审批（防止一次审批放大副作用）。
        req = None
        now = datetime.now(timezone.utc)
        try:
            for r in approval_manager.list_by_thread(thread_id_val):
                if not _record_matches_tool(r, tool_name, tool_args, state.get("user_input", "")):
                    continue
                if r.status == ApprovalStatus.PENDING:
                    req = r
                    break
                rc = r.created_at
                if rc is not None and rc.tzinfo is None:
                    rc = rc.replace(tzinfo=timezone.utc)
                if rc is not None and now - rc < timedelta(minutes=15):
                    if r.status == ApprovalStatus.APPROVED:
                        # 工具审批只对“产生它的那一次调用”有效，不能因为同线程、
                        # 同工具、同参数在 15 分钟内重复出现就自动再执行一次。
                        # 副作用工具（email_send/http_request）尤其不能被一次审批放大。
                        # 这里不自动执行，落到下面创建新的 pending 请求。
                        break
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
                       + result.get("scan_result", {}).get("findings", [{}])[0].get("detail", "")
                       + "; args=" + json.dumps(tool_args, ensure_ascii=False, default=str)[:500],
                scope="tool",
                tool_name=tool_name,
                args_hash=args_hash,
                trace_id=state.get("trace_id", ""),
            )

        # interrupt() 恢复时返回 Command(resume=...) 传入的审批决策（dict）
        decision = interrupt({
            "type": "human_approval_required",
            "approval_id": req.id,
            "tool_name": tool_name,
            "tool_args_hash": args_hash,
            "user_input": state.get("user_input", ""),
            "risk_score": req.risk_score,
            "reason": req.reason,
            "message": f"工具 '{tool_name}' 调用需要人工审核批准。请通过 /agent/approve/{req.id} 或 /agent/reject/{req.id} 进行审批。",
        })

        # 恢复时再次核验：审批记录必须仍绑定当前工具与参数。
        approved = False
        note = ""
        if isinstance(decision, dict):
            approved = bool(decision.get("approved")) or decision.get("approval_status") in (
                "approved", "tool_approved",
            )
            note = decision.get("note", "")
        current_req = approval_manager.get(req.id)
        if (approved and current_req is not None
                and current_req.status == ApprovalStatus.APPROVED
                and _record_matches_tool(current_req, tool_name, tool_args, state.get("user_input", ""))):
            approval_manager.approve(req.id, note)
            approved_result = executor.execute(
                tool_name, tool_args, user_role, force_execute=True
            )
            return _emit_mcp_result(approved_result, tool_name, tool_args, state)
        else:
            approval_manager.reject(req.id, note or "approval scope mismatch")
            return _emit_rejected(tool_name, tool_args, state)

    return _emit_mcp_result(result, tool_name, tool_args, state)


def _format_mcp_result(result: dict, tool_name: str, tool_args: dict) -> dict:
    """统一格式化 MCP 工具执行结果。

    工具一旦实际执行成功，返回给 response_node 的 action 必须是 ALLOW；
    否则 scan_result.action=REVIEW（如 http_request/email_send 的 medium 风险）
    会让 response_node 用「需要人工审核」覆盖真实工具输出，造成副作用已发生
    但用户看不到结果的假象。
    """
    scan_action = result.get("scan_result", {}).get("action", "BLOCK")
    action = "ALLOW" if result.get("success") else scan_action
    return {
        "mcp_result": result,
        "tool_result": str(result.get("result", result.get("error", ""))),
        "tool_name": tool_name,
        "tool_args": str(tool_args),
        # 安全敏感路径默认 BLOCK（最小权限原则）：scan_result 缺失或 action 字段缺失时拒绝执行
        "action": action,
    }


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


def _advance_tool_queue(base: dict, state: dict) -> dict:
    """处理同一轮 LLM 返回的剩余并行 tool_calls；队列为空时清空 mcp_tool_name。

    必须为每个 tool_call_id 都产出对应的 tool 消息，否则下一轮 LLM 调用会因为
    assistant.tool_calls 缺少响应消息而报 400。
    """
    queue = list(state.get("tool_calls_queue") or [])
    if queue:
        nxt = queue[0] or {}
        base["mcp_tool_name"] = nxt.get("name", "") or ""
        base["mcp_tool_args"] = nxt.get("args") or {}
        base["tool_call_id"] = nxt.get("id", "") or ""
        base["tool_calls_queue"] = queue[1:]
    else:
        base["mcp_tool_name"] = ""
        base["tool_calls_queue"] = []
    return base


def _emit_mcp_result(result: dict, tool_name: str, tool_args: dict, state: dict) -> dict:
    """格式化工具结果，并把 tool 结果回写 tool_context，同时推进工具队列。

    队列为空时清空 mcp_tool_name：它告知 agent_llm_node 本轮工具已执行完毕，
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
    base["tool_context"] = ctx
    _advance_tool_queue(base, state)
    # 一次性审批：执行后立即清空，避免同一轮内同工具同参数再次调用时
    # 复用上一条 tool_approved 状态绕过新的审批。
    base["approval_status"] = ""
    base["approval_scope"] = ""
    base["prompt_approved"] = False
    base["approved_tool"] = ""
    base["approved_args_hash"] = ""
    base["approved"] = False
    return base


def _emit_rejected(tool_name: str, tool_args: dict, state: dict) -> dict:
    """工具被拒绝时，同样回写 tool_context 并推进工具队列，保持循环一致。"""
    base = _rejected_mcp_result(tool_name, tool_args)
    # 用审批请求的真实风险与原因回显，避免用户看到「审批被拒」却显示「Risk acceptable」
    risk = float(state.get("risk_score", 0.0) or 0.0)
    approval_id = state.get("approval_id", "")
    if approval_id:
        req = approval_manager.get(approval_id)
        if req is not None:
            risk = max(risk, float(req.risk_score or 0.0))
    base["risk_score"] = risk
    base["policy_reason"] = "工具调用未通过人工审批，已停止执行"
    ctx = list(state.get("tool_context") or [])
    tcid = state.get("tool_call_id", "")
    ctx.append({
        "role": "tool",
        "tool_call_id": tcid,
        "content": "Tool call rejected by human approval",
    })
    base["tool_context"] = ctx
    _advance_tool_queue(base, state)
    base["approval_status"] = ""
    base["approval_scope"] = ""
    base["prompt_approved"] = False
    base["approved_tool"] = ""
    base["approved_args_hash"] = ""
    base["approved"] = False
    return base

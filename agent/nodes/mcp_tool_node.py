"""MCP Tool 节点 —— 安全执行 MCP 工具调用。

LangGraph 节点 `mcp_tool_node` 负责：
1. 首次进入时执行安全扫描（ALLOW / REVIEW / BLOCK）。
2. REVIEW 命中时创建审批请求并 interrupt，等待人工审批后恢复执行。
3. 审批通过则 force_execute 跳过 REVIEW 闸门执行工具；拒绝则返回拦截结果。

本模块从 agent/graph.py 迁出，节点函数签名与实现保持不变。
"""
from langgraph.types import interrupt

from agent.human_approval import approval_manager
from agent.mcp_tool import get_mcp_executor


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

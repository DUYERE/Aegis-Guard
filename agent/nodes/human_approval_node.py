"""Human-in-the-Loop 审批节点 —— 处理 input_node 安全扫描的 REVIEW。

LangGraph 节点 `human_approval_node` 仅处理 input_node 安全扫描触发的 REVIEW
（prompt 本身被判定需审核）；工具调用的 REVIEW 审批由 mcp_tool_node 内部处理。

本模块从 agent/graph.py 迁出，节点函数签名与实现保持不变。
"""
from langgraph.types import interrupt

from agent.human_approval import approval_manager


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
    thread_id_val = state.get("thread_id", "default")
    user_input_val = state.get("user_input", "")

    if approval_id:
        req = approval_manager.get(approval_id)
        # 审批必须绑定到同一个线程、同一条 prompt。只凭 approval_id 恢复会让
        # 已批准的旧请求被拿来放行一条新的 prompt。
        if (req and req.scope == "prompt"
                and req.thread_id == thread_id_val
                and req.user_input == user_input_val):
            if req.status == ApprovalStatus.APPROVED:
                return {
                    "approval_id": req.id,
                    "approval_scope": "prompt",
                    "prompt_approved": True,
                    "approval_status": "prompt_approved",
                    "action": "ALLOW",
                    "blocked": False,
                }
            elif req.status == ApprovalStatus.REJECTED:
                return {
                    "approval_id": req.id,
                    "approval_scope": "prompt",
                    "prompt_approved": False,
                    "approval_status": "rejected",
                    "action": "BLOCK",
                    "blocked": True,
                }

    # 幂等守卫：复用该线程同内容的既有 prompt 审批请求。
    # 只复用 scope=prompt 的记录；工具审批记录绑定的是具体工具参数，
    # 不能拿来给 prompt 放行，更不能被 prompt 审批反向复用。
    req = None
    try:
        for r in approval_manager.list_by_thread(thread_id_val):
            if r.scope != "prompt":
                continue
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
                    return {
                        "approval_id": r.id,
                        "approval_scope": "prompt",
                        "prompt_approved": True,
                        "approval_status": "prompt_approved",
                        "action": "ALLOW",
                        "blocked": False,
                    }
                if r.status == ApprovalStatus.REJECTED:
                    return {
                        "approval_id": r.id,
                        "approval_scope": "prompt",
                        "prompt_approved": False,
                        "approval_status": "rejected",
                        "action": "BLOCK",
                        "blocked": True,
                    }
            break  # 只看最近一条同内容记录
    except Exception:
        pass

    if req is None:
        req = approval_manager.create_request(
            thread_id=thread_id_val,
            user_input=user_input_val,
            risk_score=state.get("risk_score", 0.0),
            reason=state.get("policy_reason", ""),
            scope="prompt",
            trace_id=state.get("trace_id", ""),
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
    # 只接受 prompt 审批决策；工具审批决策不得在这里放行。
    approved = False
    if isinstance(decision, dict) and decision.get("approval_scope", "prompt") != "tool":
        approved = bool(decision.get("approved")) or decision.get("approval_status") in (
            "approved", "prompt_approved",
        )
    if approved:
        approval_manager.approve(req.id, decision.get("note", "") if isinstance(decision, dict) else "")
        return {
            "approval_id": req.id,
            "approval_scope": "prompt",
            "prompt_approved": True,
            "approval_status": "prompt_approved",
            "action": "ALLOW",
            "blocked": False,
        }
    else:
        approval_manager.reject(req.id, decision.get("note", "") if isinstance(decision, dict) else "")
        return {
            "approval_id": req.id,
            "approval_scope": "prompt",
            "prompt_approved": False,
            "approval_status": "rejected",
            "action": "BLOCK",
            "blocked": True,
        }

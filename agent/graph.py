import logging
import sqlite3
import threading
from pathlib import Path

from langgraph.graph import StateGraph, END
from langgraph.checkpoint.sqlite import SqliteSaver

from agent.state import AgentState
from agent.nodes.input_node import input_node
from agent.nodes.response_node import response_node
from agent.nodes.memory_node import memory_node
from agent.nodes.mcp_tool_node import mcp_tool_node
from agent.nodes.human_approval_node import human_approval_node
from agent.nodes.agent_llm_node import agent_llm_node
from agent.human_approval import approval_manager

# SqliteSaver 持久化 checkpoint：进程重启后可恢复 agent 状态
_CHECKPOINT_DB = Path(__file__).parent.parent / "data" / "checkpoints.db"
# check_same_thread=False 必需：run_agent 在 ThreadPoolExecutor 子线程中调用 graph.invoke
# 加锁保护：SQLite 连接对象非线程安全，并发 graph.invoke 写入 checkpoint 会触发
# "database is locked" 异常。锁串行化写入，避免连接对象内部状态竞争。
_checkpoint_lock = threading.Lock()

# 延迟初始化的 SQLite 连接与 checkpointer（首次调用 _get_checkpointer() 时创建）
# 避免模块导入期就触碰文件系统，方便单测与减少启动副作用
_sqlite_conn = None
_checkpointer = None
_init_lock = threading.Lock()
AGENT_TIMEOUT = 30  # 超时秒数，防止节点无限等待


def _get_checkpointer():
    """延迟初始化 SQLite 连接与 SqliteSaver（线程安全单例）。

    首次调用时创建 data/ 目录、打开连接、开启 WAL、构造 SqliteSaver。
    后续调用直接返回缓存实例。
    """
    global _sqlite_conn, _checkpointer
    if _checkpointer is not None:
        return _checkpointer
    with _init_lock:
        if _checkpointer is not None:
            return _checkpointer
        _CHECKPOINT_DB.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(_CHECKPOINT_DB), check_same_thread=False)
        # 开启 WAL 模式提升并发写入性能
        # 某些挂载卷（如 WSL2 Docker Desktop 的 Windows 文件系统挂载）不支持 SQLite WAL，
        # 设置失败时回退到默认 journal_mode（DELETE），不影响功能仅略降并发写入性能
        try:
            conn.execute("PRAGMA journal_mode=WAL")
        except sqlite3.OperationalError:
            pass
        _sqlite_conn = conn
        _checkpointer = SqliteSaver(conn)
        return _checkpointer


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

    # human_approval → 审批通过后进入 Agent LLM；拒绝则直接进入 response。
    # 之前该路由恒返回 agent_llm，即使 human_approval_node 已返回 action=BLOCK，
    # 被拒绝的恶意 prompt 仍会送进 LLM。
    def route_after_approval(state: dict) -> str:
        if state.get("action") == "BLOCK" or state.get("blocked"):
            return "response"
        return "agent_llm"

    builder.add_conditional_edges(
        "human_approval",
        route_after_approval,
        {"response": "response", "agent_llm": "agent_llm"},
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

    return builder.compile(checkpointer=_get_checkpointer())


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
        # H1 修复：每次新运行显式清空审批状态与审批 ID，避免 checkpoint 跨次保留
        # 上一轮的 approval_status / approval_id 触发 force_execute 或直接跳过 interrupt。
        # （下方 approval_id 恢复逻辑会在需要时重新置位。）
        "approval_id": "",
        "approval_status": "",
        "approval_scope": "",
        "prompt_approved": False,
        "approved_tool": "",
        "approved_args_hash": "",
        "approved": False,
        "cumulative_risk": 0.0,
        "escalation": False,
        "recent_risk_scores": [],
        "judge": None,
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
        if req and req.thread_id != thread_id:
            # 审批记录只能在自己的会话线程内恢复，防止拿别的线程的 approval_id
            # 复用工具/提示词审批。
            logging.getLogger("ai-security").warning(
                "approval resume: approval %s belongs to thread %s, not %s",
                approval_id, req.thread_id, thread_id,
            )
            req = None
        if req:
            from agent.human_approval import ApprovalStatus
            scope = getattr(req, "scope", "prompt") or "prompt"
            if scope == "tool" and req.user_input != user_input:
                # 工具审批也只对产生它的 prompt 有效；同一会话换了 prompt
                # 不能再拿旧 approval_id 直接执行。
                logging.getLogger("ai-security").warning(
                    "approval resume: tool approval %s prompt mismatch", approval_id
                )
                req = None
            initial_state["approval_scope"] = scope
            if req.status == ApprovalStatus.APPROVED:
                if scope == "tool":
                    initial_state["approval_status"] = "tool_approved"
                    initial_state["approved_tool"] = getattr(req, "tool_name", "") or ""
                    initial_state["approved_args_hash"] = getattr(req, "args_hash", "") or ""
                else:
                    initial_state["approval_status"] = "prompt_approved"
                    initial_state["prompt_approved"] = True
                initial_state["approved"] = True
                resume_decision = {
                    "approved": True,
                    "approval_status": initial_state["approval_status"],
                    "approval_scope": scope,
                    "tool_name": getattr(req, "tool_name", "") or "",
                    "args_hash": getattr(req, "args_hash", "") or "",
                    "note": req.reviewer_note or "",
                }
            elif req.status == ApprovalStatus.REJECTED:
                initial_state["approval_status"] = "rejected"
                resume_decision = {
                    "approved": False,
                    "approval_status": "rejected",
                    "approval_scope": scope,
                    "tool_name": getattr(req, "tool_name", "") or "",
                    "args_hash": getattr(req, "args_hash", "") or "",
                    "note": req.reviewer_note or "",
                }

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
    # _checkpoint_lock 保护 SQLite 连接的并发写入（连接对象非线程安全）。
    def _invoke_with_lock():
        with _checkpoint_lock:
            return graph.invoke(invoke_input, config=config)

    executor = concurrent.futures.ThreadPoolExecutor(max_workers=1)
    future = executor.submit(_invoke_with_lock)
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

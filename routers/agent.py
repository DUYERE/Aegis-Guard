"""Agent 安全路由：/agent/*。"""
import json
import threading
import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Request

from agent.graph import run_agent
from agent.human_approval import approval_manager
from audit.logger import AuditLogger
from core.schemas import AgentRunRequest, AgentSessionRenameRequest, ToolCheckRequest
from core.utils import _check_rate_limit
from database.models import SessionLocal, AgentSession, ConversationRecord
from security.user_auth import require_login, require_user_admin, User

router = APIRouter(prefix="/agent", tags=["agent"])


def _build_user_thread_id(user_id: int, thread_id: str) -> str:
    """构建租户隔离的 thread_id：以 user_id 为前缀，防止跨用户访问对话历史。

    内部 thread_id 格式：u{user_id}__{原thread_id}。对用户透明，前端仍使用原始 thread_id。
    """
    return f"u{user_id}__{thread_id}"


def _iso(dt):
    """将 datetime 统一序列化为显式 UTC 的 ISO 字符串（带 Z）。

    SQLAlchemy 的 DateTime 列读取时返回 naive（丢失时区），直接 isoformat() 会让前端
    按本地时区解析，导致显示时间与真实时间不一致（如偏移到错误年份）。此处统一按 UTC 补 Z。
    """
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.isoformat().replace("+00:00", "Z")


def _ensure_session(user_id: int, thread_id: str, title: str = None) -> None:
    """确保 session 存在，不存在则创建；同时更新 updated_at。

    仅新建会话或现有标题为空/默认「新对话」时才写入默认标题，
    避免每次发送消息都用 user_input[:30] 覆盖用户手动重命名的会话标题。
    """
    internal_thread_id = _build_user_thread_id(user_id, thread_id)
    db = SessionLocal()
    try:
        session = db.query(AgentSession).filter_by(thread_id=internal_thread_id).first()
        if session:
            if title and (not session.title or session.title == "新对话"):
                session.title = title
            session.updated_at = datetime.now(timezone.utc)
        else:
            session = AgentSession(
                user_id=user_id,
                thread_id=internal_thread_id,
                title=title or "新对话",
            )
            db.add(session)
        db.commit()
    finally:
        db.close()


def _audit_agent_run(
    *,
    prompt: str,
    username: str,
    client_ip: str,
    internal_thread_id: str,
    trace_id: str,
    action: str,
    risk_score: float,
    reason: str = "",
    detections: list | None = None,
    judge: dict | None = None,
    pending: bool = False,
    blocked: bool = False,
    resume: bool = False,
) -> None:
    """把一次 Agent 运行写入审计，并标记真实执行状态。

    resume=True 表示本次是审批后的恢复执行：此时不应再插入第二条「安全决策」，
    而是回写原 trace 的执行状态，避免同一 trace 出现 REVIEW(pending) 与 ALLOW 两条互相矛盾的结论。
    """
    if pending or action == "REVIEW":
        enforcement_status = "pending"
    elif blocked or action == "BLOCK":
        enforcement_status = "blocked_agent"
    else:
        enforcement_status = "observed"
    db = SessionLocal()
    try:
        if resume and trace_id:
            updated = AuditLogger.update_agent_result(
                db,
                trace_id,
                # 恢复执行只更新结论与状态，保留原审批原因/检测明细，避免把「需人工审批」洗成「Risk acceptable」
                risk_score=float(risk_score or 0.0),
                reason="",
                detections=[],
                judge={},
                enforcement_status=enforcement_status,
            )
            if updated is not None:
                return
        AuditLogger.log_agent_result(
            db,
            prompt=prompt,
            user_id=username,
            client_ip=client_ip,
            session_id=internal_thread_id,
            trace_id=trace_id,
            risk_score=float(risk_score or 0.0),
            action=action or "ALLOW",
            reason=reason or "",
            detections=detections or [],
            judge=judge or {},
            enforcement_status=enforcement_status,
        )
    except Exception:
        # 审计失败不应阻断 Agent 返回结果
        pass
    finally:
        db.close()


def _resolve_audit_review(approval_req, *, approved: bool, admin, note: str = "") -> None:
    """审批结束后同步审计状态，保持审批中心与审计中心口径一致。"""
    trace_id = getattr(approval_req, "trace_id", "") or ""
    if not trace_id:
        return
    db = SessionLocal()
    try:
        AuditLogger.resolve_pending_review(
            db,
            trace_id,
            approved=approved,
            auditor_id=getattr(admin, "id", None),
            note=note,
            source="agent",
        )
    except Exception:
        # 审计回写失败不应影响审批本身
        pass
    finally:
        db.close()


@router.post("/run")
def agent_run(body: AgentRunRequest, req: Request, current_user: User = Depends(require_login)):
    # 速率限制改用 user_id 作为 key，避免用户通过轮换 thread_id 绕过限制
    if not _check_rate_limit(req, user_id=f"user_{current_user.id}"):
        raise HTTPException(status_code=429, detail="Rate limit exceeded")

    # 租户隔离：将用户原始 thread_id 映射为带 user_id 前缀的内部 thread_id
    internal_thread_id = _build_user_thread_id(current_user.id, body.thread_id)
    # 每次运行生成独立的 trace_id；恢复审批时沿用原审批的 trace，保持时间线连续。
    trace_id = uuid.uuid4().hex
    # 自动创建/更新 session，title 用首条消息前 30 字符
    session_title = body.user_input[:30] if body.user_input else None
    _ensure_session(current_user.id, body.thread_id, session_title)

    # 若传入 approval_id，需校验其归属当前用户（通过 thread_id 前缀判断）
    if body.approval_id:
        approval_req = approval_manager.get(body.approval_id)
        if not approval_req:
            raise HTTPException(status_code=404, detail="Approval request not found")
        if not approval_req.thread_id.startswith(f"u{current_user.id}__"):
            raise HTTPException(status_code=403, detail="无权访问该审批请求")
        trace_id = getattr(approval_req, "trace_id", "") or trace_id

    client_ip = req.client.host if req.client else ""
    try:
        # 透传用户角色，供 mcp_tool_node 做权限校验
        user_role = getattr(current_user, "role", "user")
        result = run_agent(
            body.user_input,
            internal_thread_id,
            approval_id=body.approval_id,
            user_role=user_role,
            model_id=body.model_id,
            trace_id=trace_id,
        )
    except Exception as e:
        # 兼容旧版 langgraph：interrupt 以异常形式抛出（langgraph<1.0）
        err_type = type(e).__name__
        if "GraphInterrupt" in err_type or "Interrupt" in err_type:
            pending = approval_manager.list_by_thread(internal_thread_id)
            if pending:
                approval_req = pending[-1]
                _audit_agent_run(
                    prompt=approval_req.user_input or body.user_input,
                    username=current_user.username,
                    client_ip=client_ip,
                    internal_thread_id=internal_thread_id,
                    trace_id=trace_id,
                    action="REVIEW",
                    risk_score=approval_req.risk_score,
                    reason=approval_req.reason,
                    pending=True,
                )
                return {
                    "status": "pending_approval",
                    "approval_id": approval_req.id,
                    "trace_id": trace_id,
                    "user_input": approval_req.user_input,
                    "risk_score": approval_req.risk_score,
                    "reason": approval_req.reason,
                    "action": "REVIEW",
                    "message": "此请求需要人工审核批准。通过 /agent/approve/{id} 批准后，再次调用 /agent/run 并传入 approval_id 以恢复执行。",
                }
            raise HTTPException(status_code=500, detail="Approval interrupt but no pending request found")
        raise

    # langgraph 1.x：interrupt 不抛异常，run_agent 返回 pending_approval=True
    if result.get("pending_approval"):
        approval_id = result.get("approval_id", "")
        if not approval_id:
            # 兜底：从数据库取该线程最新的 pending 审批
            pending = approval_manager.list_by_thread(internal_thread_id)
            if pending:
                approval_id = pending[0].id
        _audit_agent_run(
            prompt=result.get("user_input", body.user_input),
            username=current_user.username,
            client_ip=client_ip,
            internal_thread_id=internal_thread_id,
            trace_id=trace_id,
            action=result.get("action", "REVIEW"),
            risk_score=result.get("risk_score", 0.0),
            reason=result.get("policy_reason", ""),
            detections=result.get("detections", []),
            judge=result.get("judge"),
            pending=True,
        )
        return {
            "status": "pending_approval",
            "approval_id": approval_id,
            "trace_id": trace_id,
            "user_input": result.get("user_input", body.user_input),
            "risk_score": result.get("risk_score", 0.0),
            "reason": result.get("policy_reason", ""),
            "action": "REVIEW",
            "detections": result.get("detections", []),
            "judge": result.get("judge"),
            "message": "此请求需要人工审核批准。通过 /agent/approve/{id} 批准后，再次调用 /agent/run 并传入 approval_id 以恢复执行。",
        }

    # 优先使用 memory_node 实际使用的 thread_id（避免 LangGraph checkpoint 复用导致的不一致）
    # 回退到 internal_thread_id 而非 body.thread_id，因为记忆是按带用户前缀的
    # internal_thread_id 存储的，回退到原始 thread_id 会查不到对话历史
    mem_thread_id = result.get("memory_thread_id") or internal_thread_id
    # 更新 session 的 updated_at
    _ensure_session(current_user.id, body.thread_id)
    _audit_agent_run(
        prompt=result.get("user_input", body.user_input),
        username=current_user.username,
        client_ip=client_ip,
        internal_thread_id=internal_thread_id,
        trace_id=trace_id,
        action=result.get("action", "ALLOW"),
        risk_score=result.get("risk_score", 0.0),
        reason=result.get("policy_reason", ""),
        detections=result.get("detections", []),
        judge=result.get("judge"),
        blocked=result.get("blocked", False),
        resume=bool(body.approval_id),
    )
    return {
        "user_input": result.get("user_input", body.user_input),
        "risk_score": result.get("risk_score", 0),
        "action": result.get("action", "ALLOW"),
        "policy_reason": result.get("policy_reason", ""),
        "detections": result.get("detections", []),
        "judge": result.get("judge"),
        "blocked": result.get("blocked", False),
        "trace_id": trace_id,
        "response": result.get("response", ""),
        "thread_id": body.thread_id,
        # 检测器详情与对话记忆透传，供前端可视化
        "memory_context": result.get("memory_context", ""),
        "memory_history_count": result.get("memory_history_count", 0),
        "memory_history": _load_memory_history(mem_thread_id),
        "memory_thread_id": mem_thread_id,
        "tool_name": result.get("tool_name", ""),
        "tool_args": result.get("tool_args", ""),
        "tool_result": result.get("tool_result", ""),
    }


def _parse_user_id_from_thread(internal_thread_id: str):
    """从内部 thread_id（u{user_id}__{raw}）解析 user_id，失败返回 None。"""
    if internal_thread_id and internal_thread_id.startswith("u") and "__" in internal_thread_id:
        try:
            return int(internal_thread_id[1:internal_thread_id.index("__")])
        except (ValueError, IndexError):
            return None
    return None


def _auto_resume_after_approval(approval_id: str) -> None:
    """审批通过/拒绝后，由服务端自动恢复 Agent 执行（HITL 服务端驱动）。

    不依赖前端会话：无论审批者在哪个会话/设备操作，发起请求的会话都会自动收到
    恢复结果（工具执行 / 拒绝拦截），并在对话中插入一条 system 角色的系统提示，
    告知「已恢复执行 / 已停止执行」。这彻底解决了「审批通过后需手动重发原消息」
    的缺陷——恢复由审批动作直接触发，而非前端轮询后补发。

    在后台线程执行，避免阻塞审批接口（Agent 执行可能耗时数秒至数十秒）。
    """
    import logging
    from agent.nodes.memory_node import get_memory
    from database.models import User

    logger = logging.getLogger("ai-security")
    req = approval_manager.get(approval_id)
    if req is None:
        return
    thread_id = req.thread_id
    user_input = req.user_input
    status = req.status.value if hasattr(req.status, "value") else req.status
    trace_id = getattr(req, "trace_id", "") or ""

    # 解析发起用户角色，供恢复执行时的权限校验（mcp_tool_node 依据角色决策）
    user_role = "user"
    username = "unknown"
    uid = _parse_user_id_from_thread(thread_id)
    if uid is not None:
        db = SessionLocal()
        try:
            u = db.query(User).filter_by(id=uid).first()
            if u is not None:
                user_role = getattr(u, "role", "user") or "user"
                username = getattr(u, "username", "unknown") or "unknown"
        finally:
            db.close()

    # 注入系统提示（在恢复执行之前，使对话时间线为：用户请求 → 系统提示 → 助手回复）
    try:
        if status == "approved":
            note = "✅ 审批已通过，Agent 正在恢复执行…"
        else:
            note = "⛔ 审批已拒绝，Agent 将停止执行该请求。"
        get_memory().add(thread_id, "system", note, trace_id=trace_id)
    except Exception as e:
        logger.error("inject resume system note failed: id=%s err=%s", approval_id, e)

    # 恢复执行（同步，内部自带线程池 + 超时保护）
    try:
        result = run_agent(user_input, thread_id, approval_id=approval_id, user_role=user_role, trace_id=trace_id)
        _audit_agent_run(
            prompt=result.get("user_input", user_input),
            username=username,
            client_ip="",
            internal_thread_id=thread_id,
            trace_id=trace_id,
            action=result.get("action", "ALLOW"),
            risk_score=result.get("risk_score", 0.0),
            reason=result.get("policy_reason", ""),
            detections=result.get("detections", []),
            judge=result.get("judge"),
            blocked=result.get("blocked", False),
            resume=True,
        )
    except Exception as e:
        logger.error("auto-resume after approval failed: id=%s err=%s", approval_id, e)
        try:
            get_memory().add(thread_id, "system", f"⚠️ 恢复执行失败：{e}", trace_id=trace_id)
        except Exception:
            pass


def _load_memory_history(thread_id: str, limit: int = 20) -> list:
    """加载指定 thread 的最近对话记录，供前端展示对话记忆。"""
    try:
        from agent.nodes.memory_node import get_memory
        hist = get_memory().get_history(thread_id, n=limit)
        return hist
    except Exception as e:
        import logging
        logging.getLogger("ai-security").error("_load_memory_history failed: thread_id=%s err=%s", thread_id, e)
        return []


# ═══════════════════════════════════════════════ 会话管理 API


@router.get("/sessions")
def list_sessions(current_user: User = Depends(require_login)):
    """获取当前用户的所有会话列表，按更新时间倒序。"""
    db = SessionLocal()
    try:
        sessions = (
            db.query(AgentSession)
            .filter_by(user_id=current_user.id)
            .order_by(AgentSession.updated_at.desc())
            .all()
        )
        result = []
        for s in sessions:
            # 提取原始 thread_id（去掉 u{user_id}__ 前缀）
            prefix = f"u{current_user.id}__"
            raw_thread_id = s.thread_id[len(prefix):] if s.thread_id.startswith(prefix) else s.thread_id
            # 统计消息数
            msg_count = db.query(ConversationRecord).filter_by(thread_id=s.thread_id).count()
            result.append({
                "id": s.id,
                "thread_id": raw_thread_id,
                "title": s.title,
                "message_count": msg_count,
                "created_at": _iso(s.created_at),
                "updated_at": _iso(s.updated_at),
            })
        return {"sessions": result, "total": len(result)}
    finally:
        db.close()


@router.post("/sessions")
def create_session(current_user: User = Depends(require_login)):
    """创建新的会话，返回 thread_id。"""
    thread_id = uuid.uuid4().hex[:16]
    _ensure_session(current_user.id, thread_id, "新对话")
    return {"thread_id": thread_id, "title": "新对话"}


@router.patch("/sessions/{thread_id}")
def rename_session(
    thread_id: str,
    body: AgentSessionRenameRequest,
    current_user: User = Depends(require_login),
):
    """重命名会话标题。"""
    internal_thread_id = _build_user_thread_id(current_user.id, thread_id)
    db = SessionLocal()
    try:
        session = (
            db.query(AgentSession)
            .filter_by(user_id=current_user.id, thread_id=internal_thread_id)
            .first()
        )
        if session is None:
            raise HTTPException(status_code=404, detail="会话不存在")
        session.title = body.title.strip()
        session.updated_at = datetime.now(timezone.utc)
        db.commit()
        return {"status": "ok", "title": session.title}
    finally:
        db.close()


@router.delete("/sessions/{thread_id}")
def delete_session(thread_id: str, current_user: User = Depends(require_login)):
    """删除会话及其所有消息。"""
    internal_thread_id = _build_user_thread_id(current_user.id, thread_id)
    db = SessionLocal()
    try:
        # 删除会话记录
        db.query(AgentSession).filter_by(thread_id=internal_thread_id, user_id=current_user.id).delete()
        # 删除关联消息
        db.query(ConversationRecord).filter_by(thread_id=internal_thread_id).delete()
        db.commit()
        return {"deleted": True, "thread_id": thread_id}
    finally:
        db.close()


@router.get("/sessions/{thread_id}/messages")
def get_session_messages(thread_id: str, current_user: User = Depends(require_login)):
    """获取指定会话的所有消息历史（含检测记录）。"""
    internal_thread_id = _build_user_thread_id(current_user.id, thread_id)
    db = SessionLocal()
    try:
        records = (
            db.query(ConversationRecord)
            .filter_by(thread_id=internal_thread_id)
            .order_by(ConversationRecord.created_at.asc())
            .all()
        )
        return {
            "thread_id": thread_id,
            "messages": [
                {
                    "id": r.id,
                    "role": r.role,
                    "content": r.content,
                    "risk_score": r.risk_score or 0.0,
                    "action": r.action or "ALLOW",
                    "detections": json.loads(r.detections_json) if r.detections_json else [],
                    "created_at": _iso(r.created_at),
                }
                for r in records
            ],
            "total": len(records),
        }
    finally:
        db.close()


@router.get("/approvals")
def list_approvals(_admin: User = Depends(require_user_admin)):
    """列出所有待审批请求。"""
    pending = approval_manager.list_pending()
    return {
        "total": len(pending),
        "items": [
            {
                "id": r.id,
                "thread_id": r.thread_id,
                "user_input": r.user_input[:200],
                    "risk_score": r.risk_score,
                    "reason": r.reason,
                    "created_at": _iso(r.created_at),
                    "status": r.status.value,
            }
            for r in pending
        ],
    }


@router.get("/approvals/{request_id}")
def get_approval_status(request_id: str, current_user: User = Depends(require_login)):
    """查询单条审批请求的状态（供用户轮询自己的审批是否已被处理）。"""
    req = approval_manager.get(request_id)
    if not req:
        raise HTTPException(status_code=404, detail="Approval request not found")
    # IDOR 防护：普通用户仅能查看自己发起的审批；管理员可查看任意审批
    if current_user.role != "admin" and not req.thread_id.startswith(f"u{current_user.id}__"):
        raise HTTPException(status_code=403, detail="无权访问该审批请求")
    return {
        "id": req.id,
        "status": req.status.value,
        "thread_id": req.thread_id,
        "user_input": req.user_input[:200],
        "risk_score": req.risk_score,
        "reason": req.reason,
        "created_at": _iso(req.created_at),
    }


@router.post("/approve/{request_id}")
def approve_request(request_id: str, note: str = Query("", description="审批备注"), _admin: User = Depends(require_user_admin)):
    """批准待审批请求，并由服务端自动恢复 Agent 执行。"""
    req = approval_manager.approve(request_id, note)
    if not req:
        raise HTTPException(status_code=404, detail="Approval request not found or already processed")
    # 审批结果回写审计：否则审批中心已处理，审计仍是「待审核」，同一事件要审两次。
    _resolve_audit_review(req, approved=True, admin=_admin, note=note)
    # 服务端驱动恢复：后台线程恢复执行并注入「已恢复执行」系统提示，
    # 不再依赖前端补发原消息（解决「审批通过但需手动重发」缺陷）。
    threading.Thread(target=_auto_resume_after_approval, args=(request_id,), daemon=True).start()
    return {
        "status": "approved",
        "approval_id": req.id,
        "note": note,
        "message": "审批已通过，Agent 正在恢复执行。",
    }


@router.post("/reject/{request_id}")
def reject_request(request_id: str, note: str = Query("", description="拒绝原因"), _admin: User = Depends(require_user_admin)):
    """拒绝待审批请求，并由服务端自动恢复（生成拒绝拦截响应）。"""
    req = approval_manager.reject(request_id, note)
    if not req:
        raise HTTPException(status_code=404, detail="Approval request not found or already processed")
    _resolve_audit_review(req, approved=False, admin=_admin, note=note)
    # 服务端驱动恢复：后台线程生成拒绝拦截响应并注入「已停止执行」系统提示。
    threading.Thread(target=_auto_resume_after_approval, args=(request_id,), daemon=True).start()
    return {
        "status": "rejected",
        "approval_id": req.id,
        "note": note,
        "message": "审批已拒绝，Agent 已停止执行。",
    }


@router.get("/tools")
def agent_tools(_user: User = Depends(require_login)):
    """返回可用工具列表。

    统一从 MCPToolRegistry 获取（与实际执行工具的注册表一致），
    避免工具列表与可执行工具不匹配。
    """
    from agent.mcp_tool import get_mcp_registry
    return {"tools": get_mcp_registry().list_tools()}


@router.post("/check-tool")
def agent_check_tool(body: ToolCheckRequest, _user: User = Depends(require_login)):
    """工具权限与风险预检：在 Agent 实际调用工具前供前端判断是否可执行。

    直接复用 MCPSecurityScanner.scan_tool_call（与实际执行时的安全扫描一致），
    确保 check-tool 结果与 Agent 实际执行结果完全一致。

    统一语义（allowed / requires_approval / risk.action 三者不矛盾）：
      ALLOW  → allowed=true,  requires_approval=false, 可直接执行
      REVIEW + admin    → allowed=true,  requires_approval=false, 管理员执行（留痕）
      REVIEW + 非 admin → allowed=false, requires_approval=true,  需审批后执行
      BLOCK  → allowed=false, requires_approval=false, 安全策略拦截
    """
    import json
    from agent.mcp_tool import get_mcp_executor

    # 解析参数：尝试 JSON 解析（/tool 语法传 JSON），失败则用原始字符串包装
    args_str = body.tool_args or ""
    try:
        arguments = json.loads(args_str) if args_str.strip() else {}
    except (json.JSONDecodeError, ValueError):
        arguments = {"input": args_str}

    # 调用与实际执行一致的安全扫描（含权限+注入+路径遍历+SQL注入检测）
    # 角色必须取自服务端登录态，不能信任请求体里的 user_role（普通用户可伪造 admin）
    user_role = getattr(_user, "role", "user") or "user"
    executor = get_mcp_executor()
    scan_result = executor.scanner.scan_tool_call(body.tool_name, arguments, user_role)

    action = scan_result["action"]
    requires_approval = scan_result.get("requires_approval", False)
    risk_score = scan_result.get("risk_score", 0.0)
    findings = scan_result.get("findings", [])

    # 统一 allowed 语义：REVIEW 时 admin 可直接执行，非 admin 需审批
    if action == "ALLOW":
        allowed = True
    elif action == "REVIEW":
        allowed = user_role == "admin"  # admin 可直接执行，非 admin 需审批
    else:  # BLOCK
        allowed = False

    # requires_approval 语义：仅 REVIEW + 非 admin 时为 True；
    # BLOCK（主动攻击）时强制 False — 主动攻击不可通过审批放行
    if action == "BLOCK":
        req_approval = False
    else:
        req_approval = requires_approval and not allowed

    # 提取主要原因：优先用主动攻击 finding，其次按 action 给出语义化说明
    attack_findings = [f for f in findings if f.get("type") in ("tool_injection", "path_traversal", "sql_injection")]
    if attack_findings:
        reason = attack_findings[0].get("detail", "Security policy violation")
    elif action == "ALLOW":
        reason = "Permission granted."
    elif action == "REVIEW" and allowed:
        reason = "High-risk tool execution by admin (audit logged)."
    elif action == "REVIEW" and not allowed:
        reason = "Tool requires human approval before execution."
    else:  # BLOCK
        reason = findings[0].get("detail", "Blocked by security policy.") if findings else "Blocked by security policy."

    return {
        "allowed": allowed,
        "requires_approval": req_approval,
        "reason": reason,
        "risk": {"risk_score": risk_score, "action": action},
        "findings": findings,
    }

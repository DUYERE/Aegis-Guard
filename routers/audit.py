"""审计日志路由：/audit/logs、/audit/stats、/audit/export/*、/audit/{id}/review。"""
from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response
from sqlalchemy.orm import Session

from audit.logger import (
    AuditLogger,
    AUDIT_SOURCES,
    audit_source_label,
    enforcement_status_label,
    normalize_audit_source,
    normalize_enforcement_status,
)
from core.utils import _parse_audit_date_range
from database.models import ApprovalRecord, AuditLog, ConversationRecord, get_db
from security.ops.exporter import DataExporter
from security.user_auth import require_login, require_user_admin, User

router = APIRouter(prefix="/audit", tags=["audit"])


def _parse_audit_source(source: Optional[str]) -> Optional[str]:
    """校验来源过滤参数；all / 空值表示不过滤。"""
    if not source or source.lower() == "all":
        return None
    normalized = source.strip().lower()
    if normalized not in AUDIT_SOURCES:
        raise HTTPException(
            status_code=400,
            detail=f"source 参数必须为 {'/'.join(AUDIT_SOURCES)} 或 all",
        )
    return normalized


def _normalize_export_filters(
    action: Optional[str], audit_status: Optional[str], feedback: Optional[str]
) -> tuple[Optional[str], Optional[str], Optional[str]]:
    """校验并归一化审计导出筛选参数，语义与 /audit/logs 保持一致。"""
    action_norm = action.strip().upper() if action else None
    if action_norm and action_norm not in ("ALLOW", "REVIEW", "BLOCK"):
        raise HTTPException(status_code=400, detail="action 参数必须为 ALLOW/REVIEW/BLOCK 之一")
    status_norm = audit_status.strip().lower() if audit_status else None
    if status_norm and status_norm not in ("pending", "approved", "rejected"):
        raise HTTPException(status_code=400, detail="audit_status 参数必须为 pending/approved/rejected 之一")
    fb_norm = feedback.strip().lower() if feedback else None
    if fb_norm and fb_norm not in ("false_positive", "false_negative", "confirmed", "unmarked"):
        raise HTTPException(
            status_code=400,
            detail="feedback 参数必须为 false_positive/false_negative/confirmed/unmarked 之一",
        )
    return action_norm, status_norm, fb_norm


def _serialize_log_summary(log: AuditLog) -> dict:
    """列表/摘要序列化：prompt 截断 200 字符，附带审核状态。"""
    return {
        "id": log.id,
        "prompt": log.prompt[:200],
        "user_id": log.user_id,
        "client_ip": log.client_ip,
        "session_id": log.session_id,
        "source": normalize_audit_source(log.source),
        "source_label": audit_source_label(log.source),
        "trace_id": log.trace_id or "",
        "enforcement_status": normalize_enforcement_status(log.enforcement_status),
        "enforcement_label": enforcement_status_label(log.enforcement_status),
        "rule_risk": log.rule_risk,
        "llm_risk": log.llm_risk,
        "final_risk": log.final_risk,
        "action": log.action,
        "reason": log.reason,
        "matched_rules": log.matched_rules,
        "latency_ms": log.latency_ms,
        "created_at": AuditLogger.format_utc(log.created_at),
        # 审核字段：audit_status 为 NULL 时按 action 推断（REVIEW→pending，其他→n/a）
        "audit_status": log.audit_status or (
            "pending" if log.action == "REVIEW" else "n/a"
        ),
        "auditor_id": log.auditor_id,
        "audited_at": AuditLogger.format_utc(log.audited_at) if log.audited_at else None,
        "feedback": log.feedback or "",
        "feedback_note": log.feedback_note or "",
        "feedback_by": log.feedback_by or "",
        "feedback_at": AuditLogger.format_utc(log.feedback_at) if log.feedback_at else None,
    }


def _serialize_log_detail(log: AuditLog) -> dict:
    """详情序列化：完整 prompt + detections/judge + 审核字段。"""
    return {
        "id": log.id,
        "prompt": log.prompt,
        "user_id": log.user_id,
        "client_ip": log.client_ip,
        "session_id": log.session_id,
        "source": normalize_audit_source(log.source),
        "source_label": audit_source_label(log.source),
        "trace_id": log.trace_id or "",
        "enforcement_status": normalize_enforcement_status(log.enforcement_status),
        "enforcement_label": enforcement_status_label(log.enforcement_status),
        "rule_risk": log.rule_risk,
        "llm_risk": log.llm_risk,
        "final_risk": log.final_risk,
        "action": log.action,
        "reason": log.reason,
        "matched_rules": log.matched_rules,
        "detections": AuditLogger._safe_json_load(log.detections_json),
        "judge": AuditLogger._safe_json_load(log.judge_json),
        "latency_ms": log.latency_ms,
        "created_at": AuditLogger.format_utc(log.created_at),
        "audit_status": log.audit_status or (
            "pending" if log.action == "REVIEW" else "n/a"
        ),
        "auditor_id": log.auditor_id,
        "auditor_note": log.auditor_note or "",
        "audited_at": AuditLogger.format_utc(log.audited_at) if log.audited_at else None,
        "feedback": log.feedback or "",
        "feedback_note": log.feedback_note or "",
        "feedback_by": log.feedback_by or "",
        "feedback_at": AuditLogger.format_utc(log.feedback_at) if log.feedback_at else None,
    }


@router.get("/logs")
def get_audit_logs(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_login),
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    action: Optional[str] = Query(None),
    min_risk: Optional[float] = Query(None, ge=0, le=1),
    q: Optional[str] = Query(None, max_length=200, description="按 Prompt 关键词搜索"),
    audit_status: Optional[str] = Query(
        None,
        description="审核状态过滤：pending/approved/rejected。仅返回 action=REVIEW 的相关记录。",
    ),
    start_date: Optional[str] = Query(None, description="开始日期 (YYYY-MM-DD)"),
    end_date: Optional[str] = Query(None, description="结束日期 (YYYY-MM-DD)"),
    source: Optional[str] = Query(
        None,
        description="来源过滤：gateway/scan/agent/rag/evaluation/unknown/all",
    ),
    feedback: Optional[str] = Query(
        None,
        description="反馈过滤：false_positive/false_negative/confirmed/unmarked",
    ),
):
    # 租户隔离：非管理员仅能查看自己的审计日志，管理员可查看全部
    # 修复（L-002）：AuditLog.user_id 实际存储的是 username 字符串（见 audit/logger.log_scan
    # 传入的 user_id 即 username），而非整数 id。此前用 current_user.id 过滤会导致非 admin
    # 用户看不到自己的日志（fail-closed，无泄漏，但功能错误）。
    is_admin = getattr(current_user, "role", "user") == "admin"
    query = db.query(AuditLog)
    if not is_admin:
        query = query.filter(AuditLog.user_id == current_user.username)

    source_filter = _parse_audit_source(source)
    if source_filter == "unknown":
        query = query.filter((AuditLog.source == "unknown") | (AuditLog.source.is_(None)))
    elif source_filter:
        query = query.filter(AuditLog.source == source_filter)

    if action:
        query = query.filter(AuditLog.action == action.upper())
    if min_risk is not None:
        query = query.filter(AuditLog.final_risk >= min_risk)
    if q and q.strip():
        query = query.filter(AuditLog.prompt.contains(q.strip()))
    if feedback:
        fb = feedback.strip().lower()
        if fb not in ("false_positive", "false_negative", "confirmed", "unmarked"):
            raise HTTPException(
                status_code=400,
                detail="feedback 参数必须为 false_positive/false_negative/confirmed/unmarked 之一",
            )
        if fb == "unmarked":
            query = query.filter((AuditLog.feedback.is_(None)) | (AuditLog.feedback == ""))
        else:
            query = query.filter(AuditLog.feedback == fb)
    if audit_status:
        status = audit_status.lower()
        # 枚举校验：非法值返回 400，避免静默通过导致过滤语义错误
        if status not in ("pending", "approved", "rejected"):
            raise HTTPException(
                status_code=400,
                detail="audit_status 参数必须为 pending/approved/rejected 之一",
            )
        if status == "pending":
            # pending 包含 NULL（旧 REVIEW 记录未设置 audit_status 的也算待审核）
            query = query.filter(AuditLog.action == "REVIEW", AuditLog.audit_status.is_(None) | (AuditLog.audit_status == "pending"))
        elif status in ("approved", "rejected"):
            # approved/rejected 仅对 REVIEW 记录有意义
            query = query.filter(AuditLog.action == "REVIEW", AuditLog.audit_status == status)
    # 复用统一的日期范围解析，确保 /logs 与 /export/* 的时区语义一致
    sd, ed = _parse_audit_date_range(start_date, end_date)
    if sd:
        query = query.filter(AuditLog.created_at >= sd)
    if ed:
        query = query.filter(AuditLog.created_at <= ed)

    total = query.count()
    logs = (
        query.order_by(AuditLog.created_at.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )

    return {
        "total": total,
        "limit": limit,
        "offset": offset,
        "items": [_serialize_log_summary(log) for log in logs],
    }


@router.get("/trace/{trace_id}")
def get_trace_timeline(
    trace_id: str,
    db: Session = Depends(get_db),
    _admin: User = Depends(require_user_admin),
):
    """按 trace_id 聚合一次请求的完整时间线。

    只读接口：把审计决策、Agent 对话消息和人工审批合并为同一时间线，
    用于回答“这次请求到底被拦截了、还是只被观测、审批后来有没有放行”。
    """
    trace_id = (trace_id or "").strip()
    if not trace_id or len(trace_id) > 64:
        raise HTTPException(status_code=400, detail="trace_id 不合法")
    if not trace_id.replace("-", "").replace("_", "").isalnum():
        raise HTTPException(status_code=400, detail="trace_id 不合法")

    audits = (
        db.query(AuditLog)
        .filter(AuditLog.trace_id == trace_id)
        .order_by(AuditLog.created_at.asc())
        .all()
    )
    messages = (
        db.query(ConversationRecord)
        .filter(ConversationRecord.trace_id == trace_id)
        .order_by(ConversationRecord.created_at.asc())
        .all()
    )
    approvals = (
        db.query(ApprovalRecord)
        .filter(ApprovalRecord.trace_id == trace_id)
        .order_by(ApprovalRecord.created_at.asc())
        .all()
    )

    events = []
    for log in audits:
        events.append({
            "id": f"audit-{log.id}",
            "type": "decision",
            "time": AuditLogger.format_utc(log.created_at),
            "time_label": AuditLogger.format_utc(log.created_at),
            "source": normalize_audit_source(log.source),
            "source_label": audit_source_label(log.source),
            "title": "安全决策",
            "description": log.prompt[:300],
            "action": log.action,
            "risk": log.final_risk or 0.0,
            "enforcement_status": normalize_enforcement_status(log.enforcement_status),
            "enforcement_label": enforcement_status_label(log.enforcement_status),
        })
    for rec in messages:
        role_labels = {"user": "用户消息", "assistant": "助手回复", "system": "系统事件"}
        events.append({
            "id": f"message-{rec.id}",
            "type": "message",
            "time": AuditLogger.format_utc(rec.created_at),
            "time_label": AuditLogger.format_utc(rec.created_at),
            "source": "agent",
            "source_label": "Agent 验证",
            "title": role_labels.get(rec.role, f"消息 · {rec.role}"),
            "description": (rec.content or "")[:500],
            "action": rec.action or "ALLOW",
            "risk": rec.risk_score or 0.0,
            "role": rec.role,
            "enforcement_status": "observed",
            "enforcement_label": "仅观测",
        })
    for req in approvals:
        status = req.status or "pending"
        events.append({
            "id": f"approval-{req.id}",
            "type": "approval",
            "time": AuditLogger.format_utc(req.updated_at or req.created_at),
            "time_label": AuditLogger.format_utc(req.updated_at or req.created_at),
            "source": "agent",
            "source_label": "Agent 验证",
            "title": "人工审批",
            "description": (req.reason or req.user_input or "")[:300],
            "action": "REVIEW",
            "risk": req.risk_score or 0.0,
            "approval_status": status,
            "scope": req.scope or "prompt",
            "tool_name": req.tool_name or "",
            "enforcement_status": "pending" if status == "pending" else "observed",
            "enforcement_label": "待审批" if status == "pending" else f"审批已{ '通过' if status == 'approved' else '拒绝' }",
        })

    events.sort(key=lambda e: (e.get("time") or "", e.get("id") or ""))
    return {
        "trace_id": trace_id,
        "total": len(events),
        "events": events,
        "summary": {
            "decisions": len(audits),
            "messages": len(messages),
            "approvals": len(approvals),
            "blocked": sum(1 for e in events if e.get("enforcement_status", "").startswith("blocked")),
        },
    }


@router.get("/logs/{log_id}")
def get_audit_log_detail(log_id: int, db: Session = Depends(get_db), _admin: User = Depends(require_user_admin)):
    log = db.query(AuditLog).filter(AuditLog.id == log_id).first()
    if not log:
        raise HTTPException(status_code=404, detail="Log not found")
    return _serialize_log_detail(log)


@router.post("/{log_id}/review")
def review_audit_log(
    log_id: int,
    decision: str = Query(..., description="审核决定：approve 或 reject"),
    note: str = Query("", description="审核备注"),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_user_admin),
):
    """人工审核一条审计日志。

    - 仅 action=REVIEW 的记录允许审核（其他 action 无需审核）。
    - 已审核（approved/rejected）的记录不允许重复审核。
    - decision=approve → audit_status=approved；decision=reject → audit_status=rejected。
    """
    log = db.query(AuditLog).filter(AuditLog.id == log_id).first()
    if not log:
        raise HTTPException(status_code=404, detail="审计日志不存在")

    if log.action != "REVIEW":
        raise HTTPException(
            status_code=400,
            detail=f"该日志 action={log.action}，无需人工审核",
        )

    if log.audit_status in ("approved", "rejected"):
        raise HTTPException(
            status_code=400,
            detail=f"该日志已审核（状态：{log.audit_status}），不允许重复审核",
        )

    decision_lower = decision.lower().strip()
    if decision_lower not in ("approve", "reject"):
        raise HTTPException(
            status_code=400,
            detail="decision 参数必须为 approve 或 reject",
        )

    log.audit_status = "approved" if decision_lower == "approve" else "rejected"
    log.auditor_id = current_user.id
    log.auditor_note = note or ""
    log.audited_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(log)

    # 失效 Dashboard 缓存：审核会改变 audit_pending / audit_approved / audit_rejected 计数，
    # 避免 30 秒缓存导致 Dashboard「待审核」数量看起来更新不及时
    try:
        from core.instances import get_dashboard_cache
        cache = get_dashboard_cache()
        cache.get("entries", {}).clear()
    except Exception:
        pass

    return {
        "id": log.id,
        "audit_status": log.audit_status,
        "auditor_id": log.auditor_id,
        "auditor_note": log.auditor_note,
        "audited_at": AuditLogger.format_utc(log.audited_at) if log.audited_at else None,
    }


@router.post("/{log_id}/feedback")
def mark_audit_feedback(
    log_id: int,
    feedback: str = Query(..., description="标注：false_positive / false_negative / confirmed / clear"),
    note: str = Query("", description="标注备注"),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_user_admin),
):
    """人工标注审计判定结果（误报/漏报/确认无误），用于计算误报率。"""
    log = db.query(AuditLog).filter(AuditLog.id == log_id).first()
    if not log:
        raise HTTPException(status_code=404, detail="审计日志不存在")
    value = feedback.strip().lower()
    if value not in ("false_positive", "false_negative", "confirmed", "clear"):
        raise HTTPException(
            status_code=400,
            detail="feedback 参数必须为 false_positive/false_negative/confirmed/clear",
        )
    if value == "clear":
        log.feedback = None
        log.feedback_note = ""
        log.feedback_by = ""
        log.feedback_at = None
    else:
        log.feedback = value
        log.feedback_note = (note or "")[:500]
        log.feedback_by = getattr(current_user, "username", "") or ""
        log.feedback_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(log)
    try:
        from core.instances import get_dashboard_cache
        get_dashboard_cache().get("entries", {}).clear()
    except Exception:
        pass
    return {
        "id": log.id,
        "feedback": log.feedback or "",
        "feedback_note": log.feedback_note or "",
        "feedback_by": log.feedback_by or "",
        "feedback_at": AuditLogger.format_utc(log.feedback_at) if log.feedback_at else None,
    }


@router.get("/stats")
def get_audit_stats(
    db: Session = Depends(get_db),
    _admin: User = Depends(require_user_admin),
    days: int = Query(7, ge=1, le=365),
    source: Optional[str] = Query(None, description="来源过滤，默认全部"),
):
    source_filter = _parse_audit_source(source)
    return AuditLogger.get_stats(db, days=days, source=source_filter)


@router.get("/export/csv")
def export_audit_csv(
    db: Session = Depends(get_db),
    _admin: User = Depends(require_user_admin),
    start_date: Optional[str] = Query(None),
    end_date: Optional[str] = Query(None),
    limit: int = Query(10000, ge=1, le=100000, description="单次导出上限"),
    source: Optional[str] = Query(None, description="来源过滤，默认全部"),
    q: Optional[str] = Query(None, max_length=200, description="按 Prompt 关键词搜索"),
    action: Optional[str] = Query(None, description="操作过滤：ALLOW/REVIEW/BLOCK"),
    audit_status: Optional[str] = Query(None, description="审核状态过滤：pending/approved/rejected"),
    feedback: Optional[str] = Query(None, description="反馈过滤：false_positive/false_negative/confirmed/unmarked"),
):
    sd, ed = _parse_audit_date_range(start_date, end_date)
    action_n, status_n, feedback_n = _normalize_export_filters(action, audit_status, feedback)
    filename, content = DataExporter.export_audit_csv(
        db, sd, ed, limit=limit, source=_parse_audit_source(source), q=q,
        action=action_n, audit_status=status_n, feedback=feedback_n,
    )
    return Response(
        content=content,
        media_type="text/csv",
        headers={"Content-Disposition": f"attachment; filename={filename}"},
    )


@router.get("/export/json")
def export_audit_json(
    db: Session = Depends(get_db),
    _admin: User = Depends(require_user_admin),
    start_date: Optional[str] = Query(None),
    end_date: Optional[str] = Query(None),
    limit: int = Query(10000, ge=1, le=100000, description="单次导出上限"),
    source: Optional[str] = Query(None, description="来源过滤，默认全部"),
    q: Optional[str] = Query(None, max_length=200, description="按 Prompt 关键词搜索"),
    action: Optional[str] = Query(None, description="操作过滤：ALLOW/REVIEW/BLOCK"),
    audit_status: Optional[str] = Query(None, description="审核状态过滤：pending/approved/rejected"),
    feedback: Optional[str] = Query(None, description="反馈过滤：false_positive/false_negative/confirmed/unmarked"),
):
    sd, ed = _parse_audit_date_range(start_date, end_date)
    action_n, status_n, feedback_n = _normalize_export_filters(action, audit_status, feedback)
    filename, content = DataExporter.export_audit_json(
        db, sd, ed, limit=limit, source=_parse_audit_source(source), q=q,
        action=action_n, audit_status=status_n, feedback=feedback_n,
    )
    return Response(
        content=content,
        media_type="application/json",
        headers={"Content-Disposition": f"attachment; filename={filename}"},
    )

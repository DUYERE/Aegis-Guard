"""审计日志路由：/audit/logs、/audit/stats、/audit/export/*、/audit/{id}/review。"""
from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response
from sqlalchemy.orm import Session

from audit.logger import AuditLogger, AUDIT_SOURCES, audit_source_label, normalize_audit_source
from core.utils import _parse_audit_date_range
from database.models import AuditLog, get_db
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
):
    # 租户隔离：非管理员仅能查看自己的审计日志，管理员可查看全部
    # 修复（L-002）：AuditLog.user_id 实际存储的是 username 字符串（见 audit/logger.log_scan
    # 传入的 user_id 即 username），而非整数 id。此前用 current_user.id 过滤会导致非 admin
    # 用户看不到自己的日志（fail-closed，无泄漏，但功能错误）。与 routers/tenant.py:30 保持一致。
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
):
    sd, ed = _parse_audit_date_range(start_date, end_date)
    filename, content = DataExporter.export_audit_csv(
        db, sd, ed, limit=limit, source=_parse_audit_source(source), q=q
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
):
    sd, ed = _parse_audit_date_range(start_date, end_date)
    filename, content = DataExporter.export_audit_json(
        db, sd, ed, limit=limit, source=_parse_audit_source(source), q=q
    )
    return Response(
        content=content,
        media_type="application/json",
        headers={"Content-Disposition": f"attachment; filename={filename}"},
    )

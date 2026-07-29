"""多租户隔离路由：/tenant/*。

鉴权与隔离规则：
- 普通用户：只能查看自己的审计日志（user_id 从认证上下文取，不可任意指定）
- 管理员：可通过 user_id 查询参数查看指定用户的日志
"""
from datetime import datetime, timedelta, timezone as tz

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from audit.logger import AuditLogger
from database.models import AuditLog, get_db
from security.user_auth import require_login, User

router = APIRouter(prefix="/tenant", tags=["tenant"])


@router.get("/logs")
def tenant_logs(
    current_user: User = Depends(require_login),
    db: Session = Depends(get_db),
    user_id: str = Query("", description="可选，仅管理员可指定查看其他用户；普通用户忽略此参数"),
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
):
    """按 user_id 隔离查询审计日志。普通用户只能看自己，管理员可指定 user_id。"""
    # 普通用户强制使用自身 user_id；管理员可指定 user_id 查看他人
    if current_user.role != "admin":
        effective_user_id = current_user.username
    else:
        effective_user_id = user_id.strip() or current_user.username

    query = db.query(AuditLog).filter(AuditLog.user_id == effective_user_id)
    total = query.count()
    logs = (
        query.order_by(AuditLog.created_at.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )
    return {
        "tenant": effective_user_id,
        "is_admin_view": current_user.role == "admin" and effective_user_id != current_user.username,
        "total": total,
        "items": [
            {
                "id": log.id,
                "prompt": log.prompt[:200],
                "action": log.action,
                "final_risk": log.final_risk,
                "created_at": AuditLogger.format_utc(log.created_at),
            }
            for log in logs
        ],
    }


@router.get("/stats")
def tenant_stats(
    current_user: User = Depends(require_login),
    db: Session = Depends(get_db),
    user_id: str = Query("", description="可选，仅管理员可指定"),
    days: int = Query(7, ge=1, le=365),
):
    """按 user_id 隔离统计。普通用户只能看自己，管理员可指定 user_id。"""
    if current_user.role != "admin":
        effective_user_id = current_user.username
    else:
        effective_user_id = user_id.strip() or current_user.username

    since = datetime.now(tz.utc) - timedelta(days=days)
    logs = (
        db.query(AuditLog)
        .filter(AuditLog.user_id == effective_user_id)
        .filter(AuditLog.created_at >= since.replace(tzinfo=None))
        .all()
    )
    total = len(logs)
    blocked = sum(1 for l in logs if l.action == "BLOCK")
    return {
        "tenant": effective_user_id,
        "is_admin_view": current_user.role == "admin" and effective_user_id != current_user.username,
        "period_days": days,
        "total_scans": total,
        "blocked": blocked,
        "block_rate": round(blocked / total * 100, 1) if total else 0,
    }

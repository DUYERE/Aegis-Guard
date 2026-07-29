"""Dashboard 仪表盘路由：/dashboard/*。"""
import time as _time

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from audit.logger import AuditLogger
from core.instances import get_dashboard_cache
from database.models import get_db
from security.user_auth import require_login, User

router = APIRouter(prefix="/dashboard", tags=["dashboard"])


@router.get("/overview")
def dashboard_overview(db: Session = Depends(get_db), _user: User = Depends(require_login)):
    cache = get_dashboard_cache()
    now = _time.time()
    if cache["data"] is not None and (now - cache["timestamp"]) < cache["ttl"]:
        return cache["data"]

    stats = AuditLogger.get_stats(db, days=7)

    total_scans = stats["total_scans"]
    blocked = stats["blocked"]
    block_rate = round(blocked / total_scans * 100, 1) if total_scans else 0

    data = {
        "total_scans": total_scans,
        "blocked": blocked,
        # reviewed = action=REVIEW 的总数（含已审核与待审核），保留供需要"REVIEW 总量"的场景使用
        "reviewed": stats["reviewed"],
        # audit_pending = 仍需人工审核的数量（action=REVIEW 且 audit_status 为 pending/NULL）
        # 这是 Dashboard「待审核」卡片真正应该展示的语义
        "audit_pending": stats["audit_pending"],
        "audit_approved": stats["audit_approved"],
        "audit_rejected": stats["audit_rejected"],
        "allowed": stats["allowed"],
        "block_rate": block_rate,
        "avg_latency_ms": stats["avg_latency_ms"],
        "risk_distribution": stats["risk_distribution"],
        "top_rules": stats["top_rules"],
        "daily_trend": stats["daily_trend"],
    }
    cache["data"] = data
    cache["timestamp"] = now
    return data

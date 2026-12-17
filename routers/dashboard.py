"""Dashboard 仪表盘路由：/dashboard/*。"""
import time as _time
from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from audit.logger import AUDIT_SOURCES, AuditLogger, audit_source_label
from core.instances import get_dashboard_cache
from database.models import ApiKey, AuditLog, get_db
from security.user_auth import require_login, require_user_admin, User

router = APIRouter(prefix="/dashboard", tags=["dashboard"])


def _gateway_key_count(db: Session) -> int:
    """统计可用于生产网关的未撤销、未过期 Key（必须有 gateway 作用域）。"""
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    count = 0
    for key in db.query(ApiKey).filter(ApiKey.revoked == 0).all():
        scopes = [s.strip() for s in (key.scopes or "").split(",") if s.strip()]
        if "gateway" not in scopes:
            continue
        if key.expires_at and key.expires_at < now:
            continue
        count += 1
    return count


def _parse_source(source: Optional[str]) -> Optional[str]:
    if not source or source.lower() == "all":
        return None
    value = source.strip().lower()
    if value not in AUDIT_SOURCES:
        raise HTTPException(
            status_code=400,
            detail=f"source 参数必须为 {'/'.join(AUDIT_SOURCES)} 或 all",
        )
    return value


@router.get("/overview")
def dashboard_overview(
    db: Session = Depends(get_db),
    _user: User = Depends(require_login),
    source: Optional[str] = Query(
        None,
        description="数据来源：all/gateway/scan/agent/rag/evaluation/unknown",
    ),
):
    source_filter = _parse_source(source)
    admin_view = getattr(_user, "role", "user") == "admin"
    # 非管理员仅统计自己的审计记录，与 /audit/logs 的可见范围保持一致
    user_filter = None if admin_view else getattr(_user, "username", "")
    cache = get_dashboard_cache()
    scope_key = "global" if admin_view else f"user:{user_filter}"
    cache_key = f"{scope_key}:{source_filter or 'all'}"
    now = _time.time()
    entry = cache["entries"].get(cache_key)
    if entry and (now - entry["timestamp"]) < cache["ttl"]:
        return entry["data"]

    stats = AuditLogger.get_stats(db, days=7, source=source_filter, user_id=user_filter)

    total_scans = stats["total_scans"]
    blocked = stats["blocked"]
    block_rate = round(blocked / total_scans * 100, 1) if total_scans else 0

    data = {
        "source": source_filter or "all",
        "source_label": "全部来源" if not source_filter else audit_source_label(source_filter),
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
    cache["entries"][cache_key] = {"data": data, "timestamp": now}
    return data


@router.get("/setup")
def setup_status(
    db: Session = Depends(get_db),
    _admin: User = Depends(require_user_admin),
):
    """首次接入进度：上游模型 → API Key → 第一条网关请求 → 验证靶场（仅管理员）。"""
    upstream_configured = False
    upstream_model = ""
    upstream_error = ""
    try:
        from routers.gateway import _resolve_upstream
        upstream = _resolve_upstream()
        upstream_configured = bool(upstream.get("api_key"))
        upstream_model = str(upstream.get("model_name") or "")
    except Exception as exc:  # noqa: BLE001
        upstream_error = str(getattr(exc, "detail", "") or exc)

    api_key_count = _gateway_key_count(db)
    gateway_requests = (
        db.query(AuditLog)
        .filter(AuditLog.source == "gateway")
        .count()
    )
    verification_runs = (
        db.query(AuditLog)
        .filter(AuditLog.source == "scan")
        .count()
    )
    steps = [
        {
            "key": "upstream",
            "label": "配置上游模型",
            "description": "选择业务实际使用的 OpenAI 兼容模型",
            "done": upstream_configured,
            "action": "去配置",
            "page": "llm",
        },
        {
            "key": "api_key",
            "label": "生成网关 API Key",
            "description": "给业务应用一把只具备 gateway 作用域的 Key",
            "done": api_key_count > 0,
            "action": "生成 Key",
            "page": "settings",
            "tab": "apikeys",
        },
        {
            "key": "first_request",
            "label": "发送第一条网关请求",
            "description": "用示例代码验证 Base URL、Key 和上游是否连通",
            "done": gateway_requests > 0,
            "action": "去网关",
            "page": "gateway",
        },
        {
            "key": "verification",
            "label": "跑一次安全验证（可选）",
            "description": "在隔离靶场验证检测规则，不污染生产流量",
            "done": verification_runs > 0,
            "action": "去验证",
            "page": "lab",
        },
    ]
    completed = sum(1 for s in steps if s["done"])
    return {
        "steps": steps,
        "completed": completed,
        "total": len(steps),
        "ready": upstream_configured and api_key_count > 0 and gateway_requests > 0,
        "upstream_model": upstream_model,
        "upstream_error": upstream_error,
        "api_key_count": api_key_count,
        "gateway_requests": gateway_requests,
        "verification_runs": verification_runs,
    }


@router.get("/notifications")
def notifications(
    db: Session = Depends(get_db),
    _user: User = Depends(require_login),
):
    """控制台通知：待审核、上游未配置、Key 缺失和近期生产拦截。

    非管理员只看与自己相关的待审核/拦截；上游未配置、Key 缺失属于全局运维项，
    仅管理员可见，避免向普通用户暴露全局配置状态。
    """
    items = []
    admin_view = getattr(_user, "role", "") == "admin"
    own_username = getattr(_user, "username", "")

    pending_query = db.query(AuditLog).filter(
        AuditLog.action == "REVIEW",
        (AuditLog.audit_status == "pending") | (AuditLog.audit_status.is_(None)),
    )
    if not admin_view:
        pending_query = pending_query.filter(AuditLog.user_id == own_username)
    pending = pending_query.count()
    if pending:
        items.append({
            "id": "pending_reviews",
            "level": "warning",
            "title": f"{pending} 条事件待人工审核",
            "description": "REVIEW 事件会阻塞或放行，取决于网关策略，请尽快处理。",
            "page": "audit",
            "action": "查看待审核",
        })

    upstream_configured = False
    upstream_checked = False
    if admin_view:
        try:
            from routers.gateway import _resolve_upstream
            upstream_configured = bool(_resolve_upstream().get("api_key"))
            upstream_checked = True
        except Exception:  # noqa: BLE001
            upstream_checked = True
    if admin_view and upstream_checked and not upstream_configured:
        items.append({
            "id": "upstream_missing",
            "level": "danger",
            "title": "上游模型未配置",
            "description": "防护网关还没有可转发的模型，业务请求会返回 503。",
            "page": "llm",
            "action": "配置模型",
        })

    if admin_view:
        key_count = _gateway_key_count(db)
        if key_count == 0:
            items.append({
                "id": "api_key_missing",
                "level": "warning",
                "title": "还没有可用的 API Key",
                "description": "业务应用接入网关需要一把具备 gateway 作用域的 Key。",
                "page": "settings",
                "action": "生成 Key",
            })

    since = datetime.now(timezone.utc) - timedelta(hours=24)
    blocks_query = db.query(AuditLog).filter(
        AuditLog.source == "gateway",
        AuditLog.action == "BLOCK",
        AuditLog.created_at >= since.replace(tzinfo=None),
    )
    if not admin_view:
        blocks_query = blocks_query.filter(AuditLog.user_id == own_username)
    recent_blocks = blocks_query.count()
    if recent_blocks:
        items.append({
            "id": "recent_gateway_blocks",
            "level": "danger",
            "title": f"近 24 小时生产网关拦截 {recent_blocks} 次",
            "description": "如果这是预期行为可忽略；否则请检查规则阈值或业务输入。",
            "page": "audit",
            "action": "查看生产事件",
        })

    if not items:
        items.append({
            "id": "all_good",
            "level": "info",
            "title": "当前没有待处理通知",
            "description": "生产接入与运行状态正常。",
            "page": "dashboard",
            "action": "返回总览",
        })
    return {
        "count": sum(1 for i in items if i["level"] in ("danger", "warning")),
        "items": items,
    }

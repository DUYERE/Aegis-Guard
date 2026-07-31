"""健康检查路由：/healthz（轻量探针）、/health（详细检查，需管理员认证）。"""
import logging

from fastapi import APIRouter, Depends
from sqlalchemy import text

from config import Config
from core.instances import get_retriever
from database.models import SessionLocal
from security.user_auth import require_user_admin, User

logger = logging.getLogger("ai-security")

router = APIRouter(tags=["health"])


@router.get("/healthz")
def healthz():
    """轻量健康探针：供 Docker HEALTHCHECK / 负载均衡器使用，无需认证。

    仅检查进程存活与数据库连通性，不暴露任何配置信息。
    """
    try:
        db = SessionLocal()
        try:
            db.execute(text("SELECT 1"))
        finally:
            db.close()
        return {"status": "ok"}
    except Exception as e:
        logger.error("healthz database error: %s", e, exc_info=True)
        from fastapi import HTTPException
        raise HTTPException(status_code=503, detail="database unavailable")


@router.get("/health")
def health(_admin: User = Depends(require_user_admin)):
    """健康检查端点：需管理员认证，避免未认证攻击者探测系统配置。

    错误详情不直接返回给客户端，仅记录到日志；客户端仅看到 ok/error 状态。
    """
    deps = {}
    try:
        db = SessionLocal()
        try:
            db.execute(text("SELECT 1"))
        finally:
            db.close()
        deps["database"] = "ok"
    except Exception as e:
        # 不向客户端暴露原始异常（可能含连接字符串、文件路径等）
        logger.error("Health check database error: %s", e, exc_info=True)
        deps["database"] = "error"

    if Config.LLM_ENABLED:
        deps["llm"] = "configured"
    else:
        # LLM 未配置时标记 degraded（fail-closed：评分走 REVIEW 而非 ALLOW）
        deps["llm"] = "degraded"

    try:
        deps["chromadb"] = f"ok ({get_retriever().store.size} docs)"
    except Exception as e:
        logger.error("Health check chromadb error: %s", e, exc_info=True)
        deps["chromadb"] = "error"

    # 当 LLM 降级时在顶层暴露告警字段，便于监控系统告警
    llm_degraded = not Config.LLM_ENABLED
    return {
        "status": "healthy" if not llm_degraded else "degraded",
        "llm_enabled": Config.LLM_ENABLED,
        "llm_status": "degraded" if llm_degraded else "ok",
        "warnings": ["LLM judge degraded — semantic attacks may slip through rules; fail-closed REVIEW is active"] if llm_degraded else [],
        "dependencies": deps,
    }

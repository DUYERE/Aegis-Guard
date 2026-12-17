"""健康检查路由：/healthz（轻量探针）、/health（详细检查，需管理员认证）。"""
import logging

from fastapi import APIRouter, Depends
from sqlalchemy import text

from config import Config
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

    # LLM 是否可用不能只看环境变量：UI 配置的 active model 存在 DB，
    # 否则会误报「degraded」，而实际扫描/Agent 正在使用 DB 中的模型。
    llm_configured = bool(Config.LLM_ENABLED)
    if not llm_configured:
        try:
            from core.llm_provider import get_active_llm_config
            active_cfg = get_active_llm_config()
            llm_configured = bool(active_cfg and active_cfg.get("api_key"))
        except Exception:
            llm_configured = False

    if llm_configured:
        deps["llm"] = "configured"
    else:
        # LLM 未配置时标记 degraded；规则层仍按 POLICY_* 阈值决定 ALLOW/REVIEW/BLOCK。
        deps["llm"] = "degraded"

    try:
        # 只检查向量库目录是否存在，不调用 get_retriever()：
        # 后者会初始化 bge-m3（~2.3GB），健康检查不应触发模型下载/加载。
        # FEATURE_RAG=false 时连 rag.vectorstore 都不导入，确保未安装
        # chromadb / llama-index 的防护-only 部署也能正常返回健康状态。
        from core.features import feature_enabled
        if not feature_enabled("FEATURE_RAG", False):
            deps["chromadb"] = "disabled"
        else:
            from rag.vectorstore import CHROMA_PATH
            deps["chromadb"] = "path exists" if CHROMA_PATH.exists() else "not initialized"
    except Exception as e:
        logger.error("Health check chromadb error: %s", e, exc_info=True)
        deps["chromadb"] = "error"

    # 当 LLM 降级时在顶层暴露告警字段，便于监控系统告警
    llm_degraded = not llm_configured
    return {
        "status": "healthy" if not llm_degraded else "degraded",
        "llm_enabled": llm_configured,
        "llm_status": "degraded" if llm_degraded else "ok",
        "warnings": ["LLM judge disabled — only rule-based detection is active; semantic attacks may slip through"] if llm_degraded else [],
        "dependencies": deps,
    }

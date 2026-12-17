"""Aegis Guard — FastAPI 应用入口。

按模块拆分后的结构：
- core/         : 全局单例、辅助函数、Schema、异常处理器、WebSocket 管理器
- routers/      : 按功能域拆分的路由（basic/health/scan/audit/auth/gateway/agent/mcp/lab/...）

本文件仅负责：
1. 创建 FastAPI 实例并配置 lifespan / CORS
2. 注册全局异常处理器
3. 挂载所有 Router
"""
import sys
import asyncio
import logging
import threading
import time
from pathlib import Path

# Windows 下 ProactorEventLoop 有 socketpair 权限问题，强制使用 SelectorEventLoop
if sys.platform == "win32":
    asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

from config import Config
from core.error_handlers import register_exception_handlers
from core.features import feature_enabled
from core.instances import set_event_loop
from database.models import init_db
from security.user_auth import ensure_default_admin

# 路由模块：核心控制面始终加载；RAG / Agent / MCP / 评测 / 网关按功能开关
# 条件加载（FEATURE_RAG 等默认关闭），避免仅做防护时把 Chroma 等重依赖拖进启动路径。
from routers import (
    audit,
    auth,
    basic,
    dashboard,
    frontend,
    health,
    inventory,
    lab,
    llm,
    rules,
    scan,
    trends,
    ws,
)
from routers import config as config_router

rag = agent = mcp = evaluation = gateway = None

if feature_enabled("FEATURE_RAG", False):
    from routers import rag
if feature_enabled("FEATURE_AGENT", True):
    from routers import agent
if feature_enabled("FEATURE_MCP", True):
    from routers import mcp
if feature_enabled("FEATURE_EVALUATION", False):
    from routers import evaluation
if feature_enabled("FEATURE_GATEWAY", True):
    from routers import gateway


@asynccontextmanager
async def lifespan(app: FastAPI):
    """应用生命周期：保存事件循环引用 → 初始化数据库 → 创建默认管理员 → 后台检查 LLM 配置 → 后台种子知识库导入。

    优化启动速度：LLM 配置检查与 RAG 种子导入均改为后台任务，不阻塞服务就绪。
    """
    set_event_loop(asyncio.get_running_loop())
    init_db()
    ensure_default_admin()
    # LLM 配置检查放后台任务，不阻塞服务启动
    asyncio.get_running_loop().run_in_executor(
        None, _check_llm_background
    )
    # RAG 种子知识库自动导入（后台执行；仅显式开启 FEATURE_RAG_SEED 时）
    # 默认关闭，避免仅做防护的部署在首次启动时下载/加载 2.3GB 嵌入模型。
    if feature_enabled("FEATURE_RAG", False) and feature_enabled("FEATURE_RAG_SEED", False):
        asyncio.get_running_loop().run_in_executor(
            None, _seed_rag_background
        )
    # 审计日志保留天数清理（启动时一次 + 后台每 6 小时一次）
    threading.Thread(target=_audit_cleanup_loop, daemon=True, name="audit-cleanup").start()
    yield


def _audit_cleanup_loop():
    """按 AUDIT_RETENTION_DAYS 清理过期审计记录；0 表示不清理。"""
    log = logging.getLogger("ai-security")
    while True:
        try:
            from audit.logger import AuditLogger
            from core.features import feature_int
            from database.models import SessionLocal
            days = feature_int("AUDIT_RETENTION_DAYS", 90)
            if days > 0:
                db = SessionLocal()
                try:
                    deleted = AuditLogger.cleanup_expired(db, days)
                    if deleted:
                        log.info("Audit cleanup: removed %d expired logs (retention=%d days)", deleted, days)
                finally:
                    db.close()
        except Exception as exc:  # noqa: BLE001
            log.warning("Audit cleanup failed: %s", exc)
        time.sleep(6 * 3600)


def _check_llm_background():
    """后台检查 LLM 配置状态（不阻塞启动）。"""
    try:
        from core.llm_provider import check_llm_on_startup
        check_llm_on_startup()
    except Exception as exc:
        logging.getLogger("ai-security").warning("LLM startup check failed: %s", exc)


def _seed_rag_background():
    """后台自动导入预置 AI 安全知识库种子文章（不阻塞启动）。

    首次启动时导入 12 篇安全领域文档（OWASP/Prompt Injection/越狱/RAG/Agent 安全等），
    每篇自动分块、向量化、安全扫描。通过 source 幂等检查避免重启重复导入。
    RAG 初始化需加载 bge-m3 嵌入模型（2.3GB），故放后台执行。
    """
    log = logging.getLogger("ai-security")
    try:
        from scripts.seed_knowledge_base import SEED_DOCUMENTS
        from core.instances import get_retriever

        retriever = get_retriever()
        # 取已存在的来源集合，幂等跳过
        existing_docs = retriever.store.get_all(limit=1000)
        existing_sources = {d.get("source") for d in existing_docs}

        ingested = 0
        skipped = 0
        total_chunks = 0
        for source, content in SEED_DOCUMENTS:
            if source in existing_sources:
                skipped += 1
                continue
            result = retriever.ingest(content.strip(), source, trusted=True)
            if result.get("ingested"):
                total_chunks += result.get("chunks_added", 0)
                ingested += 1
            else:
                skipped += 1

        if ingested > 0:
            log.info("RAG seed auto-import: %d ingested, %d skipped, %d chunks",
                     ingested, skipped, total_chunks)
        else:
            log.info("RAG seed auto-import: all %d documents already present, skipped", skipped)
    except Exception as exc:
        log.warning("RAG seed auto-import failed: %s", exc)


app = FastAPI(
    title="Aegis Guard",
    version="1.0",
    description="Prompt + RAG + Agent 三层防护统一 AI 安全平台",
    lifespan=lifespan,
    # 安全修复（H-006）：生产环境关闭交互式文档与 OpenAPI schema 暴露
    # 仅在 DEBUG 模式下提供 /docs /redoc /openapi.json，避免未认证攻击者获取 API 规格
    docs_url="/docs" if Config.DEBUG else None,
    redoc_url="/redoc" if Config.DEBUG else None,
    openapi_url="/openapi.json" if Config.DEBUG else None,
)

# CORS 中间件：allow_credentials 由 Config 控制（含 "*" 时强制 False）
app.add_middleware(
    CORSMiddleware,
    allow_origins=Config.CORS_ORIGINS,
    allow_credentials=Config.CORS_ALLOW_CREDENTIALS,
    # 安全修复（M-007）：收紧 CORS 允许的方法与头，遵循最小权限原则
    allow_methods=["GET", "POST", "PUT", "DELETE", "PATCH"],
    allow_headers=["Authorization", "Content-Type", "Accept"],
)

# 禁止浏览器缓存前端静态资源与入口 HTML：
# 避免"改了前端却看不到更新"的困扰（Starlette StaticFiles 默认会下发 max-age 缓存）。
# 生产环境若启用带哈希指纹的构建，可移除此中间件或改为长期缓存。
@app.middleware("http")
async def _no_cache_frontend(request, call_next):
    response = await call_next(request)
    path = request.url.path
    if path.startswith("/static/") or path == "/app":
        response.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
        response.headers["Pragma"] = "no-cache"
        response.headers["Expires"] = "0"
    return response


# 安全修复（H-005）：统一添加安全 HTTP 响应头，缓解点击劫持 / MIME 嗅探 / 中间人降级 / XSS
@app.middleware("http")
async def _security_headers(request, call_next):
    response = await call_next(request)
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    # CSP 策略：前端 HTML 中存在大量内联 onclick/onsubmit 事件处理器和 style="..." 属性，
    # 需要 'unsafe-inline' 才能正常工作。
    #
    # 修复：此前同时使用 'unsafe-inline' + 'nonce-xxx'，但根据 CSP 规范，
    # 当 nonce 与 'unsafe-inline' 共存时，'unsafe-inline' 会被忽略，
    # 导致所有内联事件处理器（onsubmit="doLogin(event)" 等）和内联样式被 CSP 阻止，
    # 登录按钮点击后表单执行默认 GET 提交而非调用 JS 函数，前端功能全部失效。
    # 现移除 nonce，仅保留 'unsafe-inline'，恢复内联处理器和样式的正常工作。
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "connect-src 'self' ws: wss:; "
        "frame-ancestors 'none';"
    )
    return response

# 全局异常处理器（HTTPException / StarletteHTTPException / Exception）
register_exception_handlers(app)

# 静态资源挂载：CSS/JS 拆分后的独立文件，通过 /static/* 访问
# 使用基于 __file__ 的绝对路径，避免服务从非项目根目录启动（如 systemd/IDE）时 404
_STATIC_DIR = Path(__file__).resolve().parent / "frontend" / "static"
app.mount("/static", StaticFiles(directory=str(_STATIC_DIR)), name="frontend-static")

# 挂载所有 Router（顺序无依赖，前端 /app 注册在最后避免覆盖其他 GET /xxx）
app.include_router(basic.router)
app.include_router(health.router)
app.include_router(scan.router)
app.include_router(audit.router)
app.include_router(auth.router)
if evaluation is not None:
    app.include_router(evaluation.router)
if rag is not None:
    app.include_router(rag.router)
if agent is not None:
    app.include_router(agent.router)
if mcp is not None:
    app.include_router(mcp.router)
if gateway is not None:
    app.include_router(gateway.router)
app.include_router(dashboard.router)
app.include_router(inventory.router)
app.include_router(lab.router)
app.include_router(trends.router)
app.include_router(rules.router)
app.include_router(llm.router)
app.include_router(config_router.router)
# 说明：伪多租户路由 /tenant/* 已下线（系统为单管理员部署模型，前端不再调用）
app.include_router(ws.router)
app.include_router(frontend.router)


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(
        "app:app",
        host=Config.HOST,
        port=Config.PORT,
        reload=Config.DEBUG,
    )

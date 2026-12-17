"""基础路由：/、/api。"""
from fastapi import APIRouter, Request
from fastapi.responses import RedirectResponse

from config import Config
from core.features import feature_enabled

router = APIRouter(tags=["basic"])


@router.get("/features")
def features():
    """公开的功能开关快照，供前端隐藏已关闭的导航入口。

    仅返回布尔值，不包含密钥、模型或租户信息。
    """
    return {
        "gateway": feature_enabled("FEATURE_GATEWAY", True),
        "rag": feature_enabled("FEATURE_RAG", False),
        "agent": feature_enabled("FEATURE_AGENT", True),
        "mcp": feature_enabled("FEATURE_MCP", True),
        "evaluation": feature_enabled("FEATURE_EVALUATION", False),
    }


@router.get("/")
def home(request: Request):
    """根路径：浏览器访问重定向到 /app；API 客户端返回 JSON 元信息。

    仅返回项目名称和版本等公开信息，不暴露内部架构细节。
    """
    accept = request.headers.get("accept", "")
    if "text/html" in accept and "application/json" not in accept.split(",")[0]:
        return RedirectResponse(url="/app", status_code=302)
    # 安全修复（H-006）：生产环境（DEBUG=False）不暴露 /docs 链接
    info = {
        "project": "Aegis Guard",
        "version": "1.0",
        "status": "running",
        "frontend": "/app",
    }
    if Config.DEBUG:
        info["docs"] = "/docs"
    return info


@router.get("/api")
def api_info():
    """API 元信息端点：仅返回公开信息，不暴露内部架构层。"""
    # 安全修复（H-006）：生产环境（DEBUG=False）不暴露 /docs 链接
    info = {
        "project": "Aegis Guard",
        "version": "1.0",
        "status": "running",
        "frontend": "/app",
    }
    if Config.DEBUG:
        info["docs"] = "/docs"
    return info




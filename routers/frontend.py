"""前端静态文件路由：/app。"""
from fastapi import APIRouter
from fastapi.responses import HTMLResponse

router = APIRouter(tags=["frontend"])


@router.get("/app")
@router.get("/app/")
def serve_frontend():
    """返回前端 SPA 入口，注入 CSP nonce 以替代 unsafe-inline。"""
    from core.csp_nonce import get_nonce
    html = _read_index_html()
    nonce = get_nonce()
    # 将 {{CSP_NONCE}} 占位符替换为实际 nonce 值
    html = html.replace("{{CSP_NONCE}}", nonce)
    return HTMLResponse(content=html)


def _read_index_html() -> str:
    """读取前端 index.html（缓存模块级变量避免重复 I/O）。"""
    return _INDEX_HTML_CACHE


# 模块加载时读取一次 HTML 模板
from pathlib import Path
_INDEX_HTML_PATH = Path(__file__).parent.parent / "frontend" / "index.html"
_INDEX_HTML_CACHE = _INDEX_HTML_PATH.read_text(encoding="utf-8")

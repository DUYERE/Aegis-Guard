"""全局 HTTP 异常处理器与友好错误页渲染。

职责：
1. 注册 FastAPI 全局异常处理器（HTTPException / StarletteHTTPException / Exception）
2. 提供浏览器友好的 HTML 错误页（含 XSS 转义）

注：本文件不定义业务异常类，所有业务错误仍通过 raise HTTPException 表达。
"""
from __future__ import annotations

import html

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from config import Config
from core.instances import logger


def _is_browser_request(request: Request) -> bool:
    """判断是否为浏览器直接访问（Accept 优先 text/html 且非 API 调用）。"""
    accept = request.headers.get("accept", "")
    first_type = accept.split(",")[0].strip().lower() if accept else ""
    return first_type.startswith("text/html")


def _friendly_html_page(status_code: int, title: str, message: str) -> str:
    """生成与项目风格一致的友好 HTML 错误/提示页面。

    对 title/message 做 HTML 转义，防止异常详情中的用户可控内容触发反射型 XSS。
    """
    safe_title = html.escape(title, quote=True)
    safe_message = html.escape(message, quote=True)
    return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>{safe_title} - Aegis Guard</title>
<style>
  * {{ margin: 0; padding: 0; box-sizing: border-box; }}
  body {{
    font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
    background: radial-gradient(ellipse at top, #0f172a 0%, #0b1120 60%, #050810 100%);
    color: #e2e8f0; min-height: 100vh;
    display: flex; align-items: center; justify-content: center;
    overflow: hidden;
  }}
  .card {{
    background: rgba(17, 24, 39, .65);
    backdrop-filter: blur(20px) saturate(140%);
    border: 1px solid rgba(99, 102, 241, .25);
    border-radius: 18px;
    box-shadow: 0 20px 60px rgba(0, 0, 0, .5);
    padding: 40px 48px; max-width: 440px; text-align: center;
  }}
  .icon {{ font-size: 56px; margin-bottom: 16px; }}
  h1 {{
    font-size: 22px; margin-bottom: 12px;
    background: linear-gradient(90deg, #6366f1, #a855f7);
    -webkit-background-clip: text; -webkit-text-fill-color: transparent;
  }}
  .msg {{ color: #94a3b8; font-size: 14px; line-height: 1.6; margin-bottom: 24px; }}
  .code {{ color: #64748b; font-size: 12px; margin-bottom: 20px; }}
  .btn {{
    display: inline-block; padding: 10px 24px;
    background: linear-gradient(135deg, #6366f1, #a855f7);
    color: #fff; text-decoration: none; border-radius: 8px;
    font-size: 14px; font-weight: 600; transition: transform .15s;
  }}
  .btn:hover {{ transform: translateY(-1px); }}
</style>
</head>
<body>
  <div class="card">
    <div class="icon">{'🛡' if status_code < 400 else '⚠️'}</div>
    <h1>{safe_title}</h1>
    <div class="msg">{safe_message}</div>
    <div class="code">HTTP {status_code}</div>
    <a href="/app" class="btn">前往登录</a>
  </div>
</body>
</html>"""


def register_exception_handlers(app: FastAPI) -> None:
    """注册 3 个全局异常处理器：HTTPException / StarletteHTTPException / Exception。"""

    @app.exception_handler(HTTPException)
    async def http_exception_handler(request: Request, exc: HTTPException):
        if _is_browser_request(request):
            title_map = {401: "需要登录", 403: "权限不足", 404: "页面不存在", 405: "方法不允许", 429: "请求过于频繁"}
            title = title_map.get(exc.status_code, "请求出错")
            detail = exc.detail if isinstance(exc.detail, str) else str(exc.detail)
            return HTMLResponse(
                status_code=exc.status_code,
                content=_friendly_html_page(exc.status_code, title, detail),
            )
        return JSONResponse(
            status_code=exc.status_code,
            content={"error": exc.detail} if isinstance(exc.detail, str) else exc.detail,
        )

    @app.exception_handler(StarletteHTTPException)
    async def starlette_http_exception_handler(request: Request, exc: StarletteHTTPException):
        if _is_browser_request(request):
            title_map = {404: "页面不存在", 405: "方法不允许", 413: "请求体过大"}
            title = title_map.get(exc.status_code, "请求出错")
            detail = exc.detail if isinstance(exc.detail, str) else str(exc.detail)
            return HTMLResponse(
                status_code=exc.status_code,
                content=_friendly_html_page(exc.status_code, title, detail),
            )
        return JSONResponse(
            status_code=exc.status_code,
            content={"error": exc.detail} if isinstance(exc.detail, str) else exc.detail,
        )

    @app.exception_handler(Exception)
    async def general_exception_handler(request: Request, exc: Exception):
        logger.exception("Unhandled exception: %s", exc)
        if _is_browser_request(request):
            return HTMLResponse(
                status_code=500,
                content=_friendly_html_page(500, "服务器错误", "服务器内部错误，请稍后重试或联系管理员"),
            )
        # DEBUG 模式下仅对回环地址返回异常详情，避免外网暴露内部信息
        # （str(exc) 可能包含数据库路径、SQL 语句、内部堆栈等敏感信息）
        client = request.client.host if request.client else ""
        show_detail = Config.DEBUG and client in ("127.0.0.1", "::1", "localhost")
        return JSONResponse(
            status_code=500,
            content={"error": "Internal server error", "detail": str(exc) if show_detail else None},
        )

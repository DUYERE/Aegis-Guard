"""全局异常处理器注册（原 app.py 中的 3 个 exception_handler）。"""
from __future__ import annotations

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from config import Config
from core.instances import logger
from core.utils import _friendly_html_page, _is_browser_request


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
        return JSONResponse(
            status_code=500,
            content={"error": "Internal server error", "detail": str(exc) if Config.DEBUG else None},
        )

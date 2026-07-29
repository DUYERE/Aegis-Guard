"""辅助函数集合（原 app.py 中散落的工具函数）。"""
from __future__ import annotations

import asyncio
import html
import os
from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import HTTPException, Request

from audit.logger import AuditLogger
from core.instances import logger, get_rate_limiter, get_pipeline
from core.ws_manager import ws_manager
from core.config_store import get_setting

# 本地时区相对 UTC 的偏移小时数（默认 8 = 北京时间 UTC+8）
# 数据库统一存储 UTC naive datetime，用户输入的日期按此时区转换为 UTC 范围
# 现可由「系统集成配置 → 系统」统一设置（UI 修改后重启生效）
try:
    LOCAL_TZ_OFFSET_HOURS = int(get_setting("LOCAL_TZ_OFFSET_HOURS", env_var="LOCAL_TZ_OFFSET_HOURS") or "8")
except (TypeError, ValueError):
    LOCAL_TZ_OFFSET_HOURS = 8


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


def _check_rate_limit(req: Request, user_id: str = "anonymous") -> bool:
    """检查速率限制，返回 True 表示允许。"""
    client_ip = req.client.host if req.client else ""
    return get_rate_limiter().check(ip=client_ip, user_id=user_id)["allowed"]


def _emit_ws_event(payload: dict, user_id: str = "") -> None:
    """从同步端点安全地向主事件循环派发 WebSocket 广播协程。

    P0 安全修复：
    - user_id 非空时用 broadcast_to_user（仅本人+admin 收到），防止跨用户泄露
    - user_id 为空时回退 broadcast_admins（仅 admin 收到，避免向所有人广播）
    - 不再使用 broadcast() 向全部连接广播，避免用户敏感数据泄露
    """
    from core.instances import get_event_loop, logger
    loop = get_event_loop()
    if loop is None or not loop.is_running():
        logger.debug("WS event skipped: event loop not running")
        return
    try:
        if user_id:
            asyncio.run_coroutine_threadsafe(
                ws_manager.broadcast_to_user(user_id, payload), loop
            )
        else:
            # 无 user_id 时仅广播给 admin，绝不向所有人广播敏感数据
            asyncio.run_coroutine_threadsafe(
                ws_manager.broadcast_admins(payload), loop
            )
    except Exception as e:
        # 广播失败不应影响主流程，但需记录日志便于排障
        logger.warning("WS event broadcast failed: %s", e)


def _parse_audit_date_range(start_date: Optional[str], end_date: Optional[str]) -> tuple:
    """解析审计日志的日期范围参数，将本地日期转换为 UTC naive datetime 范围。

    数据库统一存储 UTC naive datetime（无 tzinfo），用户输入的日期按
    LOCAL_TZ_OFFSET_HOURS（默认 8 = 北京时间）转换为 UTC：
    - start_date "2026-07-21" → 当地时间 00:00:00 → UTC 2026-07-20 16:00:00
    - end_date   "2026-07-21" → 当地时间次日 00:00:00 → UTC 2026-07-21 16:00:00
    （end_date +1 天确保当天记录被包含）

    非法格式返回 400 而非 500。
    返回 (start_datetime, end_datetime)，未提供时为 None。
    """
    sd = None
    ed = None
    offset = timedelta(hours=LOCAL_TZ_OFFSET_HOURS)
    if start_date:
        try:
            sd = datetime.strptime(start_date, "%Y-%m-%d") - offset
        except ValueError:
            raise HTTPException(status_code=400, detail=f"start_date 格式错误，应为 YYYY-MM-DD: {start_date}")
    if end_date:
        try:
            ed = datetime.strptime(end_date, "%Y-%m-%d") + timedelta(days=1) - offset
        except ValueError:
            raise HTTPException(status_code=400, detail=f"end_date 格式错误，应为 YYYY-MM-DD: {end_date}")
    return sd, ed


def _decode_text_auto(raw: bytes) -> Optional[str]:
    """智能识别文本编码，返回解码后的字符串。
    顺序：UTF-8 BOM → UTF-8 strict → GB18030 → UTF-16（含 BOM 检测）→ None（不兜底 latin-1 防止静默乱码）。
    """
    if raw.startswith(b"\xef\xbb\xbf"):
        try: return raw[3:].decode("utf-8")
        except UnicodeDecodeError: pass
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        pass
    try:
        return raw.decode("gb18030")
    except UnicodeDecodeError:
        pass
    # UTF-16（含 BOM 检测，统一放最后，与文档约定顺序一致）
    if raw.startswith(b"\xff\xfe") or raw.startswith(b"\xfe\xff"):
        try: return raw.decode("utf-16")
        except UnicodeDecodeError: pass
    try:
        return raw.decode("utf-16")
    except UnicodeDecodeError:
        pass
    return None


def _user_to_dict(u) -> dict:
    """User ORM → dict 序列化。"""
    # 账户锁定状态（实时计算，锁定过期后视为未锁定）
    locked_until = getattr(u, "locked_until", None)
    is_locked = False
    if locked_until is not None:
        lu = locked_until
        if lu.tzinfo is None:
            lu = lu.replace(tzinfo=timezone.utc)
        is_locked = lu > datetime.now(timezone.utc)
    return {
        "id": u.id,
        "username": u.username,
        "role": u.role,
        "display_name": u.display_name or u.username,
        "created_at": AuditLogger.format_utc(u.created_at) if u.created_at else None,
        "last_login_at": AuditLogger.format_utc(u.last_login_at) if u.last_login_at else None,
        "last_login_ip": u.last_login_ip or "",
        "must_change_password": bool(getattr(u, "must_change_password", 0)),
        "failed_login_attempts": int(getattr(u, "failed_login_attempts", 0) or 0),
        "is_locked": is_locked,
        "password_changed_at": AuditLogger.format_utc(u.password_changed_at) if getattr(u, "password_changed_at", None) else None,
    }


def _find_rule_in_files(rule_name: str) -> tuple[str, dict] | None:
    """在所有规则文件中按 name 查找规则。返回 (file_name, rule_dict) 或 None。"""
    from security.rule_repository import RuleLoader, DETECTOR_TO_FILE
    for file_name in DETECTOR_TO_FILE.values():
        for rule in RuleLoader.load_raw(file_name):
            if rule.get("name") == rule_name:
                return file_name, rule
    return None


def _apply_rule_change_and_reload() -> None:
    """规则文件变更后，复用热加载逻辑让新规则立即生效。"""
    import importlib
    import sys
    modules_to_reload = [
        "security.detectors.injection",
        "security.detectors.jailbreak",
        "security.detectors.prompt_leak",
        "security.detectors.memory_poisoning",
        "security.detectors.tool_injection",
    ]
    for mod_name in modules_to_reload:
        if mod_name in sys.modules:
            importlib.reload(sys.modules[mod_name])
    if "security.scanner" in sys.modules:
        importlib.reload(sys.modules["security.scanner"])
    from security.scanner import PromptScanner
    get_pipeline().scanner = PromptScanner()

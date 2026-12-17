"""辅助函数集合（原 app.py 中散落的工具函数）。

注：_is_browser_request / _friendly_html_page 已迁至 core/error_handlers.py
（仅异常处理器使用）。
"""
from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import HTTPException, Request

from audit.logger import AuditLogger
from core.instances import get_rate_limiter, get_pipeline, get_rules_pipeline
from core.ws_manager import ws_manager
from core.config_store import get_setting

# 本地时区相对 UTC 的偏移小时数（默认 8 = 北京时间）
# 数据库统一存储 UTC naive datetime，用户输入的日期按此时区转换为 UTC 范围
# 现可由「系统集成配置 → 系统」统一设置（UI 修改后重启生效）
try:
    LOCAL_TZ_OFFSET_HOURS = int(get_setting("LOCAL_TZ_OFFSET_HOURS", env_var="LOCAL_TZ_OFFSET_HOURS") or "8")
except (TypeError, ValueError):
    LOCAL_TZ_OFFSET_HOURS = 8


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
    from security.rule_repository import RuleRepository, DETECTOR_TO_FILE
    for file_name in DETECTOR_TO_FILE.values():
        for rule in RuleRepository.load_raw(file_name):
            if rule.get("name") == rule_name:
                return file_name, rule
    return None


# 规则/检测器模块统一热加载清单（顺序有意义：先规则模型与仓库，再依赖它们的检测器）。
# 此前 create/update/delete 与 /rules/reload 各维护一份不一致的清单，
# 且都只刷新了主 pipeline，网关使用的 rules-only pipeline 一直持有旧 scanner。
_RULE_RELOAD_MODULES = [
    "security.rule",
    "security.rule_repository",
    "security.detectors.lexicon",
    "security.detectors.injection",
    "security.detectors.jailbreak",
    "security.detectors.prompt_leak",
    "security.detectors.memory_poisoning",
    "security.detectors.tool_injection",
    "security.detectors.adversarial_suffix",
    "security.detectors.encoding_bypass",
    "security.detectors.obfuscation",
    "security.detectors.indirect_injection",
    "security.quotation",
]


def _reload_security_rules() -> list[str]:
    """统一热加载安全规则：重载规则/检测器模块并刷新所有 pipeline 的 scanner。

    返回实际重载的模块名列表（便于 /rules/reload 输出诊断信息）。
    """
    import importlib
    import sys

    log = logging.getLogger("ai-security")
    reloaded: list[str] = []
    for mod_name in _RULE_RELOAD_MODULES:
        mod = sys.modules.get(mod_name)
        if mod is None:
            continue
        try:
            importlib.reload(mod)
            reloaded.append(mod_name)
        except Exception as exc:  # noqa: BLE001 - 单个模块失败不阻断其余模块
            log.warning("Rule reload failed for %s: %s", mod_name, exc)

    if "security.prompt_scanner" in sys.modules:
        importlib.reload(sys.modules["security.prompt_scanner"])
        reloaded.append("security.prompt_scanner")

    # 让仍持有旧规则列表的 RuleEngine 重建索引（AC 自动机等）
    try:
        from security.rule_engine import bump_rules_version
        bump_rules_version()
    except Exception as exc:  # noqa: BLE001
        log.warning("Rule engine version bump failed: %s", exc)

    from security.prompt_scanner import PromptScanner, reset_scanner, set_scanner
    reset_scanner()
    new_scanner = PromptScanner()
    set_scanner(new_scanner)
    # 主 pipeline 与网关 rules-only pipeline 共享同一个新 scanner
    get_pipeline().scanner = new_scanner
    get_rules_pipeline().scanner = new_scanner
    return reloaded


def _apply_rule_change_and_reload() -> None:
    """规则文件变更后，复用统一热加载逻辑让新规则在 /scan 与网关同时立即生效。"""
    _reload_security_rules()

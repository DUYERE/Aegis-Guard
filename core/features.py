"""运行时功能开关。

设计原则：
- 路由注册所需的开关（RAG / Agent / MCP / 评测 / 网关）在进程启动时读取一次；
  修改后需要重启服务。
- 请求级行为（输出扫描、流式缓冲、REVIEW 策略等）由 gateway 每次请求读取，
  修改后即时生效。

配置优先级沿用 ``core.config_store``：DB(system_settings) → 环境变量 → 默认值。
"""
from __future__ import annotations

from core.config_store import get_setting


_TRUE_VALUES = {"1", "true", "yes", "on"}


def feature_enabled(key: str, default: bool = False) -> bool:
    """读取布尔型功能开关。"""
    fallback = "true" if default else "false"
    raw = get_setting(key, default=fallback)
    return str(raw).strip().lower() in _TRUE_VALUES


def feature_int(key: str, default: int) -> int:
    """读取整型功能参数，非法值回退默认值。"""
    raw = get_setting(key, default=str(default))
    try:
        return int(str(raw).strip())
    except (TypeError, ValueError):
        return default

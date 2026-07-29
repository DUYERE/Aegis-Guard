"""系统配置（运行时配置中心）路由：/api/config。

提供对所有"需要 key / 配置却无 UI"的功能的统一读写：
- GET  /api/config        : 分组返回全部配置（机密脱敏），供前端渲染表单
- PUT  /api/config        : 批量 upsert（仅接受声明的 key），管理员可用

所有密钥经 system_settings 表持久化，DB 优先于环境变量，重启后仍生效。
"""
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from typing import Dict, List, Any

from core.config_store import list_settings, update_settings
from security.user_auth import require_user_admin, User

router = APIRouter(prefix="/api/config", tags=["config"])


class ConfigUpdateBody(BaseModel):
    items: Dict[str, Any]


@router.get("")
def get_config(_admin: User = Depends(require_user_admin)) -> Dict[str, Any]:
    """分组返回全部配置项（机密字段脱敏）。"""
    return {"sections": list_settings()}


@router.put("")
def put_config(body: ConfigUpdateBody, _admin: User = Depends(require_user_admin)) -> Dict[str, Any]:
    """批量保存配置。body.items 为 {key: value} 字典。"""
    if not isinstance(body.items, dict):
        raise HTTPException(status_code=422, detail="items 必须为对象")
    updated = update_settings(body.items)
    if not updated:
        raise HTTPException(status_code=400, detail="没有可更新的合法配置项")
    # 热加载：webhook 配置变更后无需重启即可生效
    if any(k.startswith("WEBHOOK_") for k in updated):
        try:
            from security.webhook import notifier
            notifier.reload()
        except Exception:
            pass  # 热加载失败不影响配置已落库
    return {"status": "ok", "updated": updated}

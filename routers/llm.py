"""大模型配置路由：/llm/*。"""
import logging
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from database.models import LLMConfig, get_db
from security.user_auth import require_login, require_user_admin, User

logger = logging.getLogger("ai-security")

router = APIRouter(prefix="/llm", tags=["llm"])

SUPPORTED_PROVIDERS = ["DeepSeek", "Qwen（百炼）", "硅基流动", "智谱AI", "OpenAI", "Claude", "Gemini"]


class LLMConfigCreateRequest(BaseModel):
    provider: str
    api_key: Optional[str] = ""
    api_base_url: str
    model_name: str
    remark: Optional[str] = ""
    enabled: Optional[int] = 1


class LLMConfigUpdateRequest(BaseModel):
    provider: Optional[str] = None
    api_key: Optional[str] = None
    api_base_url: Optional[str] = None
    model_name: Optional[str] = None
    remark: Optional[str] = None
    enabled: Optional[int] = None


@router.get("/configs")
def list_llm_configs(_user: User = Depends(require_login), db=Depends(get_db)):
    configs = db.query(LLMConfig).order_by(LLMConfig.created_at.desc()).all()
    return {
        "total": len(configs),
        "configs": [
            {
                "id": c.id,
                "provider": c.provider,
                "api_key": "***" if c.api_key else "",
                "api_base_url": c.api_base_url,
                "model_name": c.model_name,
                "remark": c.remark or "",
                "enabled": bool(c.enabled),
                "created_at": c.created_at.isoformat() if c.created_at else None,
                "updated_at": c.updated_at.isoformat() if c.updated_at else None,
            }
            for c in configs
        ],
    }


@router.get("/providers")
def list_providers(_user: User = Depends(require_login)):
    return {"providers": SUPPORTED_PROVIDERS}


@router.post("/configs")
def create_llm_config(req: LLMConfigCreateRequest, _admin: User = Depends(require_user_admin), db=Depends(get_db)):
    if req.provider not in SUPPORTED_PROVIDERS:
        raise HTTPException(status_code=400, detail=f"不支持的供应商: {req.provider}，支持的供应商: {SUPPORTED_PROVIDERS}")
    if not req.api_base_url:
        raise HTTPException(status_code=400, detail="API地址不能为空")
    if not req.model_name:
        raise HTTPException(status_code=400, detail="模型名称不能为空")

    config = LLMConfig(
        provider=req.provider,
        api_key=req.api_key or "",
        api_base_url=req.api_base_url,
        model_name=req.model_name,
        remark=req.remark or "",
        enabled=req.enabled if req.enabled is not None else 1,
    )
    db.add(config)
    db.commit()
    db.refresh(config)

    logger.info(f"LLM config created: {config.provider} - {config.model_name}")
    return {
        "status": "created",
        "config": {
            "id": config.id,
            "provider": config.provider,
            "api_key": "***" if config.api_key else "",
            "api_base_url": config.api_base_url,
            "model_name": config.model_name,
            "remark": config.remark or "",
            "enabled": bool(config.enabled),
        },
    }


@router.put("/configs/{config_id}")
def update_llm_config(config_id: int, req: LLMConfigUpdateRequest, _admin: User = Depends(require_user_admin), db=Depends(get_db)):
    config = db.query(LLMConfig).filter(LLMConfig.id == config_id).first()
    if not config:
        raise HTTPException(status_code=404, detail=f"配置不存在: {config_id}")

    if req.provider is not None:
        if req.provider not in SUPPORTED_PROVIDERS:
            raise HTTPException(status_code=400, detail=f"不支持的供应商: {req.provider}，支持的供应商: {SUPPORTED_PROVIDERS}")
        config.provider = req.provider
    if req.api_key is not None:
        # 如果前端传了 "***" 说明用户未修改密钥，保持原值不变
        if req.api_key.strip() != "***":
            config.api_key = req.api_key
    if req.api_base_url is not None:
        if not req.api_base_url:
            raise HTTPException(status_code=400, detail="API地址不能为空")
        config.api_base_url = req.api_base_url
    if req.model_name is not None:
        if not req.model_name:
            raise HTTPException(status_code=400, detail="模型名称不能为空")
        config.model_name = req.model_name
    if req.remark is not None:
        config.remark = req.remark
    if req.enabled is not None:
        config.enabled = req.enabled

    db.commit()
    db.refresh(config)

    logger.info(f"LLM config updated: {config.provider} - {config.model_name}")
    return {
        "status": "updated",
        "config": {
            "id": config.id,
            "provider": config.provider,
            "api_key": "***" if config.api_key else "",
            "api_base_url": config.api_base_url,
            "model_name": config.model_name,
            "remark": config.remark or "",
            "enabled": bool(config.enabled),
        },
    }


@router.delete("/configs/{config_id}")
def delete_llm_config(config_id: int, _admin: User = Depends(require_user_admin), db=Depends(get_db)):
    config = db.query(LLMConfig).filter(LLMConfig.id == config_id).first()
    if not config:
        raise HTTPException(status_code=404, detail=f"配置不存在: {config_id}")

    db.delete(config)
    db.commit()

    logger.info(f"LLM config deleted: {config.provider} - {config.model_name}")
    return {"status": "deleted", "id": config_id}


@router.post("/configs/{config_id}/test")
def test_llm_config(config_id: int, _admin: User = Depends(require_user_admin), db=Depends(get_db)):
    config = db.query(LLMConfig).filter(LLMConfig.id == config_id).first()
    if not config:
        raise HTTPException(status_code=404, detail=f"配置不存在: {config_id}")

    from core.llm_provider import test_llm_connection_by_config
    return test_llm_connection_by_config(
        api_key=config.api_key or "",
        api_base_url=config.api_base_url,
        model_name=config.model_name,
        max_tokens=50,
        timeout=15,
    )


@router.post("/configs/{config_id}/toggle")
def toggle_llm_config(config_id: int, _admin: User = Depends(require_user_admin), db=Depends(get_db)):
    config = db.query(LLMConfig).filter(LLMConfig.id == config_id).first()
    if not config:
        raise HTTPException(status_code=404, detail=f"配置不存在: {config_id}")

    config.enabled = 1 - config.enabled
    db.commit()

    logger.info(f"LLM config toggled: {config.provider} - {config.model_name} -> {'enabled' if config.enabled else 'disabled'}")
    return {"status": "toggled", "enabled": bool(config.enabled)}


# ═══════════════════════════════════════════════ 模型选择（scan / agent 上下文）
class ActiveModelRequest(BaseModel):
    model_id: int
    context: str = "scan"  # "scan" | "agent"


@router.get("/active-model")
def get_active_model(context: str = "scan", _user: User = Depends(require_login), db=Depends(get_db)):
    """获取指定上下文当前选中的模型信息。"""
    from core.llm_provider import get_active_model_for_context

    model_id = get_active_model_for_context(context)
    if model_id:
        config = db.query(LLMConfig).filter(LLMConfig.id == model_id).first()
        if config:
            return {
                "model_id": config.id,
                "provider": config.provider,
                "model_name": config.model_name,
                "context": context,
            }

    # 回退到第一个启用的配置
    config = db.query(LLMConfig).filter(LLMConfig.enabled == 1).first()
    if config:
        return {
            "model_id": config.id,
            "provider": config.provider,
            "model_name": config.model_name,
            "context": context,
        }

    return {"model_id": None, "provider": "", "model_name": "未配置", "context": context}


@router.post("/active-model")
def set_active_model(req: ActiveModelRequest, _user: User = Depends(require_login), db=Depends(get_db)):
    """设置指定上下文的当前选中模型。"""
    from core.llm_provider import set_active_model_for_context

    config = db.query(LLMConfig).filter(LLMConfig.id == req.model_id).first()
    if not config:
        raise HTTPException(status_code=404, detail=f"模型配置不存在: {req.model_id}")

    set_active_model_for_context(req.context, req.model_id)
    logger.info(f"Active model set: context={req.context} model={config.provider}/{config.model_name}")
    return {
        "status": "ok",
        "model_id": req.model_id,
        "provider": config.provider,
        "model_name": config.model_name,
        "context": req.context,
    }
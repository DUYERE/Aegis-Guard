"""Prompt 扫描路由：/scan、/scan/batch。"""
from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends, Query, Request, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from audit.logger import AuditLogger
from config import Config
from core.instances import get_pipeline, get_rate_limiter
from core.utils import _emit_ws_event
from core.schemas import BatchScanRequest
from database.models import get_db
from security.models import PromptRequest, ScanResponse
from security.user_auth import require_login, require_api_access, ApiKeyUser, User
from security.webhook import notifier as webhook_notifier

router = APIRouter(tags=["scan"])


class OutputScanRequest(BaseModel):
    """输出护栏扫描请求。"""
    output: str = Field(..., description="待检测的 LLM/Agent 输出文本")
    max_length: int = Field(10000, description="最大允许长度")


def _get_scan_llm(model_id: Optional[int] = None):
    """获取扫描用的 LLM 客户端，优先使用指定 model_id。"""
    from core.llm_provider import get_llm_config_by_id, get_llm_client, get_active_model_for_context
    if model_id:
        config = get_llm_config_by_id(model_id)
    else:
        active_id = get_active_model_for_context("scan")
        config = get_llm_config_by_id(active_id) if active_id else None
    if config and config.get("api_key"):
        return get_llm_client(config)
    return None


@router.post("/scan", response_model=ScanResponse)
def scan_prompt(
    request_data: PromptRequest,
    req: Request,
    db: Session = Depends(get_db),
    current_user: User | ApiKeyUser = Depends(require_api_access),
    session_id: str = Query(""),
    model_id: Optional[int] = Query(None, description="指定使用的模型 ID"),
):
    if not request_data.prompt or not request_data.prompt.strip():
        raise HTTPException(status_code=400, detail="Prompt cannot be empty")

    client_ip = req.client.host if req.client else ""
    user_id = current_user.username
    limit_check = get_rate_limiter().check(ip=client_ip, user_id=user_id)
    if not limit_check["allowed"]:
        raise HTTPException(status_code=429, detail="Rate limit exceeded")

    scan_llm = _get_scan_llm(model_id)
    context = get_pipeline().run(request_data.prompt, llm=scan_llm)

    AuditLogger.log_scan(
        db,
        context,
        user_id=user_id,
        client_ip=client_ip,
        session_id=session_id,
    )

    _emit_ws_event({
        "type": "scan_event",
        "action": context.policy.action,
        "risk": context.risk.overall_score,
        "prompt": request_data.prompt[:100],
        "latency_ms": context.latency_ms,
        "time": AuditLogger.format_utc(datetime.now(timezone.utc)),
    }, user_id=user_id)

    if context.risk.overall_score >= 0.8:
        webhook_notifier.send({
            "risk": context.risk.overall_score,
            "action": context.policy.action,
            "prompt": request_data.prompt,
            "reason": context.policy.reason,
            "time": AuditLogger.format_utc(datetime.now(timezone.utc)),
        })

    return ScanResponse(
        action=context.policy.action,
        reason=context.policy.reason,
        risk=context.risk.overall_score,
        rule_risk=context.rule_risk.overall_score,
        llm_risk=context.judge.score,
        llm_enabled=Config.LLM_ENABLED,
        judge=context.judge.model_dump(),
        detections=[d.model_dump() for d in context.detections],
        latency_ms=context.latency_ms,
    )


@router.post("/scan/batch")
def batch_scan(
    body: BatchScanRequest,
    req: Request,
    db: Session = Depends(get_db),
    current_user: User | ApiKeyUser = Depends(require_api_access),
    session_id: str = Query(""),
):
    client_ip = req.client.host if req.client else ""
    user_id = current_user.username
    results = []
    for prompt in body.prompts:
        if not prompt.strip():
            continue
        limit_check = get_rate_limiter().check(ip=client_ip, user_id=user_id)
        if not limit_check["allowed"]:
            results.append({"prompt": prompt[:80], "error": "Rate limited", "action": "BLOCK"})
            continue

        context = get_pipeline().run(prompt)
        AuditLogger.log_scan(db, context, user_id=user_id, client_ip=client_ip, session_id=session_id)
        results.append({
            "prompt": prompt[:80],
            "action": context.policy.action,
            "risk": context.risk.overall_score,
            "reason": context.policy.reason,
            "latency_ms": context.latency_ms,
        })

    return {"total": len(body.prompts), "results": results}


# ═══════════════════════════════════════════════ 输出护栏

@router.post("/scan/output")
async def scan_output(
    body: OutputScanRequest,
    current_user: User | ApiKeyUser = Depends(require_api_access),
):
    """输出护栏：检测 LLM/Agent 输出文本的安全性。

    对输出做敏感信息泄漏、系统提示词泄漏、有害内容、PII 泄漏检测，
    返回 action / risk_score / findings / sanitized_output。
    独立于输入 pipeline，可单独调用。
    """
    from security.output_guardrail import scan_output as _scan_output

    if not body.output or not body.output.strip():
        raise HTTPException(status_code=400, detail="output cannot be empty")
    if len(body.output) > body.max_length:
        raise HTTPException(status_code=400, detail=f"output exceeds max length {body.max_length}")

    result = _scan_output(body.output)
    return {
        "action": result.action,
        "risk_score": round(result.risk_score, 4),
        "findings": [
            {"type": f.type, "detail": f.detail, "score": round(f.score, 4), "matched": f.matched}
            for f in result.findings
        ],
        "sanitized_output": result.sanitized_output,
        "reason": result.reason,
    }

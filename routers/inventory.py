"""只读资产台账：把分散在配置、规则、Agent、MCP 和 RAG 中的安全资产聚合为一个视图。

设计原则：
- 只读，不触发模型加载、不扫描知识库、不改任何配置；
- 不返回 API Key 明文/哈希，只返回 key_id、标签和作用域；
- 所有条目都带 status / risk / updated_at，便于前端统一渲染。
"""
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from audit.logger import AuditLogger
from core.features import feature_enabled
from database.models import ApiKey, AgentSession, LLMConfig, get_db
from security.rule_repository import DETECTOR_TO_FILE, RuleRepository
from security.user_auth import require_user_admin, User

router = APIRouter(prefix="/inventory", tags=["inventory"])

_BASE_DIR = Path(__file__).resolve().parent.parent
_DETECTOR_LABELS = {
    "InjectionDetector": "提示词注入",
    "JailbreakDetector": "越狱",
    "PromptLeakDetector": "系统提示词泄漏",
    "MemoryPoisoningDetector": "记忆投毒",
    "ToolInjectionDetector": "工具注入",
    "AdversarialSuffixDetector": "对抗后缀",
}


def _utc(value) -> str:
    return AuditLogger.format_utc(value)


def _model_status(item: LLMConfig) -> tuple[str, str]:
    if not item.enabled:
        return "disabled", "已停用"
    if not (item.api_key or "").strip():
        return "unconfigured", "未配置密钥"
    return "configured", "已配置"


def _key_status(item: ApiKey, now: datetime) -> tuple[str, str]:
    if item.revoked:
        return "revoked", "已撤销"
    expires = item.expires_at
    if expires is not None:
        if expires.tzinfo is None:
            expires = expires.replace(tzinfo=timezone.utc)
        if expires < now:
            return "expired", "已过期"
    return "active", "有效"


def _load_blocked_sources() -> list[dict]:
    """读取主库/测试库的拦截来源计数，不加载向量库。"""
    result = []
    for filename, label in (("blocked_sources.json", "生产知识库"), ("blocked_sources_test.json", "验证知识库")):
        path = _BASE_DIR / "data" / filename
        if not path.exists():
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, list):
                result.append({"name": label, "blocked_sources": len(data)})
        except Exception:
            continue
    return result


@router.get("/summary")
def inventory_summary(
    db: Session = Depends(get_db),
    _admin: User = Depends(require_user_admin),
):
    """返回控制台资产台账所需的聚合数据（管理员只读）。"""
    now = datetime.now(timezone.utc)

    models = db.query(LLMConfig).order_by(LLMConfig.id.asc()).all()
    model_items = []
    for item in models:
        status, status_label = _model_status(item)
        model_items.append({
            "id": f"model-{item.id}",
            "name": item.model_name,
            "provider": item.provider,
            "status": status,
            "status_label": status_label,
            "risk": "configured" if status == "configured" else "attention",
            "updated_at": _utc(item.updated_at or item.created_at),
            "meta": f"{item.provider} · {'已启用' if item.enabled else '已停用'}",
        })

    keys = db.query(ApiKey).order_by(ApiKey.created_at.desc()).all()
    key_items = []
    for item in keys:
        status, status_label = _key_status(item, now)
        key_items.append({
            "id": f"key-{item.id}",
            "name": item.label or f"Key {item.key_id}",
            "provider": item.environment,
            "status": status,
            "status_label": status_label,
            # 有效凭据是正常资产，不应标红；过期/已撤销才需要处理。
            "risk": "attention" if status in ("expired", "revoked") else "normal",
            "updated_at": _utc(item.last_used_at or item.created_at),
            "meta": f"{item.key_id} · {item.scopes or 'scan'}",
        })

    sessions = (
        db.query(AgentSession)
        .order_by(AgentSession.updated_at.desc())
        .limit(20)
        .all()
    )
    session_items = []
    for item in sessions:
        session_items.append({
            "id": f"session-{item.id}",
            "name": item.title or "未命名会话",
            "provider": "Agent",
            "status": "active",
            "status_label": "可运行",
            "risk": "normal",
            "updated_at": _utc(item.updated_at or item.created_at),
            "meta": f"thread {item.thread_id[:24]}",
        })

    rule_items = []
    if feature_enabled("FEATURE_RULES", True):
        for detector, file_name in DETECTOR_TO_FILE.items():
            try:
                rules = RuleRepository.load(file_name)
            except Exception:
                rules = []
            rule_items.append({
                "id": f"rule-{detector}",
                "name": _DETECTOR_LABELS.get(detector, detector),
                "provider": "规则库",
                "status": "active" if rules else "empty",
                "status_label": "生效中" if rules else "无规则",
                "risk": "normal",
                "updated_at": "",
                "meta": f"{len(rules)} 条规则",
            })

    mcp_items = []
    if feature_enabled("FEATURE_MCP", True):
        try:
            from agent.mcp_tool import get_mcp_registry
            tools = get_mcp_registry().list_tools()
        except Exception:
            tools = []
        for tool in tools:
            mcp_items.append({
                "id": f"tool-{tool.get('name', '')}",
                "name": tool.get("name") or "未命名工具",
                "provider": tool.get("category") or "utility",
                "status": "active" if tool.get("has_handler") else "unavailable",
                "status_label": "可执行" if tool.get("has_handler") else "未绑定处理器",
                "risk": tool.get("risk_level") or "low",
                "updated_at": "",
                "meta": "需审批" if tool.get("requires_approval") else "无需审批",
            })

    rag_enabled = feature_enabled("FEATURE_RAG", False)
    rag_items = _load_blocked_sources() if rag_enabled else []
    for item in rag_items:
        item.update({
            "id": f"rag-{item['name']}",
            "provider": "RAG",
            "status": "active",
            "status_label": "已启用",
            "risk": "normal",
            "updated_at": "",
            "meta": f"{item['blocked_sources']} 个来源已拦截",
        })
    if rag_enabled and not rag_items:
        rag_items.append({
            "id": "rag-status",
            "name": "生产知识库",
            "provider": "RAG",
            "status": "active",
            "status_label": "已启用",
            "risk": "normal",
            "updated_at": "",
            "meta": "暂无拦截来源",
        })

    groups = [
        {
            "id": "models",
            "label": "上游模型",
            "description": "可被网关和评测调用的 LLM 配置",
            "icon": "model",
            "count": len(model_items),
            "items": model_items,
        },
        {
            "id": "api-keys",
            "label": "访问凭证",
            "description": "网关/扫描接口使用的 API Key",
            "icon": "key",
            "count": len(key_items),
            "items": key_items,
        },
        {
            "id": "rule-detectors",
            "label": "检测规则",
            "description": "规则型检测器与已加载规则数量",
            "icon": "rule",
            "count": len(rule_items),
            "items": rule_items,
        },
        {
            "id": "agent-sessions",
            "label": "Agent 会话",
            "description": "可审计的会话与 thread 绑定",
            "icon": "agent",
            "count": len(session_items),
            "items": session_items,
        },
        {
            "id": "mcp-tools",
            "label": "MCP 工具",
            "description": "Agent 可调用的工具及其审批要求",
            "icon": "tool",
            "count": len(mcp_items),
            "items": mcp_items,
        },
        {
            "id": "rag",
            "label": "RAG 知识库",
            "description": "检索来源与已被拦截的投毒来源",
            "icon": "rag",
            "count": len(rag_items),
            "items": rag_items,
        },
    ]

    summary = {
        "total": sum(group["count"] for group in groups),
        "models": len(model_items),
        "api_keys": len(key_items),
        "rule_detectors": len(rule_items),
        "agent_sessions": len(session_items),
        "mcp_tools": len(mcp_items),
        "rag_sources": len(rag_items),
        "attention": sum(1 for group in groups for item in group["items"] if item.get("risk") == "attention"),
    }
    return {
        "generated_at": AuditLogger.format_utc(now),
        "summary": summary,
        "groups": groups,
    }

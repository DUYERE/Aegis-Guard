"""Pydantic Schema 集中定义（原散落在 app.py 中的 BaseModel 子类）。"""
from __future__ import annotations

from typing import Any, Dict, Optional

from pydantic import BaseModel, Field, field_validator


# 统一长度常量
_MAX_PROMPT_LENGTH = 10000  # 单条 prompt/输入最大长度
_MAX_CONTENT_LENGTH = 500000  # RAG 文档内容最大长度（约 50 万字符）
_MAX_THREAD_ID_LENGTH = 128
_MAX_TOOL_NAME_LENGTH = 64
_MAX_ARGUMENTS_SIZE = 100  # arguments dict 最大键数
_MAX_ARGUMENT_VALUE_LENGTH = 10000  # arguments 单个值最大长度（防超长字符串致内存占用）
_MAX_ARGUMENT_NEST_DEPTH = 5  # arguments 嵌套 dict/list 最大深度（防深度嵌套攻击）


# ── RAG ────────────────────────────────────────────────────────
class RAGIngestRequest(BaseModel):
    content: str = Field(..., min_length=1, max_length=_MAX_CONTENT_LENGTH, description="文档内容")
    source: str = Field("upload", max_length=256, description="文档来源标识")


# ── Agent ──────────────────────────────────────────────────────
class AgentRunRequest(BaseModel):
    user_input: str = Field(..., min_length=1, max_length=_MAX_PROMPT_LENGTH, description="用户输入")
    thread_id: str = Field("default", max_length=_MAX_THREAD_ID_LENGTH, description="会话线程 ID")
    approval_id: str = Field("", max_length=64, description="审批 ID（审批通过后恢复执行时传入）")
    model_id: Optional[int] = Field(None, description="指定使用的模型 ID")


class AgentSessionRenameRequest(BaseModel):
    """会话重命名请求体。"""
    title: str = Field(..., min_length=1, max_length=256, description="新标题")


class ToolCheckRequest(BaseModel):
    tool_name: str = Field(..., min_length=1, max_length=_MAX_TOOL_NAME_LENGTH)
    tool_args: str = Field("", max_length=_MAX_CONTENT_LENGTH)
    user_role: str = Field("user")


# ── 扫描 ──────────────────────────────────────────────────────
class BatchScanRequest(BaseModel):
    prompts: list[str] = Field(..., min_length=1, max_length=50, description="批量 prompt 列表（最多 50 条）")

    @field_validator("prompts")
    @classmethod
    def validate_each_prompt(cls, v: list[str]) -> list[str]:
        for p in v:
            if len(p) > _MAX_PROMPT_LENGTH:
                raise ValueError(f"单条 prompt 长度不能超过 {_MAX_PROMPT_LENGTH} 字符")
        return v


class RuleItem(BaseModel):
    name: str = Field(..., min_length=1)
    pattern: str = Field(..., min_length=1)
    type: str = Field("keyword")
    score: float = Field(0.5, ge=0, le=1)


# ── Webhook ───────────────────────────────────────────────────
class WebhookConfig(BaseModel):
    channel: str = Field(..., min_length=1, max_length=64)
    url: str = Field(..., min_length=1, max_length=2048)


# ── 用户认证 ──────────────────────────────────────────────────
class LoginRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=64)
    password: str = Field(..., min_length=1, max_length=128)


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(..., min_length=1, max_length=128)
    new_password: str = Field(..., min_length=6, max_length=128)


class UserCreateRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=64)
    password: str = Field(..., min_length=6, max_length=128)
    role: str = Field("user")
    display_name: str = Field("", max_length=128)

    @field_validator("role")
    @classmethod
    def validate_role(cls, v: str) -> str:
        if v not in ("admin", "user"):
            raise ValueError("role 必须为 admin 或 user")
        return v


class AdminResetPasswordRequest(BaseModel):
    new_password: str = Field(..., min_length=6, max_length=128)


class UpdateProfileRequest(BaseModel):
    display_name: str = Field(..., min_length=1, max_length=64)


# ── MCP ───────────────────────────────────────────────────────
class MCPExecuteRequest(BaseModel):
    tool_name: str = Field(..., min_length=1, max_length=_MAX_TOOL_NAME_LENGTH)
    arguments: dict = Field(default_factory=dict)
    user_role: str = "user"
    dry_run: bool = False

    @field_validator("user_role")
    @classmethod
    def validate_role(cls, v: str) -> str:
        if v not in ("admin", "user"):
            raise ValueError("user_role 必须为 admin 或 user")
        return v

    @field_validator("arguments")
    @classmethod
    def validate_arguments_size(cls, v: dict) -> dict:
        if len(v) > _MAX_ARGUMENTS_SIZE:
            raise ValueError(f"arguments 键数不能超过 {_MAX_ARGUMENTS_SIZE}")

        # 递归校验值的长度与嵌套深度，防超长字符串和深度嵌套攻击
        def _check_value(val, depth: int = 0) -> None:
            if depth > _MAX_ARGUMENT_NEST_DEPTH:
                raise ValueError(f"arguments 嵌套深度不能超过 {_MAX_ARGUMENT_NEST_DEPTH}")
            if isinstance(val, str):
                if len(val) > _MAX_ARGUMENT_VALUE_LENGTH:
                    raise ValueError(f"arguments 单个字符串值长度不能超过 {_MAX_ARGUMENT_VALUE_LENGTH}")
            elif isinstance(val, dict):
                for sub in val.values():
                    _check_value(sub, depth + 1)
            elif isinstance(val, (list, tuple)):
                for item in val:
                    _check_value(item, depth + 1)

        for val in v.values():
            _check_value(val)
        return v


# ── 规则管理 ──────────────────────────────────────────────────
class RuleCreateRequest(BaseModel):
    """新增规则请求体。"""
    detector: str = Field(..., description="检测器名，如 InjectionDetector")
    name: str = Field(..., min_length=1, max_length=64)
    type: str = Field("keyword", description="keyword 或 regex")
    pattern: str = Field(..., min_length=1, max_length=512)
    score: float = Field(..., ge=0.0, le=1.0)

    @field_validator("type")
    @classmethod
    def validate_type(cls, v: str) -> str:
        if v not in ("keyword", "regex"):
            raise ValueError("type 必须为 keyword 或 regex")
        return v


class RuleUpdateRequest(BaseModel):
    """更新规则请求体（所有字段可选）。更新 detector 等于移动规则到另一文件。"""
    detector: Optional[str] = Field(None, description="目标检测器（变更则移动到对应文件）")
    name: Optional[str] = Field(None, min_length=1, max_length=64)
    type: Optional[str] = Field(None, description="keyword 或 regex")
    pattern: Optional[str] = Field(None, min_length=1, max_length=512)
    score: Optional[float] = Field(None, ge=0.0, le=1.0)

    @field_validator("type")
    @classmethod
    def validate_type(cls, v: Optional[str]) -> Optional[str]:
        if v is not None and v not in ("keyword", "regex"):
            raise ValueError("type 必须为 keyword 或 regex")
        return v


# ── 输出护栏扫描 ──────────────────────────────────────────────
class OutputScanRequest(BaseModel):
    """输出护栏扫描请求。"""
    output: str = Field(..., description="待检测的 LLM/Agent 输出文本")
    max_length: int = Field(10000, description="最大允许长度")
    strategy: str = Field("mask", description="PII 脱敏策略：mask（掩码）/ hash（不可逆哈希）/ mask_tail（保留后 4 位）")


# ── 系统配置 ──────────────────────────────────────────────────
class ConfigUpdateBody(BaseModel):
    items: Dict[str, Any]


# ── LLM 配置 ──────────────────────────────────────────────────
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


class ActiveModelRequest(BaseModel):
    model_id: int
    context: str = "scan"  # "scan" | "agent"


# ── 评测 ──────────────────────────────────────────────────────
class ModelIdsRequest(BaseModel):
    model_ids: list[int]


class RunEvalRequest(BaseModel):
    model_ids: list[int] | None = None

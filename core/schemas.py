"""Pydantic Schema 集中定义（原散落在 app.py 中的 BaseModel 子类）。"""
from __future__ import annotations

from typing import Optional

from pydantic import BaseModel, Field, field_validator


# 统一长度常量
_MAX_PROMPT_LENGTH = 10000  # 单条 prompt/输入最大长度
_MAX_CONTENT_LENGTH = 500000  # RAG 文档内容最大长度（约 50 万字符）
_MAX_THREAD_ID_LENGTH = 128
_MAX_TOOL_NAME_LENGTH = 64
_MAX_ARGUMENTS_SIZE = 100  # arguments dict 最大键数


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

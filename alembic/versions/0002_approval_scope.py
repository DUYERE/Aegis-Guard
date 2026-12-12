"""approval scope / tool argument binding

Revision ID: 0002_approval_scope
Revises: 0001_initial
Create Date: 2026-12-10

HITL 审批此前只有「通过/拒绝」，没有作用域与工具参数绑定：
- prompt 审批通过后，mcp_tool_node 仅凭 approval_status=approved 就 force_execute；
- 同工具 15 分钟内复用审批，不校验参数。

本迁移为 approval_records 增加 scope/tool_name/args_hash，并把被 UUID4 实际写入
撑爆的 id 字段从 String(16) 扩到 String(36)。
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "0002_approval_scope"
down_revision: Union[str, None] = "0001_initial"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "approval_records",
        sa.Column("scope", sa.String(16), server_default="prompt", nullable=True),
    )
    op.add_column(
        "approval_records",
        sa.Column("tool_name", sa.String(64), server_default="", nullable=True),
    )
    op.add_column(
        "approval_records",
        sa.Column("args_hash", sa.String(64), server_default="", nullable=True),
    )
    op.create_index(
        "ix_approval_scope_tool_status",
        "approval_records",
        ["scope", "tool_name", "status"],
    )

    # 兼容旧库：实际写入的是 36 位 UUID，String(16) 在 PostgreSQL 会截断/报错。
    with op.batch_alter_table("approval_records") as batch_op:
        batch_op.alter_column(
            "id",
            existing_type=sa.String(16),
            type_=sa.String(36),
            existing_nullable=False,
        )


def downgrade() -> None:
    with op.batch_alter_table("approval_records") as batch_op:
        batch_op.alter_column(
            "id",
            existing_type=sa.String(36),
            type_=sa.String(16),
            existing_nullable=False,
        )
    op.drop_index("ix_approval_scope_tool_status", table_name="approval_records")
    op.drop_column("approval_records", "args_hash")
    op.drop_column("approval_records", "tool_name")
    op.drop_column("approval_records", "scope")

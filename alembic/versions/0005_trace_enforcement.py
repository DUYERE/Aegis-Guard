"""trace id and enforcement status

Revision ID: 0005_trace_enforcement
Revises: 0004_api_key_governance
Create Date: 2026-12-14

为审计、审批、会话增加 trace_id，并给审计增加 enforcement_status。
trace_id 把网关、Agent 消息、人工审批与审计串成一条时间线；
enforcement_status 区分策略判定与实际执行结果。
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "0005_trace_enforcement"
down_revision: Union[str, None] = "0004_api_key_governance"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "audit_logs",
        sa.Column("trace_id", sa.String(64), server_default="", nullable=False),
    )
    op.add_column(
        "audit_logs",
        sa.Column("enforcement_status", sa.String(24), server_default="unknown", nullable=False),
    )
    op.create_index("ix_audit_logs_trace_id", "audit_logs", ["trace_id"])
    op.create_index("ix_audit_logs_enforcement_status", "audit_logs", ["enforcement_status"])

    op.add_column(
        "approval_records",
        sa.Column("trace_id", sa.String(64), server_default="", nullable=True),
    )
    op.create_index("ix_approval_records_trace_id", "approval_records", ["trace_id"])

    op.add_column(
        "conversation_records",
        sa.Column("trace_id", sa.String(64), server_default="", nullable=True),
    )
    op.create_index("ix_conversation_records_trace_id", "conversation_records", ["trace_id"])


def downgrade() -> None:
    op.drop_index("ix_conversation_records_trace_id", table_name="conversation_records")
    op.drop_column("conversation_records", "trace_id")
    op.drop_index("ix_approval_records_trace_id", table_name="approval_records")
    op.drop_column("approval_records", "trace_id")
    op.drop_index("ix_audit_logs_enforcement_status", table_name="audit_logs")
    op.drop_index("ix_audit_logs_trace_id", table_name="audit_logs")
    op.drop_column("audit_logs", "enforcement_status")
    op.drop_column("audit_logs", "trace_id")

"""audit event source

Revision ID: 0003_audit_source
Revises: 0002_approval_scope
Create Date: 2026-12-11

为 audit_logs 增加 source 字段，用于区分生产网关、手动扫描、Agent/RAG 靶场和评测数据，
避免测试流量污染生产安全指标。
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "0003_audit_source"
down_revision: Union[str, None] = "0002_approval_scope"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "audit_logs",
        sa.Column(
            "source",
            sa.String(32),
            server_default="unknown",
            nullable=False,
        ),
    )
    op.create_index(
        "ix_audit_logs_source_created",
        "audit_logs",
        ["source", "created_at"],
    )


def downgrade() -> None:
    op.drop_index("ix_audit_logs_source_created", table_name="audit_logs")
    op.drop_column("audit_logs", "source")

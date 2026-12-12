"""api key governance fields

Revision ID: 0004_api_key_governance
Revises: 0003_audit_source
Create Date: 2026-12-11

为 api_keys 增加环境、作用域和过期时间，支持按应用治理网关/扫描访问。
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "0004_api_key_governance"
down_revision: Union[str, None] = "0003_audit_source"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "api_keys",
        sa.Column("environment", sa.String(16), server_default="prod", nullable=False),
    )
    op.add_column(
        "api_keys",
        sa.Column("scopes", sa.String(256), server_default="gateway,scan", nullable=False),
    )
    op.add_column(
        "api_keys",
        sa.Column("expires_at", sa.DateTime(), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("api_keys", "expires_at")
    op.drop_column("api_keys", "scopes")
    op.drop_column("api_keys", "environment")

"""initial schema — 基于 database/models.py 的完整表结构

Revision ID: 0001_initial
Revises:
Create Date: 2026-07-24

此迁移包含项目所有表的完整创建语句，支持从空数据库全新部署。
已通过 init_db() 创建表的实例可运行 `alembic stamp head` 标记为已迁移。
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "0001_initial"
down_revision: Union[str, None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # ── audit_logs ───────────────────────────────────────────
    op.create_table(
        "audit_logs",
        sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
        sa.Column("prompt", sa.Text, nullable=False),
        sa.Column("user_id", sa.String(128), server_default="anonymous", nullable=True, index=True),
        sa.Column("client_ip", sa.String(64), server_default="", nullable=True, index=True),
        sa.Column("session_id", sa.String(128), server_default="", nullable=True, index=True),
        sa.Column("rule_risk", sa.Float, server_default="0.0", nullable=True),
        sa.Column("llm_risk", sa.Float, server_default="0.0", nullable=True),
        sa.Column("final_risk", sa.Float, server_default="0.0", nullable=True, index=True),
        sa.Column("action", sa.String(32), server_default="ALLOW", nullable=True, index=True),
        sa.Column("reason", sa.Text, server_default="", nullable=True),
        sa.Column("matched_rules", sa.Text, server_default="", nullable=True),
        sa.Column("detections_json", sa.Text, server_default="[]", nullable=True),
        sa.Column("judge_json", sa.Text, server_default="{}", nullable=True),
        sa.Column("latency_ms", sa.Float, server_default="0.0", nullable=True),
        sa.Column("created_at", sa.DateTime, nullable=True, index=True),
        sa.Column("audit_status", sa.String(16), nullable=True, index=True),
        # auditor_id 外键引用 users.id，ON DELETE SET NULL 保留审计记录
        sa.Column("auditor_id", sa.Integer, sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("auditor_note", sa.Text, nullable=True),
        sa.Column("audited_at", sa.DateTime, nullable=True),
    )
    op.create_index("ix_audit_logs_user_created", "audit_logs", ["user_id", "created_at"])
    op.create_index("ix_audit_logs_status_created", "audit_logs", ["audit_status", "created_at"])

    # ── evaluation_runs ──────────────────────────────────────
    op.create_table(
        "evaluation_runs",
        sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
        sa.Column("total_samples", sa.Integer, server_default="0", nullable=True),
        sa.Column("true_positives", sa.Integer, server_default="0", nullable=True),
        sa.Column("false_positives", sa.Integer, server_default="0", nullable=True),
        sa.Column("true_negatives", sa.Integer, server_default="0", nullable=True),
        sa.Column("false_negatives", sa.Integer, server_default="0", nullable=True),
        sa.Column("precision", sa.Float, server_default="0.0", nullable=True),
        sa.Column("recall", sa.Float, server_default="0.0", nullable=True),
        sa.Column("f1_score", sa.Float, server_default="0.0", nullable=True),
        sa.Column("details_json", sa.Text, server_default="[]", nullable=True),
        sa.Column("created_at", sa.DateTime, nullable=True, index=True),
    )

    # ── approval_records ─────────────────────────────────────
    op.create_table(
        "approval_records",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("thread_id", sa.String(128), server_default="default", nullable=True, index=True),
        sa.Column("user_input", sa.Text, server_default="", nullable=True),
        sa.Column("risk_score", sa.Float, server_default="0.0", nullable=True),
        sa.Column("reason", sa.Text, server_default="", nullable=True),
        sa.Column("status", sa.String(16), server_default="pending", nullable=True, index=True),
        sa.Column("reviewer_note", sa.Text, server_default="", nullable=True),
        sa.Column("created_at", sa.DateTime, nullable=True),
        sa.Column("updated_at", sa.DateTime, nullable=True),
    )
    op.create_index("ix_approval_status_created", "approval_records", ["status", "created_at"])

    # ── conversation_records ─────────────────────────────────
    op.create_table(
        "conversation_records",
        sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
        sa.Column("thread_id", sa.String(128), server_default="default", nullable=True, index=True),
        sa.Column("role", sa.String(32), server_default="user", nullable=True),
        sa.Column("content", sa.Text, server_default="", nullable=True),
        sa.Column("metadata_json", sa.Text, server_default="{}", nullable=True),
        sa.Column("risk_score", sa.Float, server_default="0.0", nullable=True),
        sa.Column("action", sa.String(32), server_default="ALLOW", nullable=True),
        sa.Column("detections_json", sa.Text, server_default="[]", nullable=True),
        sa.Column("created_at", sa.DateTime, nullable=True, index=True),
    )
    op.create_index("ix_conversation_thread_created", "conversation_records", ["thread_id", "created_at"])

    # ── agent_sessions ───────────────────────────────────────
    op.create_table(
        "agent_sessions",
        sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
        # user_id 外键引用 users.id，ON DELETE CASCADE 级联清理用户会话
        sa.Column("user_id", sa.Integer, sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True),
        sa.Column("thread_id", sa.String(128), nullable=False, unique=True, index=True),
        sa.Column("title", sa.String(256), server_default="新对话", nullable=True),
        sa.Column("created_at", sa.DateTime, nullable=True),
        sa.Column("updated_at", sa.DateTime, nullable=True),
    )
    op.create_index("ix_agent_sessions_user_updated", "agent_sessions", ["user_id", "updated_at"])

    # ── users ────────────────────────────────────────────────
    op.create_table(
        "users",
        sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
        sa.Column("username", sa.String(64), unique=True, nullable=False, index=True),
        sa.Column("password_hash", sa.String(255), nullable=False),
        sa.Column("role", sa.String(16), server_default="user", nullable=False),
        sa.Column("display_name", sa.String(64), server_default="", nullable=True),
        sa.Column("created_at", sa.DateTime, nullable=True),
        sa.Column("last_login_at", sa.DateTime, nullable=True),
        sa.Column("last_login_ip", sa.String(64), server_default="", nullable=True),
        sa.Column("must_change_password", sa.Integer, server_default="0", nullable=False),
        sa.Column("failed_login_attempts", sa.Integer, server_default="0", nullable=False),
        sa.Column("locked_until", sa.DateTime, nullable=True),
        sa.Column("password_changed_at", sa.DateTime, nullable=True),
        sa.Column("token_version", sa.Integer, server_default="0", nullable=False),
    )

    # ── password_histories ───────────────────────────────────
    op.create_table(
        "password_histories",
        sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
        # ondelete=CASCADE：删除用户时级联清理密码历史，与 models.py 一致
        sa.Column("user_id", sa.Integer, sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True),
        sa.Column("password_hash", sa.String(255), nullable=False),
        sa.Column("created_at", sa.DateTime, nullable=True),
    )
    op.create_index("ix_password_histories_user_created", "password_histories", ["user_id", "created_at"])

    # ── llm_configs ──────────────────────────────────────────
    op.create_table(
        "llm_configs",
        sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
        sa.Column("provider", sa.String(64), nullable=False, index=True),
        sa.Column("api_key", sa.Text, server_default="", nullable=True),
        sa.Column("api_base_url", sa.Text, nullable=False),
        sa.Column("model_name", sa.String(256), nullable=False),
        sa.Column("enabled", sa.Integer, server_default="1", nullable=False),
        sa.Column("remark", sa.String(256), server_default="", nullable=True),
        sa.Column("created_at", sa.DateTime, nullable=True),
        sa.Column("updated_at", sa.DateTime, nullable=True),
    )
    op.create_index("ix_llm_configs_provider_enabled", "llm_configs", ["provider", "enabled"])
    # provider 单列索引由 sa.Column("provider", ..., index=True) 自动创建，
    # 不能再显式 create_index，否则 SQLite/PostgreSQL 都会报 index already exists。

    # ── api_keys ─────────────────────────────────────────────
    op.create_table(
        "api_keys",
        sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
        sa.Column("key_hash", sa.String(64), nullable=False, unique=True, index=True),
        sa.Column("key_id", sa.String(8), nullable=False, index=True),
        sa.Column("role", sa.String(16), server_default="user", nullable=False),
        sa.Column("label", sa.String(128), server_default="", nullable=False),
        sa.Column("created_at", sa.DateTime, nullable=True, index=True),
        sa.Column("last_used_at", sa.DateTime, nullable=True),
        sa.Column("revoked", sa.Integer, server_default="0", nullable=False, index=True),
    )
    op.create_index("ix_api_keys_key_id_revoked", "api_keys", ["key_id", "revoked"])

    # ── system_settings ─────────────────────────────────────
    # 运行时可变配置（webhook/密码策略/选中模型等），DB 优先于环境变量。
    # 此前由 init_db() 的 create_all 补建，补到迁移脚本中保证 alembic upgrade head
    # 能一次建齐全部 10 张表，避免迁移版本与实际 schema 漂移。
    op.create_table(
        "system_settings",
        sa.Column("key", sa.String(128), primary_key=True),
        sa.Column("value", sa.Text, server_default="", nullable=True),
        sa.Column("updated_at", sa.DateTime, nullable=True),
    )


def downgrade() -> None:
    # 删除顺序遵循外键依赖：子表（引用 users）先于父表（users）删除
    op.drop_table("system_settings")
    op.drop_table("api_keys")
    op.drop_table("llm_configs")
    op.drop_table("evaluation_runs")
    op.drop_table("approval_records")
    op.drop_table("conversation_records")
    op.drop_table("audit_logs")        # FK auditor_id → users.id
    op.drop_table("agent_sessions")    # FK user_id → users.id
    op.drop_table("password_histories")  # FK user_id → users.id
    op.drop_table("users")

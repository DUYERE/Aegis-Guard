"""Alembic 迁移环境配置。

从项目 Config 读取数据库连接，使用 database.models.Base 的 metadata 作为自动生成基础。
"""
from __future__ import annotations

import sys
from logging.config import fileConfig
from pathlib import Path

from alembic import context
from sqlalchemy import engine_from_config, pool

# 确保项目根目录在 sys.path（从 alembic/ 子目录运行时需要）
_PROJECT_ROOT = Path(__file__).parent.parent.resolve()
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

# 导入项目的 Config 和 Base
from config import Config  # noqa: E402
from database.models import Base  # noqa: E402

# 导入所有模型类，确保 Base.metadata 包含全部表定义
# 不显式导入的话 Alembic 无法感知未加载的模型
from database.models import (  # noqa: E402, F401
    AgentSession,
    ApiKey,
    ApprovalRecord,
    AuditLog,
    ConversationRecord,
    EvaluationRun,
    LLMConfig,
    PasswordHistory,
    User,
)

# Alembic 配置对象
config = context.config

# 从 Config.DATABASE_URL 设置数据库连接（覆盖 alembic.ini 中的空值）
config.set_main_option("sqlalchemy.url", Config.DATABASE_URL)

# 日志配置
if config.config_file_name is not None:
    fileConfig(config.config_file_name)

# 项目所有表的 metadata（自动生成迁移的基础）
target_metadata = Base.metadata


def run_migrations_offline() -> None:
    """离线模式：生成 SQL 脚本而不连接数据库。

    用法：alembic upgrade head --sql
    """
    url = config.get_main_option("sqlalchemy.url")
    context.configure(
        url=url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        compare_type=True,  # 比较列类型变更
        compare_server_default=True,  # 比较默认值变更
    )

    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    """在线模式：直接连接数据库执行迁移。"""
    connectable = engine_from_config(
        config.get_section(config.config_ini_section, {}),
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )

    with connectable.connect() as connection:
        context.configure(
            connection=connection,
            target_metadata=target_metadata,
            compare_type=True,
            compare_server_default=True,
        )

        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()

"""容器启动前的数据库引导。

Docker 原先直接 `alembic upgrade head`。如果 data/platform.db 是旧版本通过
`init_db()`（create_all）创建的，库里没有 alembic_version，但 users 等表已存在，
Alembic 会以 "table users already exists" 失败，容器无法启动。

策略：
- 无库 / 空库 / 已有 alembic_version：正常 upgrade head；
- 有业务表但没有 alembic_version：视为 init_db 创建的同构库，先 stamp head，
  再由应用启动时的 init_db() 做幂等补列（包括 0002 的 approval scope 字段）。
"""
from __future__ import annotations

import os
import sqlite3
import sys
from pathlib import Path

from alembic import command
from alembic.config import Config as AlembicConfig

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from config import Config  # noqa: E402


def _sqlite_path(url: str) -> str | None:
    if not url.startswith("sqlite:"):
        return None
    # sqlite:///./data/platform.db -> ./data/platform.db
    # sqlite:////app/data/platform.db -> /app/data/platform.db
    raw = url.split("sqlite:///", 1)[-1]
    if raw in ("", ":memory:"):
        return None
    return raw


def _tables(path: str) -> set[str]:
    if not os.path.exists(path):
        return set()
    conn = sqlite3.connect(path)
    try:
        return {row[0] for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        )}
    finally:
        conn.close()


def _alembic_config() -> AlembicConfig:
    cfg = AlembicConfig()
    cfg.set_main_option("script_location", str(PROJECT_ROOT / "alembic"))
    cfg.set_main_option("sqlalchemy.url", Config.DATABASE_URL)
    return cfg


def main() -> None:
    cfg = _alembic_config()
    db_path = _sqlite_path(Config.DATABASE_URL)
    if db_path:
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    tables = _tables(db_path) if db_path else set()

    if db_path and "alembic_version" not in tables and "users" in tables:
        # 旧 init_db 创建的库：schema 已存在，只缺版本标记。
        command.stamp(cfg, "head")
        print("[bootstrap] detected init_db-created SQLite schema; stamped alembic head")
    else:
        command.upgrade(cfg, "head")
        print("[bootstrap] alembic upgrade head done")


if __name__ == "__main__":
    main()

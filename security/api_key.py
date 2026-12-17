"""API Key 认证模块：API Key 的生成、校验、撤销与管理。

存储迁移：已从 data/api_keys.txt（明文文件）迁移到数据库 api_keys 表，
由 database/models.py 的 _migrate_api_keys_from_file() 一次性完成历史数据导入。
现在所有 CRUD 操作均通过 SQLAlchemy Session 完成，支持并发安全。

注意：本模块仅提供 API Key 的存储与校验原语，不提供 FastAPI 依赖注入。
所有路由认证统一使用 security/user_auth.py 的 require_login / require_user_admin（JWT）。
"""

import secrets
import hashlib
import logging
from datetime import datetime, timezone
from typing import Optional

from sqlalchemy.orm import Session
from sqlalchemy import select, update

from database.models import ApiKey

logger = logging.getLogger("ai-security")

API_KEY_SCOPES = {"gateway", "scan"}


def _normalize_scopes(scopes) -> str:
    """把 scopes 规范为逗号分隔字符串；未知作用域直接拒绝。"""
    if isinstance(scopes, (list, tuple, set)):
        values = [str(s).strip().lower() for s in scopes]
    else:
        values = [s.strip().lower() for s in str(scopes or "").split(",")]
    values = [s for s in values if s]
    unknown = [s for s in values if s not in API_KEY_SCOPES]
    if unknown:
        raise ValueError(f"未知 API Key 作用域: {', '.join(unknown)}")
    return ",".join(dict.fromkeys(values)) or "gateway,scan"


def _to_timestamp(dt: Optional[datetime]) -> Optional[int]:
    """安全转换 datetime 为 Unix 时间戳。

    SQLite 存读时会丢失时区信息，naive datetime 在 Windows 上调用 .timestamp()
    会抛 OSError。统一补 UTC 时区后再转换。
    """
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return int(dt.timestamp())


def generate_api_key(
    db: Session,
    role: str = "user",
    label: str = "",
    environment: str = "prod",
    scopes: str = "gateway,scan",
    expires_at: Optional[datetime] = None,
    rate_limit_per_min: int = 0,
    monthly_token_quota: int = 0,
) -> tuple:
    """生成新的 API Key 并写入数据库。

    label 唯一性：非空 label 不允许重复（空 label 允许多个，作为无标识 key）。
    重复时抛出 ValueError，由调用方（路由层）捕获并返回 400。

    Args:
        db: SQLAlchemy Session（由路由层通过 Depends(get_db) 注入）
        role: admin / user
        label: 用户可读标签
        environment: prod / test / dev，用于区分接入环境
        scopes: 逗号分隔的 gateway / scan
        expires_at: 可选过期时间

    Returns:
        (raw_key, key_id) — raw_key 为明文 key（仅此一次返回），
        key_id 为 8 位短 ID（哈希前 8 位）用于列表定位与撤销。
    """
    label = (label or "").strip()
    scopes = _normalize_scopes(scopes)
    environment = (environment or "prod").strip().lower()
    if environment not in {"prod", "test", "dev"}:
        raise ValueError("environment 必须为 prod / test / dev")
    try:
        rate_limit_per_min = max(0, int(rate_limit_per_min or 0))
        monthly_token_quota = max(0, int(monthly_token_quota or 0))
    except (TypeError, ValueError):
        raise ValueError("rate_limit_per_min 与 monthly_token_quota 必须为非负整数")
    if expires_at is not None:
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=timezone.utc)
        if expires_at <= datetime.now(timezone.utc):
            raise ValueError("过期时间必须晚于当前时间")
    # label 唯一性校验：仅在未撤销的 key 中检查
    if label:
        existing = db.execute(
            select(ApiKey).where(
                ApiKey.label == label,
                ApiKey.revoked == 0,
            )
        ).scalar_one_or_none()
        if existing:
            raise ValueError(f"API Key 标签已存在: {label}")

    raw_key = "ak-" + secrets.token_hex(24)
    key_hash = hashlib.sha256(raw_key.encode()).hexdigest()
    key_id = key_hash[:8]
    db.add(ApiKey(
        key_hash=key_hash,
        key_id=key_id,
        role=role,
        label=label,
        environment=environment,
        scopes=scopes,
        expires_at=expires_at,
        created_at=datetime.now(timezone.utc),
        revoked=0,
        rate_limit_per_min=rate_limit_per_min,
        monthly_token_quota=monthly_token_quota,
        tokens_used=0,
        tokens_period="",
    ))
    db.commit()
    return raw_key, key_id


def revoke_api_key(db: Session, raw_key_or_id: str) -> bool:
    """撤销 API Key（软删除：标记 revoked=1，保留审计记录）。

    支持两种形式：
    - 完整明文 key（ak-xxx）— 通过哈希定位
    - 8 位 key_id — 前缀匹配定位（前端列表撤销用）

    前缀碰撞保护：当多个未撤销 key 的 key_id 相同时，拒绝删除并抛 ValueError，
    要求调用方使用完整明文 key 精确撤销，避免误删其他 key。
    """
    # 优先按完整 key 哈希定位
    if raw_key_or_id.startswith("ak-"):
        key_hash = hashlib.sha256(raw_key_or_id.encode()).hexdigest()
        result = db.execute(
            update(ApiKey)
            .where(ApiKey.key_hash == key_hash, ApiKey.revoked == 0)
            .values(revoked=1)
        )
        db.commit()
        return result.rowcount > 0

    # 退化：按 key_id 前缀匹配
    matched = db.execute(
        select(ApiKey).where(
            ApiKey.key_id == raw_key_or_id,
            ApiKey.revoked == 0,
        )
    ).scalars().all()
    if not matched:
        return False
    if len(matched) > 1:
        raise ValueError(
            f"key_id '{raw_key_or_id}' 匹配到 {len(matched)} 个 key（前缀碰撞），"
            "请使用完整明文 API Key 精确撤销"
        )
    matched[0].revoked = 1
    db.commit()
    return True


def list_api_keys(db: Session) -> list[dict]:
    """列出所有未撤销的 API Key（不返回完整 hash，仅返回 8 位 key_id 用于前端定位）。"""
    rows = db.execute(
        select(ApiKey)
        .where(ApiKey.revoked == 0)
        .order_by(ApiKey.created_at.desc())
    ).scalars().all()
    return [
        {
            "key_id": row.key_id,
            "role": row.role,
            "label": row.label,
            "environment": row.environment or "prod",
            "scopes": row.scopes or "gateway,scan",
            "expires_at": _to_timestamp(row.expires_at),
            "created_at": _to_timestamp(row.created_at) or 0,
            "last_used_at": _to_timestamp(row.last_used_at),
            "rate_limit_per_min": int(row.rate_limit_per_min or 0),
            "monthly_token_quota": int(row.monthly_token_quota or 0),
            "tokens_used": int(row.tokens_used or 0),
            "tokens_period": row.tokens_period or "",
            "key_preview": "ak-••••••••" + row.key_id[:4],
        }
        for row in rows
    ]


def validate_api_key(db: Session, raw_key: str) -> Optional[dict]:
    """验证 API Key，返回 {'role': str, 'label': str, 'key_id': str} 或 None。

    验证通过时更新 last_used_at 时间戳（用于审计与失效分析）。
    """
    if not raw_key or not raw_key.startswith("ak-"):
        return None
    key_hash = hashlib.sha256(raw_key.encode()).hexdigest()
    row = db.execute(
        select(ApiKey).where(
            ApiKey.key_hash == key_hash,
            ApiKey.revoked == 0,
        )
    ).scalar_one_or_none()
    if row is None:
        return None
    if row.expires_at is not None:
        expires = row.expires_at
        if expires.tzinfo is None:
            expires = expires.replace(tzinfo=timezone.utc)
        if expires <= datetime.now(timezone.utc):
            return None
    # 更新最近使用时间：节流为每 60 秒最多写一次，避免每个网关请求都 commit
    # 竞争 SQLite 写锁（best-effort，失败不影响验证）
    now = datetime.now(timezone.utc)
    last_used = row.last_used_at
    if last_used is not None and last_used.tzinfo is None:
        last_used = last_used.replace(tzinfo=timezone.utc)
    if last_used is None or (now - last_used).total_seconds() >= 60:
        try:
            row.last_used_at = now
            db.commit()
        except Exception as e:
            db.rollback()
            logger.warning("Failed to update last_used_at for api key %s: %s", row.key_id, e)
    return {
        "role": row.role,
        "label": row.label,
        "key_id": row.key_id,
        "environment": row.environment or "prod",
        "scopes": [s for s in (row.scopes or "gateway,scan").split(",") if s],
        "expires_at": _to_timestamp(row.expires_at),
        "rate_limit_per_min": int(row.rate_limit_per_min or 0),
        "monthly_token_quota": int(row.monthly_token_quota or 0),
        "tokens_used": int(row.tokens_used or 0),
        "tokens_period": row.tokens_period or "",
    }


def _current_token_period() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m")


def get_api_key_quota_state(db: Session, key_id: str) -> dict:
    """读取 API Key 的限流/配额状态（供网关请求前检查）。"""
    row = db.execute(select(ApiKey).where(ApiKey.key_id == key_id)).scalar_one_or_none()
    if row is None:
        return {"exists": False}
    period = _current_token_period()
    used = int(row.tokens_used or 0) if (row.tokens_period or "") == period else 0
    return {
        "exists": True,
        "revoked": bool(row.revoked),
        "rate_limit_per_min": int(row.rate_limit_per_min or 0),
        "monthly_token_quota": int(row.monthly_token_quota or 0),
        "tokens_used": used,
        "tokens_period": period,
    }


def add_api_key_tokens(db: Session, key_id: str, tokens: int) -> None:
    """累加 API Key 本月 Token 用量（跨月自动重置，失败仅回滚不阻塞响应）。"""
    if not key_id or not tokens or tokens <= 0:
        return
    period = _current_token_period()
    try:
        row = db.execute(select(ApiKey).where(ApiKey.key_id == key_id)).scalar_one_or_none()
        if row is None:
            return
        if (row.tokens_period or "") != period:
            row.tokens_period = period
            row.tokens_used = 0
        row.tokens_used = int(row.tokens_used or 0) + int(tokens)
        db.commit()
    except Exception as e:  # noqa: BLE001 - 用量统计失败不影响调用方
        db.rollback()
        logger.warning("Failed to update token usage for api key %s: %s", key_id, e)

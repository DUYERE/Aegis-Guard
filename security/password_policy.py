"""企业级密码策略模块。

参考 Keycloak / AWS IAM 的密码管理设计，集中实现：
- 密码复杂度校验（长度 / 大小写 / 数字 / 特殊字符，全部可配置）
- 密码强度评估（weak / medium / strong）
- 账户锁定策略（失败次数 / 锁定时长）
- 密码过期策略
- 密码历史检查（禁止重复使用最近 N 次密码）

所有阈值通过环境变量配置，无需改代码即可调整策略。
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Optional

import bcrypt
from sqlalchemy import text
from sqlalchemy.orm import Session

from database.models import PasswordHistory, User
from core.config_store import get_setting


# ── 策略配置（配置中心 / 环境变量可调，UI 修改后重启生效） ──

def _env_int(key: str, default: int) -> int:
    try:
        return int(get_setting(key, env_var=key) or default)
    except (TypeError, ValueError):
        return default


def _env_bool(key: str, default: bool) -> bool:
    return str(get_setting(key, env_var=key) or default).lower() in ("true", "1", "yes")


@dataclass(frozen=True)
class PasswordPolicy:
    """密码策略配置（启动时读取一次，运行期不可变）。"""

    # 复杂度
    min_length: int = field(default_factory=lambda: _env_int("PWD_MIN_LENGTH", 8))
    max_length: int = field(default_factory=lambda: _env_int("PWD_MAX_LENGTH", 128))
    require_uppercase: bool = field(default_factory=lambda: _env_bool("PWD_REQUIRE_UPPERCASE", True))
    require_lowercase: bool = field(default_factory=lambda: _env_bool("PWD_REQUIRE_LOWERCASE", True))
    require_digit: bool = field(default_factory=lambda: _env_bool("PWD_REQUIRE_DIGIT", True))
    require_special: bool = field(default_factory=lambda: _env_bool("PWD_REQUIRE_SPECIAL", True))

    # 账户锁定
    max_failed_attempts: int = field(default_factory=lambda: _env_int("PWD_MAX_FAILED_ATTEMPTS", 5))
    lockout_minutes: int = field(default_factory=lambda: _env_int("PWD_LOCKOUT_MINUTES", 30))

    # 密码历史（禁止重复使用最近 N 次密码，0=不检查）
    history_count: int = field(default_factory=lambda: _env_int("PWD_HISTORY_COUNT", 5))

    # 密码过期（天数，0=不过期）
    expiration_days: int = field(default_factory=lambda: _env_int("PWD_EXPIRATION_DAYS", 90))

    def __post_init__(self) -> None:
        # 合法性校验：防止配置错误导致策略无法满足
        if self.min_length < 4:
            object.__setattr__(self, "min_length", 4)
        if self.max_length < self.min_length:
            object.__setattr__(self, "max_length", self.min_length)
        if self.max_failed_attempts < 1:
            object.__setattr__(self, "max_failed_attempts", 1)
        if self.lockout_minutes < 1:
            object.__setattr__(self, "lockout_minutes", 1)
        if self.history_count < 0:
            object.__setattr__(self, "history_count", 0)
        if self.expiration_days < 0:
            object.__setattr__(self, "expiration_days", 0)


# 单例：启动时读取一次
_policy: Optional[PasswordPolicy] = None


def get_policy() -> PasswordPolicy:
    """获取密码策略单例。"""
    global _policy
    if _policy is None:
        _policy = PasswordPolicy()
    return _policy


# ── 密码复杂度校验 ────────────────────────────────────────────

# 预编译正则，提升批量校验性能
_RE_UPPERCASE = re.compile(r"[A-Z]")
_RE_LOWERCASE = re.compile(r"[a-z]")
_RE_DIGIT = re.compile(r"[0-9]")
_RE_SPECIAL = re.compile(r"[!@#$%^&*()_+\-=\[\]{};:'\",.<>/?\\|`~]")


def validate_password(password: str, username: str = "") -> list[str]:
    """校验密码是否符合策略，返回错误信息列表（空列表=通过）。

    Args:
        password: 明文密码
        username: 用户名（用于检查密码是否包含用户名）

    Returns:
        错误信息列表；空列表表示校验通过
    """
    policy = get_policy()
    errors: list[str] = []

    if not password:
        errors.append("密码不能为空")
        return errors

    if len(password) < policy.min_length:
        errors.append(f"密码长度至少 {policy.min_length} 位")
    if len(password) > policy.max_length:
        errors.append(f"密码长度不能超过 {policy.max_length} 位")
    if policy.require_uppercase and not _RE_UPPERCASE.search(password):
        errors.append("密码必须包含至少一个大写字母")
    if policy.require_lowercase and not _RE_LOWERCASE.search(password):
        errors.append("密码必须包含至少一个小写字母")
    if policy.require_digit and not _RE_DIGIT.search(password):
        errors.append("密码必须包含至少一个数字")
    if policy.require_special and not _RE_SPECIAL.search(password):
        errors.append("密码必须包含至少一个特殊字符")

    # 密码不能包含用户名（防社工攻击）
    if username and len(username) >= 3:
        pwd_lower = password.lower()
        user_lower = username.lower()
        if user_lower in pwd_lower:
            errors.append("密码不能包含用户名")

    return errors


def get_policy_summary() -> dict:
    """返回策略摘要（供前端展示规则提示）。"""
    p = get_policy()
    rules: list[str] = []
    rules.append(f"长度 {p.min_length}-{p.max_length} 位")
    if p.require_uppercase:
        rules.append("至少一个大写字母")
    if p.require_lowercase:
        rules.append("至少一个小写字母")
    if p.require_digit:
        rules.append("至少一个数字")
    if p.require_special:
        rules.append("至少一个特殊字符")
    return {
        "min_length": p.min_length,
        "max_length": p.max_length,
        "require_uppercase": p.require_uppercase,
        "require_lowercase": p.require_lowercase,
        "require_digit": p.require_digit,
        "require_special": p.require_special,
        "max_failed_attempts": p.max_failed_attempts,
        "lockout_minutes": p.lockout_minutes,
        "history_count": p.history_count,
        "expiration_days": p.expiration_days,
        "rules": rules,
    }


# ── 密码强度评估 ──────────────────────────────────────────────

def evaluate_strength(password: str) -> dict:
    """评估密码强度，返回等级与评分。

    Returns:
        {"level": "weak"|"medium"|"strong", "score": 0-100}
    """
    if not password:
        return {"level": "weak", "score": 0}

    score = 0
    # 长度加分
    length = len(password)
    if length >= 8:
        score += 20
    if length >= 12:
        score += 15
    if length >= 16:
        score += 10

    # 字符多样性
    has_upper = bool(_RE_UPPERCASE.search(password))
    has_lower = bool(_RE_LOWERCASE.search(password))
    has_digit = bool(_RE_DIGIT.search(password))
    has_special = bool(_RE_SPECIAL.search(password))
    variety = sum([has_upper, has_lower, has_digit, has_special])
    score += variety * 12

    # 混合奖励：同时包含多种类型
    if variety >= 3:
        score += 10
    if variety == 4:
        score += 5

    # 连续重复字符扣分
    if re.search(r"(.)\1{2,}", password):
        score -= 15

    # 常见弱密码模式扣分
    if re.search(r"^(123|abc|password|qwerty|111|000)", password, re.IGNORECASE):
        score -= 30

    score = max(0, min(100, score))

    if score < 40:
        level = "weak"
    elif score < 70:
        level = "medium"
    else:
        level = "strong"

    return {"level": level, "score": score}


# ── 密码历史检查 ──────────────────────────────────────────────

def is_password_reused(db: Session, user: User, new_password: str) -> bool:
    """检查新密码是否与最近 N 次历史密码重复。

    Args:
        db: 数据库会话
        user: 目标用户
        new_password: 明文新密码

    Returns:
        True=重复（不可使用），False=未重复（可使用）
    """
    policy = get_policy()
    if policy.history_count <= 0:
        return False

    # 查询最近 N 条历史记录（按时间倒序）
    histories = (
        db.query(PasswordHistory)
        .filter(PasswordHistory.user_id == user.id)
        .order_by(PasswordHistory.created_at.desc())
        .limit(policy.history_count)
        .all()
    )
    # 同时检查当前密码
    if user.password_hash:
        try:
            if bcrypt.checkpw(new_password.encode("utf-8"), user.password_hash.encode("utf-8")):
                return True
        except (ValueError, TypeError):
            pass

    for h in histories:
        try:
            if bcrypt.checkpw(new_password.encode("utf-8"), h.password_hash.encode("utf-8")):
                return True
        except (ValueError, TypeError):
            continue

    return False


def record_password_history(db: Session, user: User) -> None:
    """将用户当前密码哈希写入历史记录。

    应在密码变更前调用，保存旧密码到历史。
    """
    policy = get_policy()
    if policy.history_count <= 0:
        return

    if not user.password_hash:
        return

    db.add(PasswordHistory(
        user_id=user.id,
        password_hash=user.password_hash,
    ))
    # 清理超出上限的旧记录，避免历史表无限增长
    if policy.history_count > 0:
        excess = (
            db.query(PasswordHistory)
            .filter(PasswordHistory.user_id == user.id)
            .order_by(PasswordHistory.created_at.desc())
            .offset(policy.history_count)
            .all()
        )
        for old in excess:
            db.delete(old)
    db.flush()


# ── 账户锁定 ──────────────────────────────────────────────────

def is_account_locked(user: User) -> bool:
    """检查账户是否处于锁定状态。"""
    if user.locked_until is None:
        return False
    now = datetime.now(timezone.utc)
    # 数据库存储 naive datetime，需补上 tzinfo 比较
    locked_until = user.locked_until
    if locked_until.tzinfo is None:
        locked_until = locked_until.replace(tzinfo=timezone.utc)
    return locked_until > now


def get_lock_remaining_seconds(user: User) -> int:
    """获取账户锁定剩余秒数（0=未锁定或已过期）。"""
    if user.locked_until is None:
        return 0
    now = datetime.now(timezone.utc)
    locked_until = user.locked_until
    if locked_until.tzinfo is None:
        locked_until = locked_until.replace(tzinfo=timezone.utc)
    delta = locked_until - now
    return max(0, int(delta.total_seconds()))


def register_failed_login(db: Session, user: User) -> None:
    """记录一次登录失败，达到阈值则锁定账户。

    原子实现：直接在 DB 层做 `failed_login_attempts = failed_login_attempts + 1`，
    避免并发请求各自读旧值自增导致锁定阈值永远达不到（TOCTOU 竞态，原 H3 缺陷）。
    """
    policy = get_policy()
    # 原子自增（SQLite / Postgres 均支持该 UPDATE 语法）
    db.execute(
        text("UPDATE users SET failed_login_attempts = failed_login_attempts + 1 WHERE id = :uid"),
        {"uid": user.id},
    )
    db.commit()
    # 重新读取最新计数用于锁定判定
    db.refresh(user)
    if user.failed_login_attempts >= policy.max_failed_attempts:
        lock_until = datetime.now(timezone.utc) + timedelta(minutes=policy.lockout_minutes)
        user.locked_until = lock_until
        # 锁定后重置计数，锁定期满后从 0 重新开始
        user.failed_login_attempts = 0
        db.commit()


def register_successful_login(db: Session, user: User) -> None:
    """登录成功时重置失败计数并清除锁定。"""
    if user.failed_login_attempts != 0 or user.locked_until is not None:
        user.failed_login_attempts = 0
        user.locked_until = None
        db.commit()


def is_password_expired(user: User) -> bool:
    """检查密码是否已过期（需要强制修改）。"""
    policy = get_policy()
    if policy.expiration_days <= 0:
        return False
    if user.password_changed_at is None:
        # 老用户无记录，视为需修改
        return True
    now = datetime.now(timezone.utc)
    changed_at = user.password_changed_at
    if changed_at.tzinfo is None:
        changed_at = changed_at.replace(tzinfo=timezone.utc)
    return (now - changed_at) > timedelta(days=policy.expiration_days)


def admin_unlock_user(db: Session, user: User) -> None:
    """管理员手动解锁账户。"""
    user.failed_login_attempts = 0
    user.locked_until = None
    db.commit()

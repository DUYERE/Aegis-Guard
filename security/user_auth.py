"""用户登录认证模块：bcrypt 密码哈希 + JWT Token。

设计要点：
- 密码使用 bcrypt 加盐哈希（cost=12）
- Token 使用 PyJWT，HS256 算法，默认 12 小时过期
- 首次启动若 admin 用户不存在，自动初始化管理员（口令通过环境变量 DEFAULT_ADMIN_PASSWORD
  配置或随机生成，首次登录后强制修改），不使用任何写死的可猜测默认口令
- 与现有 security/auth.py（API Key）共存，互不干扰
"""

import os
import logging
import threading
from datetime import datetime, timedelta, timezone
from typing import Optional

import bcrypt
import jwt
from fastapi import HTTPException, Request, Depends
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from sqlalchemy.orm import Session

from database.models import SessionLocal, User, init_db, get_db
from core.config_store import get_setting
from security.password_policy import (
    is_password_reused,
    record_password_history,
    validate_password,
)

logger = logging.getLogger("ai-security")


# ── 配置 ──────────────────────────────────────────────────────

# JWT 密钥：优先环境变量；若使用代码内默认值则首次使用时随机生成并写回 .env，
# 避免硬编码泄漏导致 JWT 可被离线伪造。
# 注意：生成与持久化延迟到首次调用 _get_jwt_secret() 时执行（懒加载），
# 消除模块导入副作用和多进程并发启动时的文件写竞争。
_DEFAULT_JWT_SECRET_HINT = "ai-security-platform-default-jwt-secret-2026"
_jwt_secret_cache: str | None = None
_jwt_secret_lock = threading.Lock()


def _get_jwt_secret() -> str:
    """懒加载 JWT 密钥：首次调用时从环境变量读取或生成随机密钥并持久化到 .env。

    线程安全：用锁保证仅生成一次，避免并发重复写文件。
    生成后会同时回填 os.environ，使同一进程内的后续读取（含其他 worker 通过
    共享 .env 启动时）保持一致，缓解多 worker 各自生成不同密钥导致跨 worker 令牌失效。
    """
    global _jwt_secret_cache
    if _jwt_secret_cache is not None:
        return _jwt_secret_cache
    with _jwt_secret_lock:
        if _jwt_secret_cache is not None:
            return _jwt_secret_cache
        env_value = os.getenv("JWT_SECRET", "")
        if env_value and env_value != _DEFAULT_JWT_SECRET_HINT:
            _jwt_secret_cache = env_value
        else:
            _jwt_secret_cache = _generate_and_persist_jwt_secret()
        return _jwt_secret_cache


def _generate_and_persist_jwt_secret() -> str:
    """生成随机 64 字节密钥并尝试写回 .env（失败则仅内存保留）。

    M-4 修复：使用锁文件 + 原子写入消除多进程并发启动时的 .env 写竞争：
    1. 读取阶段加共享感知（锁文件存在则等待重试，最多 30 秒）
    2. 写入阶段使用临时文件 + os.replace() 保证原子性
    """
    import secrets as _secrets
    import time as _time
    from pathlib import Path
    import tempfile
    new_secret = _secrets.token_hex(32)
    # 回填 os.environ：保证本进程及经由同一 .env 启动的其他 worker 使用同一密钥，
    # 避免多 worker 部署下各进程独立生成密钥导致跨 worker 令牌 401。
    os.environ["JWT_SECRET"] = new_secret
    _env_path = Path(__file__).parent.parent / ".env"
    _lock_path = _env_path.with_suffix(".env.lock")
    try:
        # 获取锁：自旋等待最多 30 秒，避免并发写损坏
        _deadline = _time.monotonic() + 30
        _acquired = False
        while _time.monotonic() < _deadline:
            try:
                _lock_fd = os.open(str(_lock_path), os.O_CREAT | os.O_EXCL | os.O_RDWR)
                _acquired = True
                break
            except FileExistsError:
                _time.sleep(0.05 + _secrets.randbelow(50) / 1000)  # 50-100ms 随机退避
        if not _acquired:
            logger.warning("JWT_SECRET persist: lock timeout after 30s, keeping in-memory only")
            return new_secret

        try:
            _env_lines = []
            _found = False
            if _env_path.exists():
                for _line in _env_path.read_text(encoding="utf-8").splitlines():
                    if _line.startswith("JWT_SECRET="):
                        _env_lines.append(f"JWT_SECRET={new_secret}")
                        _found = True
                    else:
                        _env_lines.append(_line)
            if not _found:
                _env_lines.append(f"JWT_SECRET={new_secret}")
            _content = "\n".join(_env_lines) + "\n"
            # 原子写入：先写临时文件再 os.replace（POSIX rename 是原子的）
            _tmp_fd, _tmp_path = tempfile.mkstemp(
                suffix=".env", prefix="tmp_", dir=str(_env_path.parent)
            )
            try:
                os.write(_tmp_fd, _content.encode("utf-8"))
            finally:
                os.close(_tmp_fd)
            os.replace(_tmp_path, str(_env_path))
            logger.warning("JWT_SECRET was using default hardcoded value — generated new random secret and persisted to .env")
        finally:
            os.close(_lock_fd)
            try:
                os.unlink(str(_lock_path))
            except OSError:
                pass
    except Exception as _exc:
        logger.warning("JWT_SECRET generated in-memory only (failed to persist to .env: %s)", _exc)
    return new_secret

JWT_ALGORITHM = "HS256"
# 兼容旧引用（仅作为默认值展示）；实际签发/展示时用 get_jwt_ttl_hours() 运行时读取配置，
# 避免在模块导入时固化 JWT_TTL_HOURS，导致后台修改配置后不生效。
JWT_TTL_HOURS = 12


def get_jwt_ttl_hours() -> int:
    """运行时读取 JWT 有效期（小时），非法值回退 12。"""
    try:
        raw = str(get_setting("JWT_TTL_HOURS", env_var="JWT_TTL_HOURS") or "").strip()
        hours = int(raw) if raw else 12
        return hours if hours > 0 else 12
    except (TypeError, ValueError):
        return 12

# 初始管理员账户（仅 admin 用户不存在时创建，密码修改后重启不会重置）
# 安全修复（C2）：不再使用任何写死的、可猜测的默认口令。
# 仅当显式通过环境变量 DEFAULT_ADMIN_PASSWORD 提供时才使用；否则运行时生成随机合规口令
# 并打印到 stdout 一次（M-3 修复：不再写入 logger/日志文件，仅通过容器 logs 可见）。
DEFAULT_ADMIN_USERNAME = os.getenv("DEFAULT_ADMIN_USERNAME", "admin")
# 已知历史模板/示例口令：即使使用者从旧版 .env 带过来，也绝不用于初始化。
_KNOWN_INSECURE_DEFAULT_PASSWORDS = {
    "ChangeMe@StrongPwd123",
    "Admin@123",
    "admin123",
    "password",
}
_env_admin_password = os.getenv("DEFAULT_ADMIN_PASSWORD")
# 不在模块导入时生成/打印口令：导入 user_auth 的脚本、健康检查或多 worker
# 进程都会执行到这里，打印出的口令既不是实际初始化的口令，也会污染日志。
# 留空时由 ensure_default_admin() 在真正创建首个 admin 时生成一次。
DEFAULT_ADMIN_PASSWORD = _env_admin_password or ""


# ── 密码哈希 ──────────────────────────────────────────────────

def hash_password(plain: str) -> str:
    """bcrypt 哈希密码，返回 utf-8 字符串。"""
    salt = bcrypt.gensalt(rounds=12)
    return bcrypt.hashpw(plain.encode("utf-8"), salt).decode("utf-8")


def verify_password(plain: str, hashed: str) -> bool:
    """验证密码是否匹配哈希。"""
    try:
        return bcrypt.checkpw(plain.encode("utf-8"), hashed.encode("utf-8"))
    except (ValueError, TypeError):
        return False


# ── JWT Token ─────────────────────────────────────────────────

def create_token(user: User) -> str:
    """为用户生成 JWT Token。

    载荷包含：
    - jti：唯一令牌 ID，用于登出时精确吊销（单进程内存吊销表）
    - tv（token_version）：用户级版本号，改密/管理员重置时自增，使所有旧令牌失效
    """
    import uuid
    now = datetime.now(timezone.utc)
    payload = {
        "sub": str(user.id),
        "username": user.username,
        "role": user.role,
        "jti": uuid.uuid4().hex,
        "tv": getattr(user, "token_version", 0) or 0,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(hours=get_jwt_ttl_hours())).timestamp()),
    }
    return jwt.encode(payload, _get_jwt_secret(), algorithm=JWT_ALGORITHM)


def decode_token(token: str) -> Optional[dict]:
    """解码并验证 JWT Token，失败返回 None。"""
    try:
        return jwt.decode(token, _get_jwt_secret(), algorithms=[JWT_ALGORITHM])
    except jwt.ExpiredSignatureError:
        logger.warning("JWT token expired")
        return None
    except jwt.InvalidTokenError as exc:
        logger.warning("Invalid JWT token: %s", exc)
        return None


# ── 登出吊销（单进程内存表，jti 维度）────────────────────────────
# 说明：JWT 无状态，登出吊销需服务端记录。此处用进程内集合做轻量吊销，
# 单 worker 部署完全有效；多 worker 部署需替换为共享存储（如 Redis）方能全局生效。
_revoked_jtis: set[str] = set()
# jti -> token 过期时间戳（epoch 秒）；用于清理过期条目，避免吊销集合只增不减
_revoked_exp: dict[str, float] = {}
_revoked_lock = threading.Lock()
_REVOKED_MAX_ENTRIES = 50000


def _prune_revoked_locked(now: Optional[float] = None) -> None:
    """清理已过期/超量的吊销条目（调用方须持有 _revoked_lock）。"""
    now = datetime.now(timezone.utc).timestamp() if now is None else now
    expired = [j for j, exp in _revoked_exp.items() if exp <= now]
    for j in expired:
        _revoked_exp.pop(j, None)
        _revoked_jtis.discard(j)
    if len(_revoked_jtis) > _REVOKED_MAX_ENTRIES:
        # 超量时淘汰最早过期的一批（保留较长时间内的吊销记录）
        ordered = sorted(_revoked_exp.items(), key=lambda kv: kv[1])
        for j, _exp in ordered[: len(_revoked_jtis) - _REVOKED_MAX_ENTRIES]:
            _revoked_exp.pop(j, None)
            _revoked_jtis.discard(j)


def revoke_token(token: str) -> None:
    """将令牌的 jti 加入吊销集合（登出时调用），并记录过期时间用于自动清理。"""
    payload = decode_token(token)
    if payload and payload.get("jti"):
        jti = payload["jti"]
        try:
            exp = float(payload.get("exp") or 0)
        except (TypeError, ValueError):
            exp = 0.0
        if exp <= 0:
            exp = datetime.now(timezone.utc).timestamp() + get_jwt_ttl_hours() * 3600
        with _revoked_lock:
            _revoked_jtis.add(jti)
            _revoked_exp[jti] = exp
            _prune_revoked_locked()


# ── 用户操作 ──────────────────────────────────────────────────

def get_user_by_username(db: Session, username: str) -> Optional[User]:
    return db.query(User).filter(User.username == username).first()


def get_user_by_id(db: Session, user_id: int) -> Optional[User]:
    return db.query(User).filter(User.id == user_id).first()


def list_users(db: Session) -> list[User]:
    return db.query(User).order_by(User.created_at.asc()).all()


def create_user(
    db: Session,
    username: str,
    password: str,
    role: str = "user",
    display_name: str = "",
) -> User:
    """创建用户。用户名重复或密码不合规抛出 ValueError。"""
    if get_user_by_username(db, username):
        raise ValueError(f"用户名已存在: {username}")
    if role not in ("admin", "user"):
        raise ValueError(f"非法角色: {role}")
    # 企业级密码策略校验
    errors = validate_password(password, username=username)
    if errors:
        raise ValueError("；".join(errors))
    user = User(
        username=username,
        password_hash=hash_password(password),
        role=role,
        display_name=display_name or username,
        password_changed_at=datetime.now(timezone.utc),
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    logger.info("User created: %s (role=%s)", username, role)
    return user


def update_password(db: Session, user: User, new_password: str) -> None:
    """更新用户密码：校验策略 + 检查历史 + 记录历史 + 清除强制标志。

    Raises:
        ValueError: 密码不符合策略或与历史密码重复
    """
    # 1. 复杂度校验
    errors = validate_password(new_password, username=user.username)
    if errors:
        raise ValueError("；".join(errors))
    # 2. 密码历史检查（禁止重复使用最近 N 次密码）
    if is_password_reused(db, user, new_password):
        from security.password_policy import get_policy
        raise ValueError(f"新密码不能与最近 {get_policy().history_count} 次使用过的密码相同")
    # 3. 记录旧密码到历史
    record_password_history(db, user)
    # 4. 更新密码
    user.password_hash = hash_password(new_password)
    user.must_change_password = 0
    user.password_changed_at = datetime.now(timezone.utc)
    # 改密后使所有已签发令牌失效（token_version 自增，旧令牌 tv 不匹配 → 401）
    user.token_version = (getattr(user, "token_version", 0) or 0) + 1
    db.commit()
    logger.info("Password updated for user: %s (token_version bumped)", user.username)


def delete_user(db: Session, user: User) -> None:
    """删除用户，并清理其关联子表（密码历史 / 会话），避免外键孤儿。

    即便底层 SQLite 外键因历史 DDL 未带 ON DELETE CASCADE 而只靠 PRAGMA 强制，
    显式子表清理也能避免 IntegrityError 并消除孤儿记录；新建库则级联自动生效。
    """
    from database.models import PasswordHistory, AgentSession
    db.query(PasswordHistory).filter(PasswordHistory.user_id == user.id).delete(
        synchronize_session=False
    )
    db.query(AgentSession).filter(AgentSession.user_id == user.id).delete(
        synchronize_session=False
    )
    db.delete(user)
    db.commit()
    logger.info("User deleted: %s", user.username)


def record_login(db: Session, user: User, client_ip: str = "") -> None:
    """记录登录时间与 IP。"""
    user.last_login_at = datetime.now(timezone.utc)
    user.last_login_ip = client_ip or ""
    db.commit()


def authenticate(db: Session, username: str, password: str) -> Optional[User]:
    """验证用户名+密码，返回 User 或 None。"""
    user = get_user_by_username(db, username)
    if user is None:
        return None
    if not verify_password(password, user.password_hash):
        return None
    return user


# ── 初始化默认管理员 ──────────────────────────────────────────

def ensure_default_admin() -> None:
    """首次启动时创建默认管理员。

    仅当 admin 用户不存在时才创建，密码修改后重启不会重置。
    创建时标记 must_change_password=1，首次登录后强制修改密码。

    若 DEFAULT_ADMIN_PASSWORD 不符合密码策略，或仍是历史模板里的已知口令，
    自动生成随机合规临时密码并输出到 stdout，确保初始化不会以弱口令完成。
    """
    init_db()
    db = SessionLocal()
    try:
        existing = get_user_by_username(db, DEFAULT_ADMIN_USERNAME)
        if existing is not None:
            logger.info("Admin user '%s' already exists, skip initialization.", DEFAULT_ADMIN_USERNAME)
            return
        # 校验默认密码是否符合策略，不合规则回退到随机合规密码
        admin_password = DEFAULT_ADMIN_PASSWORD
        policy_errors = validate_password(admin_password, username=DEFAULT_ADMIN_USERNAME)
        if admin_password in _KNOWN_INSECURE_DEFAULT_PASSWORDS:
            policy_errors = list(policy_errors) + ["使用已知历史默认口令"]
        if policy_errors:
            # 用户提供的 DEFAULT_ADMIN_PASSWORD 不符合策略：
            # 不再回退到众所周知的固定口令，而是生成随机合规密码并记录，
            # 避免弱口令/固定口令进入生产或 Docker 环境。
            # M-3 修复：随机口令仅通过 stdout 输出，不记入日志文件。
            import secrets as _s, string as _str
            _alphabet = _str.ascii_letters + _str.digits + "!@#$%"
            admin_password = "A" + "".join(_s.choice(_alphabet) for _ in range(11)) + "@1"
            logger.info(
                "DEFAULT_ADMIN_PASSWORD does not meet policy (%s); "
                "generated a random compliant password for initialization (displayed on stdout only). "
                "First login will require password change.",
                "；".join(policy_errors),
            )
            _msg = (
                "\n"
                "╔══════════════════════════════════════════════════════════════╗\n"
                "║  DEFAULT_ADMIN_PASSWORD 不符合密码策略，已生成随机口令       ║\n"
                "║  请立即复制保存（首次登录后将要求修改）：                    ║\n"
                f"║  {admin_password:<56s}║\n"
                "╚══════════════════════════════════════════════════════════════╝\n"
            )
            print(_msg, flush=True)
        user = create_user(
            db,
            username=DEFAULT_ADMIN_USERNAME,
            password=admin_password,
            role="admin",
            display_name="Administrator",
        )
        user.must_change_password = 1
        db.commit()
        logger.warning(
            "Initialized default admin: %s — first login will require password change",
            DEFAULT_ADMIN_USERNAME,
        )
    finally:
        db.close()


# ── FastAPI 依赖注入 ──────────────────────────────────────────

_user_security = HTTPBearer(auto_error=False)


async def get_current_user(
    request: Request,
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(_user_security),
) -> Optional[User]:
    """从 Bearer Token 解析当前用户。失败返回 None。

    失效检查（Medium）：
    - jti 在吊销集合中（登出后）→ 失效
    - payload 的 tv（token_version）与用户当前 token_version 不一致
      （改密/管理员重置后自增）→ 失效，使旧令牌立即作废
    """
    if credentials is None or credentials.scheme.lower() != "bearer":
        return None
    payload = decode_token(credentials.credentials)
    if payload is None:
        return None
    # 登出吊销：jti 已被吊销
    jti = payload.get("jti")
    if jti:
        with _revoked_lock:
            if jti in _revoked_jtis:
                return None
    try:
        user_id = int(payload.get("sub", "0"))
    except (TypeError, ValueError):
        return None
    db = SessionLocal()
    try:
        user = get_user_by_id(db, user_id)
        if user is None:
            return None
        # 改密失效：令牌版本与用户当前版本不一致
        token_tv = payload.get("tv", 0)
        if int(token_tv or 0) != int(getattr(user, "token_version", 0) or 0):
            logger.warning("JWT token_version mismatch (likely password changed) for user %s", user.username)
            return None
        return user
    finally:
        db.close()


# 强制改密用户在改密前仅允许访问的端点白名单（其余一律 403，直到改密完成）。
# 安全修复（C2）：must_change_password 此前仅在登录响应中标记、前端跳转，
# 服务端从不拦截，导致已知默认口令可在不改密的情况下长期调用所有接口。
#
# 注意：auth 路由 `APIRouter(tags=["auth"])` 未声明 prefix，
# 实际注册路径为 /login、/change-password、/me 等（无 /auth 前缀）。
# 此前白名单误写为 /auth/login、/auth/change-password ... 导致全部匹配失败，
# 强制改密用户连修改密码接口本身都返回 403，形成死锁无法解除强制状态。
_FORCE_CHANGE_ALLOWED_PATHS = {
    "/login",
    "/change-password",
    "/me",
    "/logout",
    "/password-policy",
    "/password-strength",
}


async def require_login(
    request: Request,
    current: Optional[User] = Depends(get_current_user),
) -> User:
    """依赖注入：强制要求登录，否则 401。

    若用户被标记 must_change_password（初始管理员或管理员重置后），
    除白名单端点外一律返回 403，强制其先修改密码。
    """
    if current is None:
        raise HTTPException(status_code=401, detail="登录已过期或未登录")
    if getattr(current, "must_change_password", 0):
        path = request.url.path if request else ""
        if path not in _FORCE_CHANGE_ALLOWED_PATHS:
            raise HTTPException(
                status_code=403,
                detail="请先修改密码后再继续操作",
            )
    return current


async def require_user_admin(
    current: User = Depends(require_login),
) -> User:
    """依赖注入：强制要求 admin 角色。"""
    if current.role != "admin":
        raise HTTPException(status_code=403, detail="需要管理员权限")
    return current


# ── API Key 认证（支持外部程序调用）──────────────────────────

from dataclasses import dataclass


@dataclass
class ApiKeyUser:
    """API Key 认证后的虚拟用户对象，兼容 User 接口（role/username）。"""
    role: str = "user"
    username: str = "api_key"
    label: str = ""
    key_id: str = ""
    environment: str = "prod"
    scopes: tuple = ()
    expires_at: int = 0
    id: int = 0
    display_name: str = "API Key"
    last_login_at: str = ""
    last_login_ip: str = ""
    created_at: str = ""


async def get_api_key_user(
    request: Request,
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(_user_security),
    db: Session = Depends(get_db),
) -> Optional[ApiKeyUser]:
    """从 Authorization: Bearer <api-key> 头解析 API Key 用户。

    仅当 token 以 'ak-' 开头时才尝试 API Key 验证，
    否则返回 None（留给 JWT 流程处理）。
    """
    if credentials is None or credentials.scheme.lower() != "bearer":
        return None
    token = credentials.credentials
    if not token.startswith("ak-"):
        return None
    from security.api_key import validate_api_key
    key_info = validate_api_key(db, token)
    if key_info is None:
        return None
    return ApiKeyUser(
        role=key_info.get("role", "user"),
        username="api_key:" + (key_info.get("label") or key_info.get("key_id", "")),
        label=key_info.get("label", ""),
        key_id=key_info.get("key_id", ""),
        environment=key_info.get("environment", "prod"),
        scopes=tuple(key_info.get("scopes") or ()),
        expires_at=key_info.get("expires_at") or 0,
        display_name="API Key: " + (key_info.get("label") or "external"),
    )


async def require_api_access(
    request: Request,
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(_user_security),
    db: Session = Depends(get_db),
) -> User | ApiKeyUser:
    """依赖注入：支持 JWT 或 API Key 两种认证方式。

    优先级：
    1. 若 token 以 'ak-' 开头 → API Key 验证
    2. 否则 → JWT 验证

    使用示例:
        @router.post("/scan")
        def do_scan(current=Depends(require_api_access)):
            ...
    """
    # 先尝试 API Key
    if credentials and credentials.scheme.lower() == "bearer" and credentials.credentials.startswith("ak-"):
        api_user = await get_api_key_user(request, credentials, db)
        if api_user is None:
            raise HTTPException(status_code=401, detail="API Key 无效或已被撤销")
        return api_user
    # 否则走 JWT
    jwt_user = await get_current_user(request, credentials)
    if jwt_user is None:
        raise HTTPException(status_code=401, detail="登录已过期或未登录（支持 JWT 或 API Key 认证）")
    # 强制改密必须覆盖 API 访问：否则已知初始口令可以在不改密的情况下
    # 直接调用 /scan 等接口，绕过 require_login 的白名单限制。
    if getattr(jwt_user, "must_change_password", 0):
        raise HTTPException(status_code=403, detail="请先修改密码后再继续操作")
    return jwt_user

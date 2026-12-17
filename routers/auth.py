"""用户认证路由：/login、/logout、/me、/change-password、/users、/auth/keys。"""
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Body, Depends, HTTPException, Query, Request
from fastapi.responses import RedirectResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from typing import Optional
from sqlalchemy.orm import Session

from core.instances import logger, get_rate_limiter
from core.schemas import (
    AdminResetPasswordRequest,
    ChangePasswordRequest,
    LoginRequest,
    UpdateProfileRequest,
    UserCreateRequest,
)
from core.utils import _user_to_dict
from database.models import get_db
from security.api_key import generate_api_key, list_api_keys, revoke_api_key
from security.password_policy import (
    admin_unlock_user,
    evaluate_strength,
    get_lock_remaining_seconds,
    get_policy,
    get_policy_summary,
    is_account_locked,
    is_password_expired,
    register_failed_login,
    register_successful_login,
)
from security.user_auth import (
    create_token as create_user_token,
    record_login,
    verify_password,
    hash_password,
    create_user as create_db_user,
    list_users as list_db_users,
    get_user_by_id,
    get_user_by_username,
    update_password,
    delete_user as delete_db_user,
    require_login,
    require_user_admin,
    revoke_token,
    get_jwt_ttl_hours,
)

router = APIRouter(tags=["auth"])

# 用于抹平“用户不存在”与“密码错误”的响应时间差，缓解用户名枚举时序侧信道（M2）。
# 在模块加载时计算一次等价的 bcrypt 哈希，登录时若不存在用户则执行一次校验以对齐耗时。
_DUMMY_HASH = hash_password("__timing_equalization_dummy__")

# Bearer Token 提取器（auto_error=False：缺失时不抛异常，交给依赖链判断）
_user_security = HTTPBearer(auto_error=False)


@router.get("/login")
def login_page():
    """浏览器访问 /login 重定向到前端。"""
    return RedirectResponse(url="/app", status_code=302)


@router.post("/login")
def login(body: LoginRequest, request: Request, db: Session = Depends(get_db)):
    """用户名+密码登录，返回 JWT Token。

    企业级安全：
    - 账户锁定检查（达到失败阈值后锁定 N 分钟）
    - 登录失败递增计数，成功重置
    - 密码过期检测（过期后强制修改）
    """
    client_ip = request.client.host if request.client else ""

    # 0. 登录限流（按 IP + 用户名维度，缓解爆破 / 凭证填充）
    # 注意：单进程内存限流器；多 worker 部署需共享存储才能全局生效。
    _rl = get_rate_limiter().check(ip=client_ip, user_id=body.username)
    if not _rl["allowed"]:
        raise HTTPException(
            status_code=429,
            detail="登录尝试过于频繁，请稍后再试",
        )

    # 1. 查找用户（用户不存在也返回统一错误，防止枚举攻击）
    #    注意：此处不提前做 bcrypt 校验以抹平时序——用户不存在时同样走一次
    #    等价的哈希校验（见下方），避免用户名枚举时序侧信道。
    user = get_user_by_username(db, body.username)
    if user is None:
        # 对固定哈希执行一次等价校验，抹平响应时间差
        verify_password(body.password, _DUMMY_HASH)
        logger.warning("Login failed (user not found): username=%s from ip=%s", body.username, client_ip)
        raise HTTPException(status_code=401, detail="用户名或密码错误")

    # 2. 账户锁定检查
    if is_account_locked(user):
        remaining = get_lock_remaining_seconds(user)
        logger.warning("Login rejected (account locked): username=%s, remaining=%ds", body.username, remaining)
        raise HTTPException(
            status_code=423,
            detail=f"账户已锁定，请 {remaining // 60} 分 {remaining % 60} 秒后重试，或联系管理员解锁",
        )

    # 3. 密码验证
    if not verify_password(body.password, user.password_hash):
        register_failed_login(db, user)
        policy = get_policy()
        remaining_attempts = policy.max_failed_attempts - user.failed_login_attempts
        logger.warning(
            "Login failed (wrong password): username=%s from ip=%s, attempts=%d/%d",
            body.username, client_ip, user.failed_login_attempts, policy.max_failed_attempts,
        )
        if remaining_attempts > 0:
            raise HTTPException(
                status_code=401,
                detail=f"用户名或密码错误，剩余尝试次数 {remaining_attempts} 次",
            )
        else:
            raise HTTPException(
                status_code=423,
                detail=f"连续登录失败 {policy.max_failed_attempts} 次，账户已锁定 {policy.lockout_minutes} 分钟",
            )

    # 4. 登录成功：重置失败计数
    register_successful_login(db, user)
    record_login(db, user, client_ip=client_ip)
    token = create_user_token(user)
    logger.info("Login success: %s from %s", user.username, client_ip)

    # 5. 密码过期检测（过期则标记强制修改）
    password_expired = is_password_expired(user)
    if password_expired and not user.must_change_password:
        user.must_change_password = 1
        db.commit()

    return {
        "token": token,
        "token_type": "Bearer",
        "expires_in_hours": get_jwt_ttl_hours(),
        "user": _user_to_dict(user),
    }


@router.post("/logout")
def logout(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(_user_security),
    current=Depends(require_login),
):
    """登出：吊销当前 JWT（将 jti 加入吊销集合，使该令牌立即失效）。"""
    if credentials and credentials.scheme.lower() == "bearer":
        revoke_token(credentials.credentials)
    logger.info("Logout: %s", current.username)
    return {"status": "ok"}


@router.get("/me")
def get_me(current=Depends(require_login)):
    """获取当前登录用户信息。"""
    return _user_to_dict(current)


@router.put("/me")
def update_profile(
    body: UpdateProfileRequest,
    current=Depends(require_login),
    db: Session = Depends(get_db),
):
    """更新当前用户的个人信息（目前仅支持 display_name）。"""
    user = get_user_by_id(db, current.id)
    if user is None:
        raise HTTPException(status_code=404, detail="用户不存在")
    user.display_name = body.display_name.strip()
    db.commit()
    logger.info("Update profile: %s -> display_name=%s", user.username, user.display_name)
    return _user_to_dict(user)


@router.post("/change-password")
def change_password(
    body: ChangePasswordRequest,
    current=Depends(require_login),
    db: Session = Depends(get_db),
):
    """修改当前用户密码（需提供当前密码）。"""
    user = get_user_by_id(db, current.id)
    if user is None:
        raise HTTPException(status_code=404, detail="用户不存在")
    if not verify_password(body.current_password, user.password_hash):
        raise HTTPException(status_code=400, detail="当前密码错误")
    if body.current_password == body.new_password:
        raise HTTPException(status_code=400, detail="新密码不能与当前密码相同")
    try:
        update_password(db, user, body.new_password)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    logger.info("Password changed by user: %s", user.username)
    # 改密后 token_version 已自增，旧令牌立即失效；此处签发新令牌随响应返回，
    # 使前端无需重新登录即可继续（避免旧令牌 401）。
    new_token = create_user_token(user)
    return {
        "status": "ok",
        "message": "密码已更新",
        "token": new_token,
        "expires_in_hours": get_jwt_ttl_hours(),
        "user": _user_to_dict(user),
    }


@router.get("/users")
def admin_list_users(
    _admin=Depends(require_user_admin),
    db: Session = Depends(get_db),
):
    """管理员：列出所有用户。"""
    users = list_db_users(db)
    return {"total": len(users), "users": [_user_to_dict(u) for u in users]}


@router.post("/users")
def admin_create_user(
    body: UserCreateRequest,
    _admin=Depends(require_user_admin),
    db: Session = Depends(get_db),
):
    """管理员：新建用户（初始密码需用户首次登录后修改）。"""
    try:
        user = create_db_user(
            db,
            username=body.username,
            password=body.password,
            role=body.role,
            display_name=body.display_name,
        )
        user.must_change_password = 1
        db.commit()
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return {"status": "created", "user": _user_to_dict(user)}


@router.put("/users/{user_id}/password")
def admin_reset_password(
    user_id: int,
    body: AdminResetPasswordRequest,
    _admin=Depends(require_user_admin),
    db: Session = Depends(get_db),
):
    """管理员：重置任意用户密码（重置后用户需在下次登录时修改密码）。"""
    user = get_user_by_id(db, user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="用户不存在")
    try:
        update_password(db, user, body.new_password)
        user.must_change_password = 1
        db.commit()
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    logger.info("Password reset by admin for user: %s", user.username)
    return {"status": "ok", "message": f"用户 {user.username} 密码已重置，该用户下次登录需修改密码"}


@router.delete("/users/{user_id}")
def admin_delete_user(
    user_id: int,
    current=Depends(require_user_admin),
    db: Session = Depends(get_db),
):
    """管理员：删除用户（不能删除自己）。"""
    if current.id == user_id:
        raise HTTPException(status_code=400, detail="不能删除当前登录用户")
    user = get_user_by_id(db, user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="用户不存在")
    if user.username == "admin" and user.role == "admin":
        existing_admins = [u for u in list_db_users(db) if u.role == "admin"]
        if len(existing_admins) <= 1:
            raise HTTPException(status_code=400, detail="至少保留一个管理员账户")
    deleted_username = user.username
    delete_db_user(db, user)
    return {"status": "deleted", "username": deleted_username}


# ── 密码策略 ──────────────────────────────────────────────────

@router.get("/password-policy")
def get_password_policy(_current=Depends(require_login)):
    """获取当前密码策略配置（供前端展示规则提示）。"""
    return get_policy_summary()


@router.post("/password-strength")
def check_password_strength(
    _current=Depends(require_login),
    # 安全修复：密码改用请求体传输，避免出现在 URL/访问日志/浏览器历史中
    password: str = Body(..., min_length=0, max_length=128),
):
    """评估密码强度（不存储密码，仅返回评分）。"""
    return evaluate_strength(password)


@router.post("/users/{user_id}/unlock")
def admin_unlock_account(
    user_id: int,
    _admin=Depends(require_user_admin),
    db: Session = Depends(get_db),
):
    """管理员：手动解锁被锁定的账户。"""
    user = get_user_by_id(db, user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="用户不存在")
    admin_unlock_user(db, user)
    logger.info("Account unlocked by admin for user: %s", user.username)
    return {"status": "ok", "message": f"用户 {user.username} 账户已解锁"}


# ── API Key 管理 ──────────────────────────────────────────────
@router.post("/auth/keys/generate")
def auth_generate_key(
    role: str = Query("user"),
    label: str = Query(""),
    environment: str = Query("prod", description="prod / test / dev"),
    scopes: str = Query("gateway,scan", description="逗号分隔：gateway,scan"),
    expires_days: Optional[int] = Query(None, ge=1, le=3650, description="有效天数，留空永不过期"),
    rate_limit_per_min: int = Query(0, ge=0, le=100000, description="每分钟请求上限，0=不单独限制"),
    monthly_token_quota: int = Query(0, ge=0, description="每月 Token 配额，0=不限制"),
    _user=Depends(require_user_admin),
    db: Session = Depends(get_db),
):
    label = (label or "").strip()
    expires_at = (
        datetime.now(timezone.utc) + timedelta(days=expires_days)
        if expires_days
        else None
    )
    try:
        raw_key, key_id = generate_api_key(
            db,
            role=role,
            label=label,
            environment=environment,
            scopes=scopes,
            expires_at=expires_at,
            rate_limit_per_min=rate_limit_per_min,
            monthly_token_quota=monthly_token_quota,
        )
    except ValueError as exc:
        # label 重复或参数非法时返回 400，前端 apiFetch 会自动 toast 错误信息
        raise HTTPException(status_code=400, detail=str(exc))
    return {
        "api_key": raw_key,
        "key_id": key_id,
        "role": role,
        "label": label,
        "environment": environment,
        "scopes": scopes,
        "expires_at": int(expires_at.timestamp()) if expires_at else None,
        "rate_limit_per_min": rate_limit_per_min,
        "monthly_token_quota": monthly_token_quota,
        "warning": "请立即复制保存，关闭后明文将不再显示。",
    }


@router.get("/auth/keys")
def auth_list_keys(
    _user=Depends(require_user_admin),
    db: Session = Depends(get_db),
):
    return {"keys": list_api_keys(db)}


@router.delete("/auth/keys/revoke")
def auth_revoke_key(
    api_key: str = Query(..., min_length=1),
    _user=Depends(require_user_admin),
    db: Session = Depends(get_db),
):
    """撤销 API Key。支持传完整明文 key 或 8 位 key_id。"""
    try:
        ok = revoke_api_key(db, api_key)
    except ValueError as e:
        # 前缀碰撞：返回 400 提示使用完整明文 key
        raise HTTPException(status_code=400, detail=str(e))
    if not ok:
        raise HTTPException(status_code=404, detail="API key not found")
    return {"status": "revoked"}

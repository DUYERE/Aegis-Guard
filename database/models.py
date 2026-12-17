from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import (
    Column,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    create_engine,
    select,
)
from sqlalchemy.orm import DeclarativeBase, sessionmaker
from sqlalchemy import event

from config import Config


class Base(DeclarativeBase):
    pass


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, autoincrement=True)
    prompt = Column(Text, nullable=False)
    user_id = Column(String(128), default="anonymous", index=True)
    client_ip = Column(String(64), default="", index=True)
    session_id = Column(String(128), default="", index=True)
    # 事件来源：gateway / scan / agent / rag / evaluation / unknown
    # 用于把生产流量、手动验证、靶场和评测数据分开统计，避免安全评分被测试数据污染。
    source = Column(String(32), default="unknown", server_default="unknown", nullable=False, index=True)
    # 一次请求/一次 Agent 运行共享的追踪 ID，用于把网关、审批、消息和审计串成时间线。
    trace_id = Column(String(64), default="", server_default="", nullable=False, index=True)
    # 实际执行状态：observed（仅观测）/ blocked_gateway / blocked_agent / pending / not_checked / unknown
    # 注意：action 是策略判定，不等于执行结果；网关真正拒绝、Agent 进入审批等需要单独记录。
    enforcement_status = Column(
        String(24), default="unknown", server_default="unknown", nullable=False, index=True
    )

    rule_risk = Column(Float, default=0.0)
    llm_risk = Column(Float, default=0.0)
    final_risk = Column(Float, default=0.0, index=True)
    action = Column(String(32), default="ALLOW", index=True)
    reason = Column(Text, default="")
    matched_rules = Column(Text, default="")
    detections_json = Column(Text, default="[]")
    judge_json = Column(Text, default="{}")

    latency_ms = Column(Float, default=0.0)
    created_at = Column(
        DateTime,
        default=lambda: datetime.now(timezone.utc),
        index=True,
    )

    # 人工审核字段（仅 action=REVIEW 的记录需要审核；其他 action 视为 n/a 无需审核）
    # audit_status: pending（待审核）/ approved（审核通过）/ rejected（审核拒绝）/ NULL（未设置，按 action 推断）
    audit_status = Column(String(16), default=None, nullable=True, index=True)
    # 审核人 user_id，外键引用 users.id；ON DELETE SET NULL 保证删除用户后审计记录保留
    auditor_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), default=None, nullable=True)
    auditor_note = Column(Text, default="", nullable=True)     # 审核备注
    audited_at = Column(DateTime, default=None, nullable=True)  # 审核时间
    # 检测质量反馈（用于统计误报率并沉淀回归样本）：
    # false_positive / false_negative / confirmed
    feedback = Column(String(24), default=None, nullable=True, index=True)
    feedback_note = Column(Text, default="", nullable=True)
    feedback_by = Column(String(64), default="", nullable=True)
    feedback_at = Column(DateTime, default=None, nullable=True)

    __table_args__ = (
        # 常用查询：按用户 + 时间范围过滤
        Index("ix_audit_logs_user_created", "user_id", "created_at"),
        # 审核状态过滤 + 时间排序
        Index("ix_audit_logs_status_created", "audit_status", "created_at"),
        # 生产/验证来源过滤 + 时间排序
        Index("ix_audit_logs_source_created", "source", "created_at"),
    )


class EvaluationRun(Base):
    __tablename__ = "evaluation_runs"

    id = Column(Integer, primary_key=True, autoincrement=True)
    total_samples = Column(Integer, default=0)
    true_positives = Column(Integer, default=0)
    false_positives = Column(Integer, default=0)
    true_negatives = Column(Integer, default=0)
    false_negatives = Column(Integer, default=0)
    precision = Column(Float, default=0.0)
    recall = Column(Float, default=0.0)
    f1_score = Column(Float, default=0.0)
    details_json = Column(Text, default="[]")
    created_at = Column(
        DateTime,
        default=lambda: datetime.now(timezone.utc),
        index=True,  # 按时间排序查询常用
    )


class ApprovalRecord(Base):
    """审批请求持久化存储。"""
    __tablename__ = "approval_records"

    id = Column(String(36), primary_key=True)
    thread_id = Column(String(128), default="default", index=True)
    user_input = Column(Text, default="")
    risk_score = Column(Float, default=0.0)
    reason = Column(Text, default="")
    # 审批作用域与工具参数绑定：prompt 审批不得直接放行工具调用。
    scope = Column(String(16), default="prompt", index=True)  # prompt / tool
    tool_name = Column(String(64), default="")
    args_hash = Column(String(64), default="")
    # 与触发审批的 Agent 运行共享 trace_id，审批通过/拒绝后仍可回溯同一请求。
    trace_id = Column(String(64), default="", index=True)
    status = Column(String(16), default="pending", index=True)  # pending/approved/rejected
    reviewer_note = Column(Text, default="")
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    updated_at = Column(DateTime, default=None, nullable=True)  # 审批状态变更时间

    __table_args__ = (
        # list_pending 按 status + created_at 排序
        Index("ix_approval_status_created", "status", "created_at"),
    )


class ConversationRecord(Base):
    """对话记忆持久化存储。"""
    __tablename__ = "conversation_records"

    id = Column(Integer, primary_key=True, autoincrement=True)
    thread_id = Column(String(128), default="default", index=True)
    role = Column(String(32), default="user")
    content = Column(Text, default="")
    metadata_json = Column(Text, default="{}")
    # 该条消息所属的请求追踪 ID；旧数据为空，不参与轨迹聚合。
    trace_id = Column(String(64), default="", index=True)
    # 每条消息的安全检测结果
    risk_score = Column(Float, default=0.0)
    action = Column(String(32), default="ALLOW")
    detections_json = Column(Text, default="[]")
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), index=True)

    __table_args__ = (
        # 按 thread_id + 时间排序查询对话历史（最常用查询）
        Index("ix_conversation_thread_created", "thread_id", "created_at"),
    )


class AgentSession(Base):
    """Agent 会话管理：每个用户可以创建多个会话，每个会话对应一个 thread_id。"""
    __tablename__ = "agent_sessions"

    id = Column(Integer, primary_key=True, autoincrement=True)
    # 外键引用 users.id；ON DELETE CASCADE 保证删除用户时级联清理其 Agent 会话
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    thread_id = Column(String(128), nullable=False, unique=True, index=True)
    title = Column(String(256), default="新对话")
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    updated_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), onupdate=lambda: datetime.now(timezone.utc))

    __table_args__ = (
        Index("ix_agent_sessions_user_updated", "user_id", "updated_at"),
    )


class User(Base):
    """登录用户。"""
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, autoincrement=True)
    username = Column(String(64), unique=True, nullable=False, index=True)
    password_hash = Column(String(255), nullable=False)  # 扩展到 255 以兼容 argon2 等算法
    role = Column(String(16), default="user", nullable=False)  # admin / user
    display_name = Column(String(64), default="")
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    last_login_at = Column(DateTime, nullable=True)
    last_login_ip = Column(String(64), default="")
    must_change_password = Column(Integer, default=0, nullable=False)  # 1=需强制修改密码（首次登录/管理员重置后）
    # 企业级密码安全字段
    failed_login_attempts = Column(Integer, default=0, nullable=False)  # 连续登录失败次数
    locked_until = Column(DateTime, nullable=True)  # 账户锁定到期时间（UTC）
    password_changed_at = Column(DateTime, nullable=True)  # 密码最后修改时间（UTC），用于密码过期判断
    # JWT 失效版本号：改密/管理员重置时自增，使所有已签发令牌立即失效（token_version 不匹配即 401）
    token_version = Column(Integer, default=0, nullable=False)


class PasswordHistory(Base):
    """密码历史记录：用于禁止用户重复使用最近 N 次密码。"""
    __tablename__ = "password_histories"

    id = Column(Integer, primary_key=True, autoincrement=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    password_hash = Column(String(255), nullable=False)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))

    __table_args__ = (
        Index("ix_password_histories_user_created", "user_id", "created_at"),
    )


class LLMConfig(Base):
    """大模型配置：管理多个供应商的模型配置。"""
    __tablename__ = "llm_configs"

    id = Column(Integer, primary_key=True, autoincrement=True)
    provider = Column(String(64), nullable=False, index=True)
    api_key = Column(Text, default="")
    api_base_url = Column(Text, nullable=False)
    model_name = Column(String(256), nullable=False)
    enabled = Column(Integer, default=1, nullable=False)
    remark = Column(String(256), default="")
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    updated_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), onupdate=lambda: datetime.now(timezone.utc))

    __table_args__ = (
        Index("ix_llm_configs_provider_enabled", "provider", "enabled"),
    )


class ApiKey(Base):
    """API Key 持久化存储。

    - key_hash: SHA-256 哈希（明文 key 不入库）
    - key_id: 哈希前 8 位，用于列表定位与撤销（前缀碰撞保护见 auth.py）
    - label: 用户可读标签（非空时唯一）
    - role: admin / user
    - created_at: 创建时间戳
    - last_used_at: 最近使用时间（用于审计）
    - revoked: 软删除标记（保留历史审计记录）
    """
    __tablename__ = "api_keys"

    id = Column(Integer, primary_key=True, autoincrement=True)
    key_hash = Column(String(64), nullable=False, unique=True, index=True)
    key_id = Column(String(8), nullable=False, index=True)
    role = Column(String(16), default="user", nullable=False)
    label = Column(String(128), default="", nullable=False)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), index=True)
    last_used_at = Column(DateTime, nullable=True)
    revoked = Column(Integer, default=0, nullable=False, index=True)
    environment = Column(String(16), default="prod", nullable=False)
    scopes = Column(String(256), default="gateway,scan", nullable=False)
    expires_at = Column(DateTime, nullable=True)
    # 网关配额治理：0 表示不限制
    rate_limit_per_min = Column(Integer, default=0, nullable=False)
    monthly_token_quota = Column(Integer, default=0, nullable=False)
    tokens_used = Column(Integer, default=0, nullable=False)
    tokens_period = Column(String(16), default="", nullable=False)

    __table_args__ = (
        # label 唯一性仅在未撤销的 key 中保证（应用层校验，避免删除后无法重建同名）
        # 这里不建唯一索引，由 generate_api_key 时查询校验
        Index("ix_api_keys_key_id_revoked", "key_id", "revoked"),
    )


class SystemSetting(Base):
    """系统级键值设置：持久化运行时可变配置（如各上下文选中的模型 ID）。

    解决纯内存态在多实例部署时不一致的问题：写入即落库，读取优先内存缓存、
    未命中则查库。key 唯一，value 以字符串存储，由调用方按需类型转换。
    """
    __tablename__ = "system_settings"

    key = Column(String(128), primary_key=True)
    value = Column(Text, default="")
    updated_at = Column(
        DateTime,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
    )


def _ensure_data_dir() -> None:
    db_path = Config.DATABASE_URL.replace("sqlite:///", "")
    Path(db_path).parent.mkdir(parents=True, exist_ok=True)


_ensure_data_dir()
engine = create_engine(
    Config.DATABASE_URL,
    connect_args={"check_same_thread": False, "timeout": 30},
)

# SQLite 默认关闭外键强制（foreign_keys=OFF），导致 ON DELETE CASCADE 不生效、
# 删除父行后子表残留孤儿记录。这里在每个新连接上开启外键强制，使级联删除生效。
# 同时开启 WAL + busy_timeout：读写并发不再相互阻塞（此前主库默认 DELETE 日志，
# 并发写入易出现 "database is locked"）。设置失败时忽略（如网络挂载不支持 WAL）。
@event.listens_for(engine, "connect")
def _enable_sqlite_foreign_keys(dbapi_con, con_record):
    try:
        dbapi_con.execute("PRAGMA foreign_keys=ON")
    except Exception:
        pass
    try:
        dbapi_con.execute("PRAGMA journal_mode=WAL")
    except Exception:
        pass
    try:
        dbapi_con.execute("PRAGMA busy_timeout=30000")
    except Exception:
        pass
    try:
        dbapi_con.execute("PRAGMA synchronous=NORMAL")
    except Exception:
        pass


# expire_on_commit=False：防止在 with SessionLocal() as db 块结束后
# 访问 ORM 对象属性时触发隐式 lazy-load 查询（session 已关闭会导致 DetachedInstanceError）。
# 此项目以读为主，无跨事务对象复用场景，关闭 expire 是安全的。
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


def init_db() -> None:
    Base.metadata.create_all(bind=engine)
    _migrate_audit_log_columns()
    _migrate_approval_updated_at()
    _migrate_approval_scope()
    _migrate_conversation_detections()
    _migrate_trace_columns()
    _migrate_agent_sessions()
    _migrate_llm_configs()
    _migrate_users_must_change_password()
    _migrate_users_security_fields()
    _migrate_api_keys_from_file()
    _migrate_api_key_governance()
    _migrate_api_key_quota_columns()
    _migrate_audit_feedback_columns()
    _migrate_system_settings()
    _migrate_users_token_version()


def _migrate_audit_log_columns() -> None:
    """为 audit_logs 表追加人工审核字段与来源字段（create_all 不会向已存在的表添加新列）。

    幂等执行：通过 PRAGMA table_info 检测列是否存在，缺失则 ALTER TABLE ADD COLUMN。
    auditor_id 添加 REFERENCES users(id) ON DELETE SET NULL，保证删除用户时审计记录保留。
    audit_status / source 添加索引，加速按审核状态、按生产/验证来源过滤的查询。
    """
    expected_columns = {
        "audit_status": "VARCHAR(16)",
        # SQLite ALTER TABLE ADD COLUMN 支持 REFERENCES 子句
        "auditor_id": "INTEGER REFERENCES users(id) ON DELETE SET NULL",
        "auditor_note": "TEXT",
        "audited_at": "DATETIME",
        "source": "VARCHAR(32) DEFAULT 'unknown' NOT NULL",
    }
    with engine.connect() as conn:
        existing = {row[1] for row in conn.exec_driver_sql("PRAGMA table_info(audit_logs)")}
        for col, ddl in expected_columns.items():
            if col not in existing:
                conn.exec_driver_sql(f"ALTER TABLE audit_logs ADD COLUMN {col} {ddl}")
        # 为 audit_status 补建索引（幂等：检查索引名是否已存在）
        indexes = {row[1] for row in conn.exec_driver_sql("PRAGMA index_list(audit_logs)")}
        if "audit_status" in expected_columns and "ix_audit_logs_audit_status" not in indexes:
            # 仅在 audit_status 列存在时建索引
            if "audit_status" in {row[1] for row in conn.exec_driver_sql("PRAGMA table_info(audit_logs)")}:
                conn.exec_driver_sql("CREATE INDEX ix_audit_logs_audit_status ON audit_logs(audit_status)")
        # 来源过滤索引（旧库升级时补建；create_all 已为新库创建）
        if "ix_audit_logs_source_created" not in indexes:
            conn.exec_driver_sql("CREATE INDEX ix_audit_logs_source_created ON audit_logs(source, created_at)")
        conn.commit()


def _migrate_approval_updated_at() -> None:
    """为 approval_records 表追加 updated_at 字段（幂等）。"""
    with engine.connect() as conn:
        existing = {row[1] for row in conn.exec_driver_sql("PRAGMA table_info(approval_records)")}
        if "updated_at" not in existing:
            conn.exec_driver_sql("ALTER TABLE approval_records ADD COLUMN updated_at DATETIME")
        conn.commit()


def _migrate_approval_scope() -> None:
    """为 approval_records 表追加审批作用域与工具参数绑定字段（幂等）。

    历史审批记录默认 scope='prompt'，避免旧数据被当成工具审批直接放行。
    """
    expected_columns = {
        "scope": "VARCHAR(16) DEFAULT 'prompt'",
        "tool_name": "VARCHAR(64) DEFAULT ''",
        "args_hash": "VARCHAR(64) DEFAULT ''",
    }
    with engine.connect() as conn:
        existing = {row[1] for row in conn.exec_driver_sql("PRAGMA table_info(approval_records)")}
        for col, ddl in expected_columns.items():
            if col not in existing:
                conn.exec_driver_sql(f"ALTER TABLE approval_records ADD COLUMN {col} {ddl}")
        indexes = {row[1] for row in conn.exec_driver_sql("PRAGMA index_list(approval_records)")}
        if "ix_approval_scope_tool_status" not in indexes:
            conn.exec_driver_sql(
                "CREATE INDEX ix_approval_scope_tool_status "
                "ON approval_records(scope, tool_name, status)"
            )
        conn.commit()


def _migrate_conversation_detections() -> None:
    """为 conversation_records 表追加安全检测字段（幂等）。"""
    expected_columns = {
        "risk_score": "FLOAT DEFAULT 0.0",
        "action": "VARCHAR(32) DEFAULT 'ALLOW'",
        "detections_json": "TEXT DEFAULT '[]'",
    }
    with engine.connect() as conn:
        existing = {row[1] for row in conn.exec_driver_sql("PRAGMA table_info(conversation_records)")}
        for col, ddl in expected_columns.items():
            if col not in existing:
                conn.exec_driver_sql(f"ALTER TABLE conversation_records ADD COLUMN {col} {ddl}")
        conn.commit()


def _migrate_trace_columns() -> None:
    """为审计、审批、会话表追加 trace_id / 执行状态字段（幂等）。

    SQLite 的 CREATE TABLE 不会给旧库补列，因此这里用 PRAGMA 检测后 ALTER TABLE。
    enforcement_status 默认 unknown，避免把历史记录误标成“已阻断”或“已观测”。
    """
    table_columns = {
        "audit_logs": {
            "trace_id": "VARCHAR(64) DEFAULT ''",
            "enforcement_status": "VARCHAR(24) DEFAULT 'unknown' NOT NULL",
        },
        "approval_records": {
            "trace_id": "VARCHAR(64) DEFAULT ''",
        },
        "conversation_records": {
            "trace_id": "VARCHAR(64) DEFAULT ''",
        },
    }
    index_specs = {
        "audit_logs": (
            ("ix_audit_logs_trace_id", "trace_id"),
            ("ix_audit_logs_enforcement_status", "enforcement_status"),
        ),
        "approval_records": (
            ("ix_approval_records_trace_id", "trace_id"),
        ),
        "conversation_records": (
            ("ix_conversation_records_trace_id", "trace_id"),
        ),
    }
    with engine.connect() as conn:
        for table, columns in table_columns.items():
            existing = {row[1] for row in conn.exec_driver_sql(f"PRAGMA table_info({table})")}
            for col, ddl in columns.items():
                if col not in existing:
                    conn.exec_driver_sql(f"ALTER TABLE {table} ADD COLUMN {col} {ddl}")
            indexes = {row[1] for row in conn.exec_driver_sql(f"PRAGMA index_list({table})")}
            for index_name, column in index_specs.get(table, ()):
                if index_name not in indexes:
                    conn.exec_driver_sql(f"CREATE INDEX {index_name} ON {table}({column})")
        conn.commit()


def _migrate_agent_sessions() -> None:
    """创建 agent_sessions 表（幂等）。"""
    with engine.connect() as conn:
        tables = {row[0] for row in conn.exec_driver_sql("SELECT name FROM sqlite_master WHERE type='table'")}
        if "agent_sessions" not in tables:
            conn.exec_driver_sql("""
                CREATE TABLE agent_sessions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    thread_id VARCHAR(128) NOT NULL UNIQUE,
                    title VARCHAR(256) DEFAULT '新对话',
                    created_at DATETIME,
                    updated_at DATETIME
                )
            """)
            conn.exec_driver_sql("CREATE INDEX ix_agent_sessions_user_id ON agent_sessions(user_id)")
            conn.exec_driver_sql("CREATE INDEX ix_agent_sessions_thread_id ON agent_sessions(thread_id)")
            conn.exec_driver_sql("CREATE INDEX ix_agent_sessions_user_updated ON agent_sessions(user_id, updated_at)")
        conn.commit()


def _migrate_llm_configs() -> None:
    """创建 llm_configs 表（幂等）。

    remark 字段曾遗漏在早期 raw SQL 中，现已在 CREATE TABLE 中补齐；
    对已用旧版 _migrate_llm_configs 创建表的实例，通过 ALTER TABLE 幂等补列。
    """
    with engine.connect() as conn:
        tables = {row[0] for row in conn.exec_driver_sql("SELECT name FROM sqlite_master WHERE type='table'")}
        if "llm_configs" not in tables:
            conn.exec_driver_sql("""
                CREATE TABLE llm_configs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    provider VARCHAR(64) NOT NULL,
                    api_key TEXT DEFAULT '',
                    api_base_url TEXT NOT NULL,
                    model_name VARCHAR(256) NOT NULL,
                    enabled INTEGER DEFAULT 1 NOT NULL,
                    remark VARCHAR(256) DEFAULT '',
                    created_at DATETIME,
                    updated_at DATETIME
                )
            """)
            conn.exec_driver_sql("CREATE INDEX ix_llm_configs_provider ON llm_configs(provider)")
            conn.exec_driver_sql("CREATE INDEX ix_llm_configs_provider_enabled ON llm_configs(provider, enabled)")
        else:
            # 兼容旧版（remark 列缺失）：幂等补列
            existing = {row[1] for row in conn.exec_driver_sql("PRAGMA table_info(llm_configs)")}
            if "remark" not in existing:
                conn.exec_driver_sql("ALTER TABLE llm_configs ADD COLUMN remark VARCHAR(256) DEFAULT ''")
        conn.commit()


def _migrate_users_must_change_password() -> None:
    """为 users 表追加 must_change_password 字段（幂等）。"""
    with engine.connect() as conn:
        existing = {row[1] for row in conn.exec_driver_sql("PRAGMA table_info(users)")}
        if "must_change_password" not in existing:
            conn.exec_driver_sql("ALTER TABLE users ADD COLUMN must_change_password INTEGER DEFAULT 0 NOT NULL")
        conn.commit()


def _migrate_users_security_fields() -> None:
    """为 users 表追加企业级密码安全字段（幂等）。

    - failed_login_attempts: 连续登录失败次数
    - locked_until: 账户锁定到期时间
    - password_changed_at: 密码最后修改时间
    password_histories 表由 create_all 自动创建。

    对已有用户：将 password_changed_at 为 NULL 的记录设置为当前时间，
    避免密码过期检测误判（已有用户不应在升级后立即被强制改密）。
    """
    expected_columns = {
        "failed_login_attempts": "INTEGER DEFAULT 0 NOT NULL",
        "locked_until": "DATETIME",
        "password_changed_at": "DATETIME",
    }
    with engine.connect() as conn:
        existing = {row[1] for row in conn.exec_driver_sql("PRAGMA table_info(users)")}
        # 仅在实际新增列时才回填默认值，避免每次启动都把 NULL 的
        # password_changed_at 设为当前时间——这会破坏"用户从未改密"的语义，
        # 导致密码过期检测误判为"刚改过"
        need_backfill = "password_changed_at" not in existing
        for col, ddl in expected_columns.items():
            if col not in existing:
                conn.exec_driver_sql(f"ALTER TABLE users ADD COLUMN {col} {ddl}")
        if need_backfill:
            # 为已有用户填充 password_changed_at 默认值（当前 UTC 时间）
            conn.exec_driver_sql(
                "UPDATE users SET password_changed_at = CURRENT_TIMESTAMP WHERE password_changed_at IS NULL"
            )
        conn.commit()


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def _migrate_system_settings() -> None:
    """创建 system_settings 表（幂等，create_all 通常已建，此处兼容已有库）。"""
    with engine.connect() as conn:
        tables = {row[0] for row in conn.exec_driver_sql("SELECT name FROM sqlite_master WHERE type='table'")}
        if "system_settings" not in tables:
            conn.exec_driver_sql("""
                CREATE TABLE system_settings (
                    key VARCHAR(128) PRIMARY KEY,
                    value TEXT DEFAULT '',
                    updated_at DATETIME
                )
            """)
        conn.commit()


def _migrate_users_token_version() -> None:
    """为 users 表追加 token_version 字段（幂等），用于改密后使旧令牌失效。"""
    with engine.connect() as conn:
        existing = {row[1] for row in conn.exec_driver_sql("PRAGMA table_info(users)")}
        if "token_version" not in existing:
            conn.exec_driver_sql("ALTER TABLE users ADD COLUMN token_version INTEGER DEFAULT 0 NOT NULL")
        conn.commit()


def _migrate_api_key_governance() -> None:
    """为 api_keys 表追加环境、作用域与过期时间（幂等）。"""
    expected_columns = {
        "environment": "VARCHAR(16) DEFAULT 'prod' NOT NULL",
        "scopes": "VARCHAR(256) DEFAULT 'gateway,scan' NOT NULL",
        "expires_at": "DATETIME",
    }
    with engine.connect() as conn:
        existing = {row[1] for row in conn.exec_driver_sql("PRAGMA table_info(api_keys)")}
        for col, ddl in expected_columns.items():
            if col not in existing:
                conn.exec_driver_sql(f"ALTER TABLE api_keys ADD COLUMN {col} {ddl}")
        conn.commit()


def _migrate_api_key_quota_columns() -> None:
    """为 api_keys 表追加网关限流/Token 配额字段（幂等）。"""
    expected_columns = {
        "rate_limit_per_min": "INTEGER DEFAULT 0 NOT NULL",
        "monthly_token_quota": "INTEGER DEFAULT 0 NOT NULL",
        "tokens_used": "INTEGER DEFAULT 0 NOT NULL",
        "tokens_period": "VARCHAR(16) DEFAULT '' NOT NULL",
    }
    with engine.connect() as conn:
        existing = {row[1] for row in conn.exec_driver_sql("PRAGMA table_info(api_keys)")}
        for col, ddl in expected_columns.items():
            if col not in existing:
                conn.exec_driver_sql(f"ALTER TABLE api_keys ADD COLUMN {col} {ddl}")
        conn.commit()


def _migrate_audit_feedback_columns() -> None:
    """为 audit_logs 表追加误报/漏报反馈字段（幂等）。"""
    expected_columns = {
        "feedback": "VARCHAR(24)",
        "feedback_note": "TEXT",
        "feedback_by": "VARCHAR(64)",
        "feedback_at": "DATETIME",
    }
    with engine.connect() as conn:
        existing = {row[1] for row in conn.exec_driver_sql("PRAGMA table_info(audit_logs)")}
        for col, ddl in expected_columns.items():
            if col not in existing:
                conn.exec_driver_sql(f"ALTER TABLE audit_logs ADD COLUMN {col} {ddl}")
        conn.commit()


def _migrate_api_keys_from_file() -> None:
    """一次性迁移：将 data/api_keys.txt 中的旧 API Key 导入数据库。

    幂等设计：
    - 文件不存在 → 直接返回
    - 文件存在但数据库已有 key 记录 → 仅在日志中提示，不重复导入
    - 成功导入后，将旧文件重命名为 api_keys.txt.migrated（保留备份，不直接删除）
    """
    from pathlib import Path
    import logging
    from sqlalchemy import func

    logger = logging.getLogger("ai-security")
    api_keys_file = Path(Config.DATABASE_URL.replace("sqlite:///", "")).parent / "api_keys.txt"
    if not api_keys_file.exists():
        return

    # 数据库已有 key → 视为已迁移，跳过
    with SessionLocal() as db:
        existing_count = db.execute(
            select(func.count()).select_from(ApiKey).where(ApiKey.revoked == 0)
        ).scalar() or 0
        if existing_count > 0:
            logger.info("api_keys.txt exists but DB already has %d keys, skip file migration", existing_count)
            return

        from datetime import datetime, timezone
        migrated = 0
        for line in api_keys_file.read_text(encoding="utf-8").strip().splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            main_part, _, ext_part = line.partition("\t")
            parts = main_part.split(":", 2)
            if len(parts) < 2:
                continue
            key_hash = parts[0]
            role = parts[1] or "user"
            label = parts[2] if len(parts) > 2 else ""
            key_id = key_hash[:8]
            created_at = datetime.now(timezone.utc)
            if ext_part:
                ext_parts = ext_part.split("\t")
                if ext_parts and ext_parts[0]:
                    key_id = ext_parts[0]
                if len(ext_parts) > 1 and ext_parts[1].isdigit():
                    created_at = datetime.fromtimestamp(int(ext_parts[1]), tz=timezone.utc)
            # 跳过重复 key_hash（文件中可能有脏数据）
            exists = db.execute(
                select(func.count()).select_from(ApiKey).where(ApiKey.key_hash == key_hash)
            ).scalar()
            if exists:
                continue
            db.add(ApiKey(
                key_hash=key_hash,
                key_id=key_id,
                role=role,
                label=label,
                created_at=created_at,
                revoked=0,
            ))
            migrated += 1
        db.commit()

    if migrated > 0:
        logger.info("Migrated %d API keys from api_keys.txt to database", migrated)
        # 重命名旧文件而非删除，保留备份
        backup_path = api_keys_file.with_suffix(".txt.migrated")
        try:
            api_keys_file.rename(backup_path)
            logger.info("Renamed legacy api_keys.txt to %s", backup_path.name)
        except OSError as e:
            logger.warning("Failed to rename api_keys.txt after migration: %s", e)

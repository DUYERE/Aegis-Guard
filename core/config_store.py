"""统一的运行时配置中心（DB 持久化 + 后端读写接口 + 前端面板）。

背景与动机
----------
此前项目里存在一类"设计缺口"：某些功能（如告警 Webhook、RAG / Embedding
模型、网关流式模式、审计保留与脱敏策略、各类安全阈值与密码策略）依赖环境变量
才能启用，但前端没有任何设置入口——用户只能去改 `.env` 并重启服务，且改完
无从在界面上核对。LLM 配置之所以体验好，正是因为它走了独立的 `llm_configs`
表 + `/llm/configs` 接口。

本模块仿照该模式，提供一个通用的键值配置中心，复用已有的 `system_settings`
表（key/value），集中治理所有"需要 key / 配置却无 UI"的缺口：
  - 告警 Webhook（WEBHOOK_*，持久化到 DB，重启不丢）
  - 网关（流式模式、上游超时、审计 Prompt 脱敏、审计保留天数、告警节流）
  - RAG / Embedding（EMBEDDING_MODEL / DEVICE，默认轻量 bge-small-zh-v1.5）
  - 功能开关、速率限制、安全阈值、密码策略、系统（JWT 有效期 / 本地时区）
（CORS / JWT_SECRET / DATABASE_URL 等纯部署级配置有意排除，仍走 config.py / .env。）

读取优先级：DB(system_settings) → 环境变量(.env) → schema 默认值。
所有 DB 访问均 try/except 包裹，导入期（init_db 尚未执行）也不会抛错，
安全回退到环境变量 / 默认值。

机密字段在 GET 列表中脱敏（仅展示末 4 位）。
"""
from __future__ import annotations

import logging
import os
import threading
import time
from typing import Optional

from database.models import SessionLocal, SystemSetting


_logger = logging.getLogger("ai-security")

# ── 进程内配置缓存 ────────────────────────────────────────────
# get_setting 在每次扫描中会被调用约 10 次（阈值、开关等），此前每次都开
# Session 查库。这里加 5 秒 TTL 的进程内缓存：写配置时主动失效，其他进程
# 直接改库最多 5 秒后生效。
_SETTING_CACHE_TTL = 5.0
_setting_cache: dict[tuple[str, str, str], tuple[float, str]] = {}
_setting_cache_lock = threading.RLock()


def invalidate_setting_cache(key: Optional[str] = None) -> None:
    """清空配置缓存；指定 key 时仅清与该 key 相关的条目。"""
    with _setting_cache_lock:
        if key is None:
            _setting_cache.clear()
            return
        for cache_key in [k for k in _setting_cache if k[0] == key]:
            _setting_cache.pop(cache_key, None)


# ── 配置项声明 ────────────────────────────────────────────────
# key            : 存储键，同时是 system_settings 主键
# label          : 前端展示名
# section        : 前端分组
# type           : string | int | float | bool | secret
# env_var        : 对应的环境变量名（DB 未设置时回退）
# default        : 缺省值（DB 与环境变量均无时的兜底）
# help           : 前端提示文案
SETTINGS_SCHEMA = [
    # 告警 Webhook（含密钥的 URL，按 secret 脱敏）
    {"key": "WEBHOOK_WECOM", "label": "企业微信 Webhook", "section": "webhook", "type": "secret",
     "env_var": "WEBHOOK_WECOM", "default": "", "help": "企业微信群机器人 URL（含密钥，已脱敏）。"},
    {"key": "WEBHOOK_DINGTALK", "label": "钉钉 Webhook", "section": "webhook", "type": "secret",
     "env_var": "WEBHOOK_DINGTALK", "default": "", "help": "钉钉群机器人 URL（含密钥，已脱敏）。"},
    {"key": "WEBHOOK_SLACK", "label": "Slack Webhook", "section": "webhook", "type": "secret",
     "env_var": "WEBHOOK_SLACK", "default": "", "help": "Slack Incoming Webhook URL（含密钥，已脱敏）。"},
    {"key": "WEBHOOK_CUSTOM", "label": "自定义 Webhook", "section": "webhook", "type": "secret",
     "env_var": "WEBHOOK_CUSTOM", "default": "", "help": "自定义 JSON POST 地址（含密钥，已脱敏）。"},
    {"key": "ALERT_THROTTLE_SECONDS", "label": "告警去重窗口（秒）", "section": "webhook", "type": "int",
     "env_var": "ALERT_THROTTLE_SECONDS", "default": "60",
     "help": "同类型、同来源、同操作的安全事件在窗口内只推送一次，避免攻击流量刷屏。"},

    # RAG / Embedding
    {"key": "EMBEDDING_MODEL", "label": "Embedding 模型", "section": "embedding", "type": "string",
     "env_var": "EMBEDDING_MODEL", "default": "BAAI/bge-small-zh-v1.5",
     "help": "默认使用轻量模型 BAAI/bge-small-zh-v1.5（约 100MB）；可选 bge-base-zh-v1.5 / bge-m3（约 2.3GB）。"},
    {"key": "EMBEDDING_DEVICE", "label": "Embedding 设备", "section": "embedding", "type": "string",
     "env_var": "EMBEDDING_DEVICE", "default": "cpu", "help": "cpu / cuda / cuda:0。"},

    # 功能开关（路由注册需重启；请求级参数即时生效）
    {"key": "FEATURE_GATEWAY", "label": "OpenAI 兼容防护网关", "section": "features", "type": "bool",
     "env_var": "FEATURE_GATEWAY", "default": "true",
     "help": "启用 /v1/chat/completions 防护代理。关闭后只保留控制台和 /scan。"},
    {"key": "FEATURE_RAG", "label": "RAG 验证靶场（可选）", "section": "features", "type": "bool",
     "env_var": "FEATURE_RAG", "default": "false",
     "help": "默认关闭。仅做防护时无需加载 Chroma / 向量模型；开启后只作为可选的 RAG 投毒/检索验证靶场。"},
    {"key": "FEATURE_RAG_SEED", "label": "启动时自动导入 RAG 种子文档", "section": "features", "type": "bool",
     "env_var": "FEATURE_RAG_SEED", "default": "false",
     "help": "首次启动自动导入 12 篇种子文档会加载 2.3GB 嵌入模型；仅做防护时保持关闭。"},
    {"key": "FEATURE_AGENT", "label": "Agent 安全链路", "section": "features", "type": "bool",
     "env_var": "FEATURE_AGENT", "default": "true",
     "help": "关闭后不注册 /agent/*，也不加载 LangGraph Agent。"},
    {"key": "FEATURE_MCP", "label": "MCP 工具接口", "section": "features", "type": "bool",
     "env_var": "FEATURE_MCP", "default": "true",
     "help": "关闭后不注册 /mcp/*；Agent 内部工具执行不受此开关影响。"},
    {"key": "FEATURE_EVALUATION", "label": "离线基准评测", "section": "features", "type": "bool",
     "env_var": "FEATURE_EVALUATION", "default": "false",
     "help": "启用内置攻击样本集的离线基准评测（精确率/召回率/F1/P95 延迟）；不依赖 promptfoo 或自动安装 Node。"},
    {"key": "FEATURE_LLM_JUDGE", "label": "启用 LLM Judge", "section": "features", "type": "bool",
     "env_var": "FEATURE_LLM_JUDGE", "default": "true",
     "help": "关闭后 /scan 只跑规则检测，延迟更低；不影响 Agent 的模型调用。"},

    # 防护网关
    {"key": "GATEWAY_PUBLIC_BASE_URL", "label": "对外接入地址", "section": "gateway", "type": "string",
     "env_var": "GATEWAY_PUBLIC_BASE_URL", "default": "",
     "help": "业务应用看到的网关地址，例如 http://aegis.internal:8000/v1；留空则使用当前控制台地址。"},
    {"key": "GATEWAY_MODEL_ID", "label": "上游模型配置 ID", "section": "gateway", "type": "int",
     "env_var": "GATEWAY_MODEL_ID", "default": "",
     "help": "留空则按 gateway → scan → 第一个启用配置的顺序选择上游模型。"},
    {"key": "GATEWAY_SCAN_OUTPUT", "label": "扫描模型输出", "section": "gateway", "type": "bool",
     "env_var": "GATEWAY_SCAN_OUTPUT", "default": "true",
     "help": "开启后对非流式响应和缓冲流式响应执行输出护栏。"},
    {"key": "GATEWAY_REVIEW_ACTION", "label": "REVIEW 处理方式", "section": "gateway", "type": "string",
     "env_var": "GATEWAY_REVIEW_ACTION", "default": "block",
     "help": "block=直接拒绝（推荐，网关无法人工等待）；allow=放行并写响应头/审计。"},
    {"key": "GATEWAY_STREAM_MODE", "label": "流式输出防护模式", "section": "gateway", "type": "string",
     "env_var": "GATEWAY_STREAM_MODE", "default": "fast",
     "help": "fast=低延迟流式：逐块 PII 脱敏 + 滑动扫描命中即终止流（已发送片段无法撤回）；strict=整段缓冲扫描，可完整拦截但失去实时性；off=仅输入防护，输出透传。"},
    {"key": "GATEWAY_AUDIT_PROMPT_MASK", "label": "审计 Prompt 脱敏", "section": "gateway", "type": "bool",
     "env_var": "GATEWAY_AUDIT_PROMPT_MASK", "default": "false",
     "help": "开启后写入审计前对 Prompt/输出中的手机号、邮箱、身份证、银行卡、内网 IP 做脱敏，降低审计库二次泄漏风险。"},
    {"key": "AUDIT_RETENTION_DAYS", "label": "审计日志保留天数", "section": "gateway", "type": "int",
     "env_var": "AUDIT_RETENTION_DAYS", "default": "90",
     "help": "启动时及后台定期清理超过该天数的审计记录；0 表示不自动清理。"},
    {"key": "GATEWAY_MAX_BODY_KB", "label": "请求体上限（KB）", "section": "gateway", "type": "int",
     "env_var": "GATEWAY_MAX_BODY_KB", "default": "1024", "help": "超过后返回 413。"},
    {"key": "GATEWAY_MAX_STREAM_KB", "label": "流式响应缓冲上限（KB）", "section": "gateway", "type": "int",
     "env_var": "GATEWAY_MAX_STREAM_KB", "default": "4096", "help": "超过后拒绝，防止内存被长输出占满。"},
    {"key": "GATEWAY_UPSTREAM_TIMEOUT", "label": "上游超时（秒）", "section": "gateway", "type": "int",
     "env_var": "GATEWAY_UPSTREAM_TIMEOUT", "default": "120", "help": "连接/读取上游模型的总超时。"},
    {"key": "GATEWAY_AUDIT", "label": "网关审计日志", "section": "gateway", "type": "bool",
     "env_var": "GATEWAY_AUDIT", "default": "true", "help": "异步写入审计表；不影响响应。"},
    {"key": "GATEWAY_LLM_JUDGE", "label": "网关同步 LLM Judge", "section": "gateway", "type": "bool",
     "env_var": "GATEWAY_LLM_JUDGE", "default": "false",
     "help": "false=仅规则快路径；true=每次请求同步调用 LLM，延迟和成本显著增加。"},

    # 速率限制
    {"key": "RATE_LIMIT", "label": "速率上限（次/窗口）", "section": "ratelimit", "type": "int",
     "env_var": "RATE_LIMIT", "default": "10", "help": "每个客户端在窗口内的请求上限。"},
    {"key": "RATE_BURST", "label": "突发上限", "section": "ratelimit", "type": "int",
     "env_var": "RATE_BURST", "default": "30", "help": "允许的最大突发请求数。"},

    # 安全阈值
    {"key": "POLICY_BLOCK_THRESHOLD", "label": "策略拦截阈值", "section": "thresholds", "type": "float",
     "env_var": "POLICY_BLOCK_THRESHOLD", "default": "0.8", "help": "≥ 此分直接拦截。"},
    {"key": "POLICY_REVIEW_THRESHOLD", "label": "策略复核阈值", "section": "thresholds", "type": "float",
     "env_var": "POLICY_REVIEW_THRESHOLD", "default": "0.5", "help": "≥ 此分转人工复核。"},
    {"key": "OUTPUT_BLOCK_THRESHOLD", "label": "输出护栏拦截阈值", "section": "thresholds", "type": "float",
     "env_var": "OUTPUT_BLOCK_THRESHOLD", "default": "0.8", "help": "≥ 此分拦截输出。"},
    {"key": "OUTPUT_REVIEW_THRESHOLD", "label": "输出护栏复核阈值", "section": "thresholds", "type": "float",
     "env_var": "OUTPUT_REVIEW_THRESHOLD", "default": "0.5", "help": "≥ 此分转复核。"},
    {"key": "MERGE_RULE_WEIGHT", "label": "规则融合权重", "section": "thresholds", "type": "float",
     "env_var": "MERGE_RULE_WEIGHT", "default": "0.6", "help": "规则风险在融合中的权重。"},
    {"key": "MERGE_LLM_WEIGHT", "label": "LLM 融合权重", "section": "thresholds", "type": "float",
     "env_var": "MERGE_LLM_WEIGHT", "default": "0.4", "help": "LLM 风险在融合中的权重。"},
    {"key": "LLM_DEGRADED_RISK", "label": "LLM 降级风险分", "section": "thresholds", "type": "float",
     "env_var": "LLM_DEGRADED_RISK", "default": "0.5", "help": "LLM 不可用时判定的兜底风险分。"},

    # 密码策略
    {"key": "PWD_MIN_LENGTH", "label": "最小长度", "section": "password", "type": "int",
     "env_var": "PWD_MIN_LENGTH", "default": "8", "help": "密码最小长度。"},
    {"key": "PWD_MAX_LENGTH", "label": "最大长度", "section": "password", "type": "int",
     "env_var": "PWD_MAX_LENGTH", "default": "128", "help": "密码最大长度。"},
    {"key": "PWD_REQUIRE_UPPERCASE", "label": "需大写字母", "section": "password", "type": "bool",
     "env_var": "PWD_REQUIRE_UPPERCASE", "default": "true", "help": "是否要求包含大写字母。"},
    {"key": "PWD_REQUIRE_LOWERCASE", "label": "需小写字母", "section": "password", "type": "bool",
     "env_var": "PWD_REQUIRE_LOWERCASE", "default": "true", "help": "是否要求包含小写字母。"},
    {"key": "PWD_REQUIRE_DIGIT", "label": "需数字", "section": "password", "type": "bool",
     "env_var": "PWD_REQUIRE_DIGIT", "default": "true", "help": "是否要求包含数字。"},
    {"key": "PWD_REQUIRE_SPECIAL", "label": "需特殊字符", "section": "password", "type": "bool",
     "env_var": "PWD_REQUIRE_SPECIAL", "default": "true", "help": "是否要求包含特殊字符。"},
    {"key": "PWD_MAX_FAILED_ATTEMPTS", "label": "最大失败次数", "section": "password", "type": "int",
     "env_var": "PWD_MAX_FAILED_ATTEMPTS", "default": "5", "help": "连续失败锁定阈值。"},
    {"key": "PWD_LOCKOUT_MINUTES", "label": "锁定时长（分钟）", "section": "password", "type": "int",
     "env_var": "PWD_LOCKOUT_MINUTES", "default": "30", "help": "账户锁定分钟数。"},
    {"key": "PWD_HISTORY_COUNT", "label": "密码历史条数", "section": "password", "type": "int",
     "env_var": "PWD_HISTORY_COUNT", "default": "5", "help": "禁止重复的最近密码条数（0=不检查）。"},
    {"key": "PWD_EXPIRATION_DAYS", "label": "密码有效期（天）", "section": "password", "type": "int",
     "env_var": "PWD_EXPIRATION_DAYS", "default": "90", "help": "密码过期天数（0=不过期）。"},

    # 系统
    {"key": "JWT_TTL_HOURS", "label": "JWT 有效期（小时）", "section": "system", "type": "int",
     "env_var": "JWT_TTL_HOURS", "default": "12", "help": "登录 Token 有效期。"},
    {"key": "LOCAL_TZ_OFFSET_HOURS", "label": "本地时区偏移（小时）", "section": "system", "type": "int",
     "env_var": "LOCAL_TZ_OFFSET_HOURS", "default": "8", "help": "相对 UTC 的时区偏移，用于时间展示。"},
]

_SCHEMA_BY_KEY = {s["key"]: s for s in SETTINGS_SCHEMA}

_SECTION_LABELS = {
    "features": "功能开关",
    "gateway": "防护网关",
    "webhook": "告警 Webhook",
    "embedding": "RAG 靶场 / Embedding",
    "ratelimit": "速率限制",
    "thresholds": "安全阈值",
    "password": "密码策略",
    "system": "系统参数",
}


def get_setting(key: str, default: Optional[str] = None, env_var: Optional[str] = None) -> str:
    """读取配置：DB(system_settings) 优先 → 环境变量(.env) 回退 → default。

    导入安全：任何 DB 异常（如 init_db 尚未执行）都静默回退到环境变量/默认值，
    绝不抛错。若 explicit default 未传，则使用 schema 中声明的 default。
    结果按 (key, default, env_var) 做 5 秒进程内缓存，写配置时立即失效。
    """
    schema = _SCHEMA_BY_KEY.get(key)
    if default is None and schema is not None:
        default = schema.get("default", "")
    if env_var is None and schema is not None:
        env_var = schema.get("env_var")

    cache_key = (key, default or "", env_var or "")
    now = time.monotonic()
    with _setting_cache_lock:
        hit = _setting_cache.get(cache_key)
        if hit is not None and hit[0] > now:
            return hit[1]

    resolved: Optional[str] = None
    cacheable = True

    # 1) 优先读 DB
    try:
        with SessionLocal() as db:
            row = db.get(SystemSetting, key)
            if row is not None and row.value != "":
                resolved = row.value
    except Exception:
        # 表未就绪/临时错误：回退默认值且不写入缓存，避免启动阶段把兜底值缓存 5 秒
        cacheable = False

    # 2) 环境变量回退（.env 中显式设置仍生效，作为 DB 未覆盖时的兜底）
    if resolved is None and env_var:
        env_val = os.getenv(env_var)
        if env_val:
            resolved = env_val

    if resolved is None:
        resolved = default or ""

    if cacheable:
        with _setting_cache_lock:
            _setting_cache[cache_key] = (time.monotonic() + _SETTING_CACHE_TTL, resolved)
    return resolved


def set_setting(key: str, value: str) -> None:
    """写入（upsert）单个配置到 system_settings。"""
    with SessionLocal() as db:
        row = db.get(SystemSetting, key)
        if row is None:
            row = SystemSetting(key=key, value=value)
            db.add(row)
        else:
            row.value = value
        db.commit()
    invalidate_setting_cache(key)


def list_settings() -> dict:
    """返回按 section 分组的配置（机密字段脱敏），供前端渲染。"""
    out: dict = {}
    for sec, label in _SECTION_LABELS.items():
        out[sec] = {"label": label, "items": []}
    for s in SETTINGS_SCHEMA:
        val = get_setting(s["key"])
        masked = val
        if s["type"] == "secret" and val:
            masked = ("*" * max(0, len(val) - 4)) + val[-4:] if len(val) > 4 else "****"
        out.setdefault(s["section"], {"label": s["section"], "items": []})["items"].append({
            "key": s["key"],
            "label": s["label"],
            "type": s["type"],
            "value": masked,
            "raw_set": bool(val),
            "help": s.get("help", ""),
            "default": s.get("default", ""),
        })
    return out


def update_settings(items: dict) -> list[str]:
    """批量 upsert；仅接受 schema 内声明的 key，返回实际写入的 key 列表。

    写入前按 schema 声明的类型校验：类型不合法（如把 int 字段存成 'abc'）
    会跳过该 key 并返回被拒绝的 key（修复：坏配置值曾导致下次启动 int()/float()
    崩溃 → 服务 DoS）。
    """
    updated: list[str] = []
    for key, value in items.items():
        if key not in _SCHEMA_BY_KEY:
            continue
        s = _SCHEMA_BY_KEY[key]
        norm = "" if value is None else str(value)
        # 类型校验：非法值不写入，避免污染下游强转逻辑
        if not _validate_typed_value(s["type"], norm):
            _logger.warning("Rejected config value for %s: type=%s value=%r (invalid)", key, s["type"], norm)
            continue
        set_setting(key, norm)
        updated.append(key)
    if updated:
        invalidate_setting_cache()
    return updated


def _validate_typed_value(t: str, raw: str) -> bool:
    """校验字符串 raw 是否符合声明类型 t（用于写入前校验）。"""
    if raw == "":
        return True  # 允许清空
    if t == "int":
        try:
            int(raw)
            return True
        except (TypeError, ValueError):
            return False
    if t == "float":
        try:
            float(raw)
            return True
        except (TypeError, ValueError):
            return False
    if t == "bool":
        return raw.lower() in ("true", "1", "yes", "on", "false", "0", "no", "off")
    # string / secret：任意字符串均可
    return True


def coerce(key: str, raw: Optional[str]):
    """按 schema 声明的类型把字符串转换为目标类型（供消费者使用）。"""
    s = _SCHEMA_BY_KEY.get(key)
    t = s["type"] if s else "string"
    if raw is None:
        raw = s.get("default", "") if s else ""
    if t == "int":
        try:
            return int(raw)
        except (TypeError, ValueError):
            try:
                return int(s.get("default", 0)) if s else 0
            except (TypeError, ValueError):
                return 0
    if t == "float":
        try:
            return float(raw)
        except (TypeError, ValueError):
            try:
                return float(s.get("default", 0.0)) if s else 0.0
            except (TypeError, ValueError):
                return 0.0
    if t == "bool":
        return str(raw).lower() in ("true", "1", "yes", "on")
    return raw

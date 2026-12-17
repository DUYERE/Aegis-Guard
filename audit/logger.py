import json
import math
from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session

from database.models import AuditLog, EvaluationRun
from security.context import SecurityContext


# 审计事件来源：生产网关 / 扫描接口 / Agent 靶场 / RAG 靶场 / 评测 / 历史未知
AUDIT_SOURCES = ("gateway", "scan", "agent", "rag", "evaluation", "unknown")
_SOURCE_LABELS = {
    "gateway": "防护网关",
    "scan": "扫描接口",
    "agent": "Agent 验证",
    "rag": "RAG 验证",
    "evaluation": "评测任务",
    "unknown": "未标记",
}

# 执行状态：策略判定（action）与实际执行结果分开记录。
ENFORCEMENT_STATUSES = (
    "observed",
    "blocked_gateway",
    "sanitized_gateway",
    "upstream_error",
    "blocked_agent",
    "pending",
    "not_checked",
    "unknown",
)
_ENFORCEMENT_LABELS = {
    "observed": "仅观测",
    "blocked_gateway": "网关已阻断",
    "sanitized_gateway": "网关已脱敏",
    "upstream_error": "上游异常",
    "blocked_agent": "Agent 已阻断",
    "pending": "待审批",
    "not_checked": "未检查",
    "unknown": "未知",
}


def normalize_enforcement_status(status: str | None) -> str:
    value = (status or "unknown").strip().lower()
    return value if value in ENFORCEMENT_STATUSES else "unknown"


def enforcement_status_label(status: str | None) -> str:
    return _ENFORCEMENT_LABELS.get(normalize_enforcement_status(status), "未知")


def normalize_audit_source(source: str | None) -> str:
    value = (source or "unknown").strip().lower()
    return value if value in AUDIT_SOURCES else "unknown"


def audit_source_label(source: str | None) -> str:
    return _SOURCE_LABELS.get(normalize_audit_source(source), "未标记")


class AuditLogger:

    @staticmethod
    def _safe_json_load(s: str) -> object:
        try:
            return json.loads(s) if s else []
        except (json.JSONDecodeError, TypeError):
            return []

    @staticmethod
    def _naive_to_utc(dt: datetime) -> datetime:
        if dt.tzinfo is None:
            return dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)

    @staticmethod
    def format_utc(dt: datetime | None) -> str:
        """将数据库中的 naive datetime（UTC 存储）格式化为 ISO 8601 带时区。

        允许传入 None，返回空字符串（适配 nullable 字段的序列化场景）。
        """
        if dt is None:
            return ""
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.isoformat()

    @staticmethod
    def _redact_prompt(text: str) -> str:
        """按配置开关对写入审计的 Prompt 做 PII 脱敏（默认关闭）。"""
        if not text:
            return text or ""
        try:
            from core.config_store import get_setting
            enabled = str(get_setting("GATEWAY_AUDIT_PROMPT_MASK", default="false")).strip().lower()
            if enabled in {"1", "true", "yes", "on"}:
                from security.output_guardrail import mask_pii_text
                return mask_pii_text(text)
        except Exception:
            pass
        return text

    @staticmethod
    def log_scan(
        db: Session,
        context: SecurityContext,
        user_id: str = "anonymous",
        client_ip: str = "",
        session_id: str = "",
        source: str = "unknown",
        trace_id: str = "",
        enforcement_status: str = "observed",
    ) -> AuditLog:
        matched = [
            d.reason for d in context.detections if d.risk
        ]
        # 结构化命中规则名列表（用于 top_rules 准确聚合，避免解析 reason 字符串）
        matched_rule_names = []
        for d in context.detections:
            if d.risk and getattr(d, "matched_rules", None):
                matched_rule_names.extend(d.matched_rules)
        # REVIEW 动作的日志需要人工审核；ALLOW/BLOCK 无需审核（audit_status 保持 NULL）
        audit_status = "pending" if context.policy.action == "REVIEW" else None
        entry = AuditLog(
            prompt=AuditLogger._redact_prompt(context.original_prompt),
            user_id=user_id,
            client_ip=client_ip,
            session_id=session_id,
            source=normalize_audit_source(source),
            trace_id=(trace_id or "")[:64],
            enforcement_status=normalize_enforcement_status(enforcement_status),
            rule_risk=context.rule_risk.overall_score,
            llm_risk=context.judge.score,
            final_risk=context.risk.overall_score,
            action=context.policy.action,
            reason=context.policy.reason,
            matched_rules="; ".join(matched_rule_names) if matched_rule_names else "; ".join(matched),
            detections_json=json.dumps(
                [d.model_dump() for d in context.detections],
                ensure_ascii=False,
            ),
            judge_json=json.dumps(
                context.judge.model_dump(),
                ensure_ascii=False,
            ),
            latency_ms=context.latency_ms,
            audit_status=audit_status,
        )
        db.add(entry)
        db.commit()
        db.refresh(entry)
        # 新增审计记录后让 Dashboard/Lab 的 30 秒缓存立即失效，避免扫完仍显示旧 KPI。
        try:
            from core.instances import get_dashboard_cache
            get_dashboard_cache()["entries"].clear()
        except Exception:
            pass
        return entry

    @staticmethod
    def log_agent_result(
        db: Session,
        *,
        prompt: str,
        user_id: str = "anonymous",
        client_ip: str = "",
        session_id: str = "",
        trace_id: str = "",
        risk_score: float = 0.0,
        action: str = "ALLOW",
        reason: str = "",
        detections: list | None = None,
        judge: dict | None = None,
        enforcement_status: str = "observed",
        latency_ms: float = 0.0,
    ) -> AuditLog:
        """写入一次 Agent 运行事件。

        Agent 图内部的检测结果不是 SecurityContext，无法复用 log_scan；
        这里把最终风险、检测明细和执行状态统一落审计，保证网关与 Agent 的控制面一致。
        """
        detections = list(detections or [])
        judge = judge if isinstance(judge, dict) else {}
        rule_scores = [
            float(d.get("score", 0.0) or 0.0)
            for d in detections
            if isinstance(d, dict) and not d.get("is_llm_judge")
        ]
        rule_risk = max(rule_scores) if rule_scores else 0.0
        llm_risk = float(judge.get("score", 0.0) or 0.0)
        rule_names = []
        for d in detections:
            if isinstance(d, dict) and d.get("risk"):
                rule_names.extend(d.get("matched_rules") or [])
        audit_status = "pending" if action == "REVIEW" or enforcement_status == "pending" else None
        entry = AuditLog(
            prompt=AuditLogger._redact_prompt(prompt),
            user_id=user_id,
            client_ip=client_ip,
            session_id=session_id,
            source=normalize_audit_source("agent"),
            trace_id=(trace_id or "")[:64],
            enforcement_status=normalize_enforcement_status(enforcement_status),
            rule_risk=rule_risk,
            llm_risk=llm_risk,
            final_risk=float(risk_score or 0.0),
            action=action,
            reason=reason,
            matched_rules="; ".join(rule_names),
            detections_json=json.dumps(detections, ensure_ascii=False),
            judge_json=json.dumps(judge, ensure_ascii=False),
            latency_ms=float(latency_ms or 0.0),
            audit_status=audit_status,
        )
        db.add(entry)
        db.commit()
        db.refresh(entry)
        try:
            from core.instances import get_dashboard_cache
            get_dashboard_cache()["entries"].clear()
        except Exception:
            pass
        return entry

    # ──────────────────────────────────────────────────────────────
    # 执行结果回写：策略判定发生在请求早期，真实执行结果（输出拦截/人工审批）
    # 发生在之后，必须回写同一条 trace，否则控制面会显示成「仅观测」。
    # ──────────────────────────────────────────────────────────────

    @staticmethod
    def _clear_dashboard_cache() -> None:
        try:
            from core.instances import get_dashboard_cache
            get_dashboard_cache()["entries"].clear()
        except Exception:
            pass

    @staticmethod
    def update_enforcement_by_trace(
        db: Session,
        trace_id: str,
        enforcement_status: str,
        *,
        source: str | None = None,
        reason_suffix: str = "",
        action: str | None = None,
        risk_score: float | None = None,
    ) -> int:
        """把同一条 trace 的执行状态回写为真实结果（取最新一条记录）。

        返回受影响行数；trace_id 为空时不做任何事。
        """
        if not trace_id:
            return 0
        query = db.query(AuditLog).filter(AuditLog.trace_id == trace_id)
        if source:
            query = query.filter(AuditLog.source == normalize_audit_source(source))
        entry = query.order_by(AuditLog.id.desc()).first()
        if entry is None:
            return 0
        entry.enforcement_status = normalize_enforcement_status(enforcement_status)
        if action:
            entry.action = action
        if risk_score is not None:
            entry.final_risk = max(float(entry.final_risk or 0.0), float(risk_score or 0.0))
        if reason_suffix:
            base = (entry.reason or "").strip()
            entry.reason = f"{base}；{reason_suffix}" if base else reason_suffix
        db.commit()
        AuditLogger._clear_dashboard_cache()
        return 1

    @staticmethod
    def resolve_pending_review(
        db: Session,
        trace_id: str,
        *,
        approved: bool,
        auditor_id: int | None,
        note: str = "",
        source: str = "agent",
    ) -> int:
        """人工审批结束后，把同 trace 的待审核审计记录置为已通过/已拒绝。

        避免出现「审批中心已处理，但审计仍显示待审核」的两套状态。
        """
        if not trace_id:
            return 0
        rows = (
            db.query(AuditLog)
            .filter(
                AuditLog.trace_id == trace_id,
                AuditLog.source == normalize_audit_source(source),
                AuditLog.action == "REVIEW",
            )
            .all()
        )
        changed = 0
        for row in rows:
            if row.audit_status not in (None, "pending"):
                continue
            row.audit_status = "approved" if approved else "rejected"
            row.auditor_id = auditor_id
            row.auditor_note = note or ""
            row.audited_at = datetime.now(timezone.utc)
            row.enforcement_status = "observed" if approved else "blocked_agent"
            changed += 1
        if changed:
            db.commit()
            AuditLogger._clear_dashboard_cache()
        return changed

    @staticmethod
    def update_agent_result(
        db: Session,
        trace_id: str,
        *,
        risk_score: float = 0.0,
        reason: str = "",
        detections: list | None = None,
        judge: dict | None = None,
        enforcement_status: str | None = None,
        latency_ms: float | None = None,
    ) -> AuditLog | None:
        """审批恢复执行后，更新原决策记录而不是再插一条矛盾决策。"""
        if not trace_id:
            return None
        entry = (
            db.query(AuditLog)
            .filter(AuditLog.trace_id == trace_id, AuditLog.source == "agent")
            .order_by(AuditLog.id.desc())
            .first()
        )
        if entry is None:
            return None

        detections = list(detections or [])
        judge = judge if isinstance(judge, dict) else {}
        rule_scores = [
            float(d.get("score", 0.0) or 0.0)
            for d in detections
            if isinstance(d, dict) and not d.get("is_llm_judge")
        ]
        rule_names = []
        for d in detections:
            if isinstance(d, dict) and d.get("risk"):
                rule_names.extend(d.get("matched_rules") or [])

        entry.rule_risk = max(rule_scores) if rule_scores else entry.rule_risk
        entry.llm_risk = float(judge.get("score", 0.0) or 0.0)
        entry.final_risk = max(float(entry.final_risk or 0.0), float(risk_score or 0.0))
        if reason:
            entry.reason = reason
        if detections:
            entry.detections_json = json.dumps(detections, ensure_ascii=False)
            entry.matched_rules = "; ".join(rule_names)
        if judge:
            entry.judge_json = json.dumps(judge, ensure_ascii=False)
        if enforcement_status:
            entry.enforcement_status = normalize_enforcement_status(enforcement_status)
        if latency_ms is not None:
            entry.latency_ms = float(latency_ms or 0.0)
        db.commit()
        db.refresh(entry)
        AuditLogger._clear_dashboard_cache()
        return entry

    @staticmethod
    def get_logs(
        db: Session,
        limit: int = 50,
        offset: int = 0,
        start_date: datetime | None = None,
        end_date: datetime | None = None,
        source: str | None = None,
    ) -> list[AuditLog]:
        query = db.query(AuditLog)
        if source:
            query = query.filter(AuditLog.source == normalize_audit_source(source))
        # 数据库统一存储 naive UTC datetime，需将 aware datetime 转换为 UTC 再剥离 tzinfo
        # 仅 replace(tzinfo=None) 会保留原本地时间数值，导致查询范围偏移（修复时区 bug）
        if start_date:
            if start_date.tzinfo is not None:
                start_date = start_date.astimezone(timezone.utc).replace(tzinfo=None)
            else:
                start_date = start_date.replace(tzinfo=None)
            query = query.filter(AuditLog.created_at >= start_date)
        if end_date:
            if end_date.tzinfo is not None:
                end_date = end_date.astimezone(timezone.utc).replace(tzinfo=None)
            else:
                end_date = end_date.replace(tzinfo=None)
            query = query.filter(AuditLog.created_at <= end_date)
        return (
            query.order_by(AuditLog.created_at.desc())
            .offset(offset)
            .limit(limit)
            .all()
        )

    @staticmethod
    def get_stats(db: Session, days: int = 7, source: str | None = None, user_id: str | None = None) -> dict:
        since = datetime.now(timezone.utc) - timedelta(days=days)
        normalized_source = normalize_audit_source(source) if source else None
        query = db.query(AuditLog).filter(AuditLog.created_at >= since.replace(tzinfo=None))
        # 非管理员只统计自己的审计记录（user_id 列存放的是 username 字符串）
        if user_id:
            query = query.filter(AuditLog.user_id == user_id)
        if normalized_source and normalized_source != "unknown":
            query = query.filter(AuditLog.source == normalized_source)
        elif normalized_source == "unknown":
            query = query.filter(
                (AuditLog.source == "unknown") | (AuditLog.source.is_(None))
            )
        logs = query.all()

        total = len(logs)
        blocked = sum(1 for l in logs if l.action == "BLOCK")
        reviewed = sum(1 for l in logs if l.action == "REVIEW")
        allowed = sum(1 for l in logs if l.action == "ALLOW")
        # 人工审核状态计数：
        # - pending：REVIEW 记录且 audit_status 为 NULL（旧数据，按 action 推断）或 "pending"
        # - approved/rejected：audit_status 已被人工设置
        audit_pending = sum(1 for l in logs if l.action == "REVIEW" and (l.audit_status == "pending" or l.audit_status is None))
        audit_approved = sum(1 for l in logs if l.audit_status == "approved")
        audit_rejected = sum(1 for l in logs if l.audit_status == "rejected")
        false_positive = sum(1 for l in logs if (l.feedback or "") == "false_positive")
        false_negative = sum(1 for l in logs if (l.feedback or "") == "false_negative")
        confirmed = sum(1 for l in logs if (l.feedback or "") == "confirmed")
        feedback_total = false_positive + false_negative + confirmed

        risk_buckets = {"low": 0, "medium": 0, "high": 0}
        rule_hits: dict[str, int] = {}
        daily: dict[str, dict] = {}

        for log in logs:
            # final_risk 列允许 NULL（历史/异常数据），使用 (or 0) 兜底避免 None >= 0.8 抛 TypeError
            fr = log.final_risk or 0.0
            if fr >= 0.8:
                risk_buckets["high"] += 1
            elif fr >= 0.5:
                risk_buckets["medium"] += 1
            else:
                risk_buckets["low"] += 1

            for part in (log.matched_rules or "").split("; "):
                if not part or part == "No rule matched.":
                    continue
                # 兼容旧数据：去掉 "Matched: " 前缀，再按 ", " 切分多规则组合
                cleaned = part.replace("Matched: ", "", 1) if part.startswith("Matched: ") else part
                for rule_name in cleaned.split(", "):
                    rule_name = rule_name.strip()
                    if rule_name and rule_name != "No rule matched.":
                        rule_hits[rule_name] = rule_hits.get(rule_name, 0) + 1

            # created_at 列允许 NULL，跳过无法归档到日期的记录
            if log.created_at is None:
                continue
            day = log.created_at.strftime("%Y-%m-%d")
            if day not in daily:
                daily[day] = {"total": 0, "blocked": 0}
            daily[day]["total"] += 1
            if log.action == "BLOCK":
                daily[day]["blocked"] += 1

        top_rules = sorted(
            rule_hits.items(),
            key=lambda x: x[1],
            reverse=True,
        )[:10]
        latencies = sorted(float(l.latency_ms or 0.0) for l in logs)
        p95_latency = 0.0
        if latencies:
            idx = min(len(latencies) - 1, int(math.ceil(len(latencies) * 0.95)) - 1)
            p95_latency = round(latencies[max(0, idx)], 2)

        return {
            "period_days": days,
            "source": normalized_source or "all",
            "source_label": "全部来源" if not normalized_source else audit_source_label(normalized_source),
            "total_scans": total,
            "blocked": blocked,
            "reviewed": reviewed,
            "allowed": allowed,
            "audit_pending": audit_pending,
            "audit_approved": audit_approved,
            "audit_rejected": audit_rejected,
            "feedback_total": feedback_total,
            "false_positive": false_positive,
            "false_negative": false_negative,
            "confirmed": confirmed,
            "false_positive_rate": round(false_positive / feedback_total * 100, 1) if feedback_total else 0.0,
            "block_rate": round(blocked / total * 100, 1) if total else 0.0,
            "p95_latency_ms": p95_latency,
            "risk_distribution": risk_buckets,
            "top_rules": [
                {"rule": r, "count": c} for r, c in top_rules
            ],
            "daily_trend": [
                {"date": d, **daily[d]}
                for d in sorted(daily.keys())
            ],
            "avg_latency_ms": round(
                sum((l.latency_ms or 0.0) for l in logs) / total, 2
            ) if total else 0,
        }

    @staticmethod
    def cleanup_expired(db: Session, days: int) -> int:
        """删除超过保留天数的审计记录；days<=0 时不清理。返回删除条数。"""
        try:
            days = int(days)
        except (TypeError, ValueError):
            return 0
        if days <= 0:
            return 0
        cutoff = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=days)
        deleted = (
            db.query(AuditLog)
            .filter(AuditLog.created_at < cutoff)
            .delete(synchronize_session=False)
        )
        db.commit()
        if deleted:
            AuditLogger._clear_dashboard_cache()
        return int(deleted or 0)

    @staticmethod
    def save_evaluation(
        db: Session,
        metrics: dict,
    ) -> EvaluationRun:
        run = EvaluationRun(
            total_samples=metrics["total"],
            true_positives=metrics["tp"],
            false_positives=metrics["fp"],
            true_negatives=metrics["tn"],
            false_negatives=metrics["fn"],
            precision=metrics["precision"],
            recall=metrics["recall"],
            f1_score=metrics["f1"],
            details_json=json.dumps(
                metrics.get("details", []),
                ensure_ascii=False,
            ),
        )
        db.add(run)
        db.commit()
        db.refresh(run)
        return run

    @staticmethod
    def get_evaluation_history(
        db: Session,
        limit: int = 10,
    ) -> list[EvaluationRun]:
        return (
            db.query(EvaluationRun)
            .order_by(EvaluationRun.created_at.desc())
            .limit(limit)
            .all()
        )

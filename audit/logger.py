import json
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
    def log_scan(
        db: Session,
        context: SecurityContext,
        user_id: str = "anonymous",
        client_ip: str = "",
        session_id: str = "",
        source: str = "unknown",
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
            prompt=context.original_prompt,
            user_id=user_id,
            client_ip=client_ip,
            session_id=session_id,
            source=normalize_audit_source(source),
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
    def get_stats(db: Session, days: int = 7, source: str | None = None) -> dict:
        since = datetime.now(timezone.utc) - timedelta(days=days)
        normalized_source = normalize_audit_source(source) if source else None
        query = db.query(AuditLog).filter(AuditLog.created_at >= since.replace(tzinfo=None))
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

"""数据导出模块：审计日志 CSV/JSON 导出，评测报告 PDF 导出。"""

import csv
import io
import json
from datetime import datetime, timezone

from sqlalchemy.orm import Session
from database.models import AuditLog


from audit.logger import AuditLogger, normalize_audit_source


def _sanitize_csv_cell(value) -> str:
    """防 CSV 公式注入：将以 = + - @ \\t \\r 开头的单元格前置单引号。

    用户可控的 prompt / reason / matched_rules 等字段可能包含公式 payload，
    在 Excel/WPS 中打开时会被自动执行（CSV Injection / Formula Injection），
    可能导致远程命令执行或数据外泄。
    """
    if isinstance(value, str) and value and value[0] in ('=', '+', '-', '@', '\t', '\r'):
        return "'" + value
    return value


class DataExporter:
    """审计日志和评测报告导出器。"""

    @staticmethod
    def export_audit_csv(
        db: Session,
        start_date: datetime | None = None,
        end_date: datetime | None = None,
        limit: int = 10000,
        source: str | None = None,
        q: str | None = None,
    ) -> tuple[str, bytes]:
        """导出审计日志为 CSV 格式。返回 (filename, content)。"""
        query = db.query(AuditLog)
        if start_date:
            query = query.filter(AuditLog.created_at >= start_date)
        if end_date:
            query = query.filter(AuditLog.created_at <= end_date)
        if q and q.strip():
            query = query.filter(AuditLog.prompt.contains(q.strip()))
        if source:
            if source == "unknown":
                query = query.filter((AuditLog.source == "unknown") | (AuditLog.source.is_(None)))
            else:
                query = query.filter(AuditLog.source == source)

        logs = query.order_by(AuditLog.created_at.desc()).limit(limit).all()

        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow([
            "ID", "时间", "来源", "Prompt", "用户ID", "IP", "会话ID",
            "规则风险", "LLM风险", "综合风险", "操作", "原因", "匹配规则", "延迟(ms)",
        ])
        for log in logs:
            # 对用户可控字段做 CSV 公式注入防护
            writer.writerow([
                log.id,
                AuditLogger.format_utc(log.created_at) if log.created_at else "",
                normalize_audit_source(log.source),
                _sanitize_csv_cell(log.prompt),
                _sanitize_csv_cell(log.user_id),
                _sanitize_csv_cell(log.client_ip),
                _sanitize_csv_cell(log.session_id),
                log.rule_risk,
                log.llm_risk,
                log.final_risk,
                log.action,
                _sanitize_csv_cell(log.reason),
                _sanitize_csv_cell(log.matched_rules),
                log.latency_ms,
            ])

        timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        filename = f"audit_export_{timestamp}.csv"
        return filename, output.getvalue().encode("utf-8-sig")

    @staticmethod
    def export_audit_json(
        db: Session,
        start_date: datetime | None = None,
        end_date: datetime | None = None,
        limit: int = 10000,
        source: str | None = None,
        q: str | None = None,
    ) -> tuple[str, bytes]:
        """导出审计日志为 JSON 格式。"""
        query = db.query(AuditLog)
        if start_date:
            query = query.filter(AuditLog.created_at >= start_date)
        if end_date:
            query = query.filter(AuditLog.created_at <= end_date)
        if q and q.strip():
            query = query.filter(AuditLog.prompt.contains(q.strip()))
        if source:
            if source == "unknown":
                query = query.filter((AuditLog.source == "unknown") | (AuditLog.source.is_(None)))
            else:
                query = query.filter(AuditLog.source == source)

        logs = query.order_by(AuditLog.created_at.desc()).limit(limit).all()

        items = []
        for log in logs:
            items.append({
                "id": log.id,
                "time": AuditLogger.format_utc(log.created_at) if log.created_at else "",
                "source": normalize_audit_source(log.source),
                "prompt": log.prompt,
                "user_id": log.user_id,
                "client_ip": log.client_ip,
                "session_id": log.session_id,
                "rule_risk": log.rule_risk,
                "llm_risk": log.llm_risk,
                "final_risk": log.final_risk,
                "action": log.action,
                "reason": log.reason,
                "matched_rules": log.matched_rules,
                "latency_ms": log.latency_ms,
            })

        timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        filename = f"audit_export_{timestamp}.json"
        content = json.dumps(items, ensure_ascii=False, indent=2)
        return filename, content.encode("utf-8")

    @staticmethod
    def export_evaluation_report(
        metrics: dict,
    ) -> tuple[str, bytes]:
        """导出评测报告为 JSON 格式。"""
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        filename = f"evaluation_report_{timestamp}.json"

        report = {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "summary": {
                "total": metrics.get("total", 0),
                "tp": metrics.get("tp", 0),
                "fp": metrics.get("fp", 0),
                "tn": metrics.get("tn", 0),
                "fn": metrics.get("fn", 0),
                "precision": metrics.get("precision", 0),
                "recall": metrics.get("recall", 0),
                "f1": metrics.get("f1", 0),
            },
            "by_category": metrics.get("by_category", {}),
            "details": metrics.get("details", []),
            "deepeval": metrics.get("deepeval"),
        }
        content = json.dumps(report, ensure_ascii=False, indent=2)
        return filename, content.encode("utf-8")

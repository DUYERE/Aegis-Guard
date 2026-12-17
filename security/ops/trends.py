"""安全评分趋势分析模块，按周/月统计风险趋势。"""

import math
from datetime import datetime, timedelta, timezone
from collections import defaultdict

from sqlalchemy import or_
from sqlalchemy.orm import Session
from database.models import AuditLog


class TrendAnalyzer:
    """安全态势分析器，生成趋势报告。"""

    MIN_SAMPLE_SIZE = 5

    @staticmethod
    def _apply_source(query, source: str | None):
        """按审计来源过滤；unknown 同时兼容历史 NULL 数据。"""
        if not source or source == "all":
            return query
        if source == "unknown":
            return query.filter(or_(AuditLog.source.is_(None), AuditLog.source == "unknown"))
        return query.filter(AuditLog.source == source)

    @staticmethod
    def weekly_trend(db: Session, weeks: int = 12, source: str | None = None) -> dict:
        """过去 N 周的风险趋势。"""
        since = datetime.now(timezone.utc) - timedelta(weeks=weeks)
        query = db.query(AuditLog).filter(AuditLog.created_at >= since.replace(tzinfo=None))
        logs = TrendAnalyzer._apply_source(query, source).all()

        weeks_data: dict[str, dict] = defaultdict(
            lambda: {"total": 0, "blocked": 0, "risk_sum": 0.0, "latency_sum": 0.0}
        )

        for log in logs:
            # %W 是「周一为周首」但不属于 ISO 8601，跨年会把 12 月末算成上一年的第 00 周；
            # 统一用 isocalendar，保证 2026-12-14 显示为 2026-W51。
            try:
                iso = log.created_at.isocalendar()
                week_key = f"{iso[0]}-W{iso[1]:02d}"
            except AttributeError:
                week_key = log.created_at.strftime("%Y-W%W")
            week = weeks_data[week_key]
            week["total"] += 1
            if log.action == "BLOCK":
                week["blocked"] += 1
            week["risk_sum"] += log.final_risk or 0.0
            week["latency_sum"] += log.latency_ms or 0.0

        trend = []
        for week_key in sorted(weeks_data.keys()):
            w = weeks_data[week_key]
            total = w["total"]
            trend.append({
                "week": week_key,
                "total_scans": total,
                "blocked": w["blocked"],
                "block_rate": round(w["blocked"] / total * 100, 1) if total else 0,
                "avg_risk": round(w["risk_sum"] / total, 3) if total else 0,
                "avg_latency_ms": round(w["latency_sum"] / total, 1) if total else 0,
            })

        return {
            "period": f"{weeks} weeks",
            "trend": trend,
            "current": trend[-1] if trend else None,
        }

    @staticmethod
    def monthly_trend(db: Session, months: int = 12, source: str | None = None) -> dict:
        """过去 N 月的风险趋势。"""
        since = datetime.now(timezone.utc) - timedelta(days=months * 30)
        query = db.query(AuditLog).filter(AuditLog.created_at >= since.replace(tzinfo=None))
        logs = TrendAnalyzer._apply_source(query, source).all()

        months_data: dict[str, dict] = defaultdict(
            lambda: {"total": 0, "blocked": 0, "risk_sum": 0.0, "latency_sum": 0.0}
        )

        for log in logs:
            month_key = log.created_at.strftime("%Y-%m")
            m = months_data[month_key]
            m["total"] += 1
            if log.action == "BLOCK":
                m["blocked"] += 1
            m["risk_sum"] += log.final_risk or 0.0
            m["latency_sum"] += log.latency_ms or 0.0

        trend = []
        for month_key in sorted(months_data.keys()):
            m = months_data[month_key]
            total = m["total"]
            trend.append({
                "month": month_key,
                "total_scans": total,
                "blocked": m["blocked"],
                "block_rate": round(m["blocked"] / total * 100, 1) if total else 0,
                "avg_risk": round(m["risk_sum"] / total, 3) if total else 0,
                "avg_latency_ms": round(m["latency_sum"] / total, 1) if total else 0,
            })

        return {
            "period": f"{months} months",
            "trend": trend,
            "current": trend[-1] if trend else None,
        }

    @staticmethod
    def daily_heatmap(db: Session, days: int = 90, source: str | None = None) -> list[dict]:
        """生成每日风险热力图数据。"""
        since = datetime.now(timezone.utc) - timedelta(days=days)
        query = db.query(AuditLog).filter(AuditLog.created_at >= since.replace(tzinfo=None))
        logs = TrendAnalyzer._apply_source(query, source).all()

        daily: dict[str, dict] = defaultdict(
            lambda: {"count": 0, "risk_sum": 0.0}
        )

        for log in logs:
            day = log.created_at.strftime("%Y-%m-%d")
            daily[day]["count"] += 1
            daily[day]["risk_sum"] += log.final_risk or 0.0

        heatmap = []
        for day in sorted(daily.keys()):
            d = daily[day]
            heatmap.append({
                "date": day,
                "count": d["count"],
                "avg_risk": round(d["risk_sum"] / d["count"], 3) if d["count"] else 0,
            })

        return heatmap

    @staticmethod
    def security_score(db: Session, days: int = 30, source: str | None = None) -> dict:
        """可解释的安全态势指标（不再输出黑盒综合评分）。

        返回拦截率、人工标注误报率、P95 延迟等可逐项追溯的指标，
        避免「拦截率越高扣分越多」这类不可解释的评分误导决策。
        """
        since = datetime.now(timezone.utc) - timedelta(days=days)
        query = db.query(AuditLog).filter(AuditLog.created_at >= since.replace(tzinfo=None))
        logs = TrendAnalyzer._apply_source(query, source).all()

        total = len(logs)
        if not logs:
            return {
                "period_days": days,
                "total_scans": 0,
                "blocked": 0,
                "block_rate": 0.0,
                "reviewed": 0,
                "sanitized": 0,
                "avg_risk": 0.0,
                "avg_latency_ms": 0.0,
                "p95_latency_ms": 0.0,
                "feedback_total": 0,
                "false_positive": 0,
                "false_negative": 0,
                "confirmed": 0,
                "false_positive_rate": None,
                "source": source or "all",
                "sample_size": 0,
                "sample_sufficient": False,
                "summary": "所选时间范围内暂无数据",
            }

        blocked = sum(
            1
            for l in logs
            if l.action == "BLOCK" or (l.enforcement_status or "").startswith("blocked")
        )
        reviewed = sum(1 for l in logs if l.action == "REVIEW")
        sanitized = sum(1 for l in logs if (l.enforcement_status or "") == "sanitized_gateway")
        avg_risk = sum((l.final_risk or 0.0) for l in logs) / total
        latencies = sorted(float(l.latency_ms or 0.0) for l in logs)
        avg_latency = sum(latencies) / total
        p95_idx = min(total - 1, max(0, math.ceil(total * 0.95) - 1))
        p95_latency = latencies[p95_idx]
        false_positive = sum(1 for l in logs if (l.feedback or "") == "false_positive")
        false_negative = sum(1 for l in logs if (l.feedback or "") == "false_negative")
        confirmed = sum(1 for l in logs if (l.feedback or "") == "confirmed")
        feedback_total = false_positive + false_negative + confirmed
        fp_rate = round(false_positive / feedback_total * 100, 1) if feedback_total else None
        block_rate = round(blocked / total * 100, 1)
        sample_sufficient = total >= TrendAnalyzer.MIN_SAMPLE_SIZE
        fp_label = f"{fp_rate}%" if fp_rate is not None else "暂无标注"
        summary = (
            f"近{days}天共 {total} 次请求，阻断 {blocked} 次（{block_rate}%），"
            f"平均风险 {avg_risk:.2f}，P95 延迟 {p95_latency:.0f}ms，"
            f"人工标注 {feedback_total} 条（误报率 {fp_label}）"
        )
        return {
            "period_days": days,
            "total_scans": total,
            "blocked": blocked,
            "block_rate": block_rate,
            "reviewed": reviewed,
            "sanitized": sanitized,
            "avg_risk": round(avg_risk, 3),
            "avg_latency_ms": round(avg_latency, 1),
            "p95_latency_ms": round(p95_latency, 1),
            "feedback_total": feedback_total,
            "false_positive": false_positive,
            "false_negative": false_negative,
            "confirmed": confirmed,
            "false_positive_rate": fp_rate,
            "source": source or "all",
            "sample_size": total,
            "sample_sufficient": sample_sufficient,
            "summary": summary,
        }

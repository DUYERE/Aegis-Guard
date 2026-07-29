"""安全评分趋势分析模块，按周/月统计风险趋势。"""

from datetime import datetime, timedelta, timezone
from collections import defaultdict

from sqlalchemy.orm import Session
from sqlalchemy import func
from database.models import AuditLog


class TrendAnalyzer:
    """安全态势分析器，生成趋势报告。"""

    @staticmethod
    def weekly_trend(db: Session, weeks: int = 12) -> dict:
        """过去 N 周的风险趋势。"""
        since = datetime.now(timezone.utc) - timedelta(weeks=weeks)
        logs = (
            db.query(AuditLog)
            .filter(AuditLog.created_at >= since.replace(tzinfo=None))
            .all()
        )

        weeks_data: dict[str, dict] = defaultdict(
            lambda: {"total": 0, "blocked": 0, "risk_sum": 0.0, "latency_sum": 0.0}
        )

        for log in logs:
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
    def monthly_trend(db: Session, months: int = 12) -> dict:
        """过去 N 月的风险趋势。"""
        since = datetime.now(timezone.utc) - timedelta(days=months * 30)
        logs = (
            db.query(AuditLog)
            .filter(AuditLog.created_at >= since.replace(tzinfo=None))
            .all()
        )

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
    def daily_heatmap(db: Session, days: int = 90) -> list[dict]:
        """生成每日风险热力图数据。"""
        since = datetime.now(timezone.utc) - timedelta(days=days)
        logs = (
            db.query(AuditLog)
            .filter(AuditLog.created_at >= since.replace(tzinfo=None))
            .all()
        )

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
    def security_score(db: Session, days: int = 30) -> dict:
        """综合安全评分（0-100）。"""
        since = datetime.now(timezone.utc) - timedelta(days=days)
        logs = (
            db.query(AuditLog)
            .filter(AuditLog.created_at >= since.replace(tzinfo=None))
            .all()
        )

        if not logs:
            return {"score": 100, "grade": "A", "summary": "无数据"}

        total = len(logs)
        blocked = sum(1 for l in logs if l.action == "BLOCK")
        avg_risk = sum((l.final_risk or 0.0) for l in logs) / total

        # 评分公式：基础 100 分，扣分项
        score = 100.0
        score -= avg_risk * 30  # 平均风险扣分
        score -= (blocked / total) * 20  # 拦截率扣分（越高说明攻击越多）

        score = max(0, min(100, round(score, 1)))

        if score >= 90:
            grade = "A"
        elif score >= 75:
            grade = "B"
        elif score >= 60:
            grade = "C"
        elif score >= 40:
            grade = "D"
        else:
            grade = "F"

        return {
            "score": score,
            "grade": grade,
            "period_days": days,
            "total_scans": total,
            "blocked": blocked,
            "avg_risk": round(avg_risk, 3),
            "summary": (
                f"安全评分 {score}/100 ({grade}级)，"
                f"近{days}天共 {total} 次扫描，拦截 {blocked} 次"
            ),
        }
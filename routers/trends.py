"""安全趋势路由：/trends/*。"""
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from audit.logger import AUDIT_SOURCES, audit_source_label
from database.models import get_db
from security.ops.trends import TrendAnalyzer
from security.user_auth import require_login, User

router = APIRouter(prefix="/trends", tags=["trends"])


def _parse_source(source: Optional[str]) -> Optional[str]:
    """校验趋势来源参数；all / 空值表示全量。"""
    if not source or source.lower() == "all":
        return None
    normalized = source.strip().lower()
    if normalized not in AUDIT_SOURCES:
        raise HTTPException(
            status_code=400,
            detail=f"source 参数必须为 {'/'.join(AUDIT_SOURCES)} 或 all",
        )
    return normalized


def _source_meta(source: Optional[str]) -> dict:
    return {
        "source": source or "all",
        "source_label": "全部来源" if not source else audit_source_label(source),
    }


@router.get("/score")
def security_score(
    db: Session = Depends(get_db),
    _user: User = Depends(require_login),
    days: int = Query(30, ge=1, le=365),
    source: Optional[str] = Query(None, description="审计来源：gateway/scan/agent/rag/evaluation/unknown/all"),
):
    source_filter = _parse_source(source)
    data = TrendAnalyzer.security_score(db, days=days, source=source_filter)
    data.update(_source_meta(source_filter))
    return data


@router.get("/weekly")
def weekly_trend(
    db: Session = Depends(get_db),
    _user: User = Depends(require_login),
    weeks: int = Query(12, ge=1, le=52),
    source: Optional[str] = Query(None, description="审计来源：gateway/scan/agent/rag/evaluation/unknown/all"),
):
    source_filter = _parse_source(source)
    data = TrendAnalyzer.weekly_trend(db, weeks=weeks, source=source_filter)
    data.update(_source_meta(source_filter))
    return data


@router.get("/monthly")
def monthly_trend(
    db: Session = Depends(get_db),
    _user: User = Depends(require_login),
    months: int = Query(12, ge=1, le=60),
    source: Optional[str] = Query(None, description="审计来源：gateway/scan/agent/rag/evaluation/unknown/all"),
):
    source_filter = _parse_source(source)
    data = TrendAnalyzer.monthly_trend(db, months=months, source=source_filter)
    data.update(_source_meta(source_filter))
    return data


@router.get("/heatmap")
def daily_heatmap(
    db: Session = Depends(get_db),
    _user: User = Depends(require_login),
    days: int = Query(90, ge=1, le=365),
    source: Optional[str] = Query(None, description="审计来源：gateway/scan/agent/rag/evaluation/unknown/all"),
):
    source_filter = _parse_source(source)
    return {
        "heatmap": TrendAnalyzer.daily_heatmap(db, days=days, source=source_filter),
        **_source_meta(source_filter),
    }

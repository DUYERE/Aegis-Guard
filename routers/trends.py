"""安全趋势路由：/trends/*。"""
from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from database.models import get_db
from security.ops.trends import TrendAnalyzer
from security.user_auth import require_login, User

router = APIRouter(prefix="/trends", tags=["trends"])


@router.get("/score")
def security_score(db: Session = Depends(get_db), _user: User = Depends(require_login), days: int = Query(30, ge=1, le=365)):
    return TrendAnalyzer.security_score(db, days=days)


@router.get("/weekly")
def weekly_trend(db: Session = Depends(get_db), _user: User = Depends(require_login), weeks: int = Query(12, ge=1, le=52)):
    return TrendAnalyzer.weekly_trend(db, weeks=weeks)


@router.get("/monthly")
def monthly_trend(db: Session = Depends(get_db), _user: User = Depends(require_login), months: int = Query(12, ge=1, le=60)):
    return TrendAnalyzer.monthly_trend(db, months=months)


@router.get("/heatmap")
def daily_heatmap(db: Session = Depends(get_db), _user: User = Depends(require_login), days: int = Query(90, ge=1, le=365)):
    return {"heatmap": TrendAnalyzer.daily_heatmap(db, days=days)}

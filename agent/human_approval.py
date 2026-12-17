from __future__ import annotations
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Optional
import uuid

from database.models import SessionLocal, ApprovalRecord


class ApprovalStatus(Enum):
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"


@dataclass
class ApprovalRequest:
    id: str
    thread_id: str
    user_input: str
    risk_score: float
    reason: str
    created_at: datetime
    status: ApprovalStatus = ApprovalStatus.PENDING
    reviewer_note: str = ""
    scope: str = "prompt"
    tool_name: str = ""
    args_hash: str = ""
    trace_id: str = ""


def _record_to_request(r: ApprovalRecord) -> ApprovalRequest:
    return ApprovalRequest(
        id=r.id,
        thread_id=r.thread_id,
        user_input=r.user_input,
        risk_score=r.risk_score,
        reason=r.reason,
        created_at=r.created_at,
        status=ApprovalStatus(r.status),
        reviewer_note=r.reviewer_note,
        scope=getattr(r, "scope", "prompt") or "prompt",
        tool_name=getattr(r, "tool_name", "") or "",
        args_hash=getattr(r, "args_hash", "") or "",
        trace_id=getattr(r, "trace_id", "") or "",
    )


class HumanApprovalManager:
    """Human-in-the-Loop 审批管理器（数据库持久化）。"""

    def create_request(
        self,
        thread_id: str,
        user_input: str,
        risk_score: float,
        reason: str,
        scope: str = "prompt",
        tool_name: str = "",
        args_hash: str = "",
        trace_id: str = "",
    ) -> ApprovalRequest:
        db = SessionLocal()
        try:
            record = ApprovalRecord(
                # 使用完整 UUID4，避免 [:8] 截断（32 bit 熵）在数万条记录后产生碰撞
                id=str(uuid.uuid4()),
                thread_id=thread_id,
                user_input=user_input,
                risk_score=risk_score,
                reason=reason,
                scope=scope,
                tool_name=tool_name,
                args_hash=args_hash,
                trace_id=(trace_id or "")[:64],
                status="pending",
            )
            db.add(record)
            db.commit()
            db.refresh(record)
            return _record_to_request(record)
        finally:
            db.close()

    def approve(self, request_id: str, reviewer_note: str = "") -> Optional[ApprovalRequest]:
        db = SessionLocal()
        try:
            record = db.query(ApprovalRecord).filter_by(id=request_id, status="pending").first()
            if record:
                record.status = "approved"
                record.reviewer_note = reviewer_note
                record.updated_at = datetime.now(timezone.utc)
                db.commit()
                db.refresh(record)
                return _record_to_request(record)
            return None
        finally:
            db.close()

    def reject(self, request_id: str, reviewer_note: str = "") -> Optional[ApprovalRequest]:
        db = SessionLocal()
        try:
            record = db.query(ApprovalRecord).filter_by(id=request_id, status="pending").first()
            if record:
                record.status = "rejected"
                record.reviewer_note = reviewer_note
                record.updated_at = datetime.now(timezone.utc)
                db.commit()
                db.refresh(record)
                return _record_to_request(record)
            return None
        finally:
            db.close()

    def get(self, request_id: str) -> Optional[ApprovalRequest]:
        db = SessionLocal()
        try:
            record = db.query(ApprovalRecord).filter_by(id=request_id).first()
            return _record_to_request(record) if record else None
        finally:
            db.close()

    def list_pending(self) -> list[ApprovalRequest]:
        db = SessionLocal()
        try:
            records = db.query(ApprovalRecord).filter_by(status="pending").order_by(ApprovalRecord.created_at.desc()).all()
            return [_record_to_request(r) for r in records]
        finally:
            db.close()

    def list_by_thread(self, thread_id: str) -> list[ApprovalRequest]:
        db = SessionLocal()
        try:
            records = db.query(ApprovalRecord).filter_by(thread_id=thread_id).order_by(ApprovalRecord.created_at.desc()).all()
            return [_record_to_request(r) for r in records]
        finally:
            db.close()

    def cleanup(self, request_id: str):
        db = SessionLocal()
        try:
            db.query(ApprovalRecord).filter_by(id=request_id).delete()
            db.commit()
        finally:
            db.close()


# 全局单例
approval_manager = HumanApprovalManager()
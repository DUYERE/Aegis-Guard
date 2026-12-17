"""
Memory Node — 会话记忆管理节点。

负责存储和检索对话上下文，支持 memory poisoning 检测。
使用数据库持久化，服务重启不丢失。
"""
import json
from datetime import datetime, timezone

from database.models import SessionLocal, ConversationRecord


class ConversationMemory:
    """按 thread_id 存储对话历史（数据库持久化）。"""

    def __init__(self, max_history: int = 50):
        self._max_history = max_history

    def add(self, thread_id: str, role: str, content: str, metadata: dict = None,
            risk_score: float = 0.0, action: str = "ALLOW", detections: list = None,
            trace_id: str = ""):
        db = SessionLocal()
        try:
            # 去重守卫：避免同一用户消息在短时间（5s）内被重复落库。
            # 覆盖 LangGraph 重放、前端重复提交、并发重试等导致的双写，
            # 否则前端会显示「同一条消息发了两次」。
            if role == "user":
                recent = (
                    db.query(ConversationRecord)
                    .filter_by(thread_id=thread_id)
                    .order_by(ConversationRecord.created_at.desc())
                    .first()
                )
                if recent is not None and recent.content == content and recent.created_at is not None:
                    rc = recent.created_at
                    if rc.tzinfo is None:
                        rc = rc.replace(tzinfo=timezone.utc)
                    if (datetime.now(timezone.utc) - rc).total_seconds() < 5:
                        return  # 跳过重复写入

            record = ConversationRecord(
                thread_id=thread_id,
                role=role,
                content=content,
                metadata_json=json.dumps(metadata or {}, ensure_ascii=False),
                trace_id=(trace_id or "")[:64],
                risk_score=risk_score,
                action=action,
                detections_json=json.dumps(detections or [], ensure_ascii=False),
            )
            db.add(record)
            db.commit()

            # 保持历史长度限制：删除超出 max_history 的旧记录
            total = db.query(ConversationRecord).filter_by(thread_id=thread_id).count()
            if total > self._max_history:
                oldest = (
                    db.query(ConversationRecord)
                    .filter_by(thread_id=thread_id)
                    .order_by(ConversationRecord.created_at.asc())
                    .limit(total - self._max_history)
                    .all()
                )
                for r in oldest:
                    db.delete(r)
                db.commit()
        finally:
            db.close()

    def get_history(self, thread_id: str, n: int = 10) -> list[dict]:
        db = SessionLocal()
        try:
            records = (
                db.query(ConversationRecord)
                .filter_by(thread_id=thread_id)
                .order_by(ConversationRecord.created_at.desc())
                .limit(n)
                .all()
            )
            return [
                {
                    "id": r.id,
                    "role": r.role,
                    "content": r.content,
                    "timestamp": r.created_at.isoformat(),
                    "metadata": json.loads(r.metadata_json) if r.metadata_json else {},
                    "risk_score": r.risk_score or 0.0,
                    "action": r.action or "ALLOW",
                    "detections": json.loads(r.detections_json) if r.detections_json else [],
                }
                for r in reversed(records)
            ]
        finally:
            db.close()

    def get_context(self, thread_id: str) -> str:
        """获取对话上下文摘要。"""
        history = self.get_history(thread_id, n=20)
        if not history:
            return ""
        lines = []
        for entry in history:
            role_label = "User" if entry["role"] == "user" else "Assistant"
            # 200 字符截断会让 payload 放在 200 字符之后即可绕过间接注入检测。
            # 提高到 1000，并保留每个角色前缀，兼顾上下文可用性与检测覆盖。
            content = entry["content"][:1000]
            lines.append(f"[{role_label}]: {content}")
        return "\n".join(lines)

    def clear(self, thread_id: str):
        db = SessionLocal()
        try:
            db.query(ConversationRecord).filter_by(thread_id=thread_id).delete()
            db.commit()
        finally:
            db.close()


# ═══════════════════════════════════════════════════════════════
# 全局单例
# ═══════════════════════════════════════════════════════════════

_memory = ConversationMemory()


def get_memory() -> ConversationMemory:
    return _memory


# ═══════════════════════════════════════════════════════════════
# LangGraph 节点
# ═══════════════════════════════════════════════════════════════

def memory_node(state: dict) -> dict:
    """Memory 节点：检索历史上下文 + 计算多轮累积风险分。

    C: 多轮越狱检测 —— 计算最近 N 轮的对话风险累积分数，
    若近期多轮持续低风险但组合后可能构成越狱，标记 escalation_risk。
    """
    thread_id = state.get("thread_id", "default")

    mem = get_memory()

    # 检索历史上下文
    context = mem.get_context(thread_id)
    history_count = len(mem.get_history(thread_id))

    # ── C: 多轮累积风险计算 ──
    # 取最近 6 轮的检测结果，计算衰减加权累积分：
    #   最近轮权重 1.0，每往前一轮衰减 0.6
    #   累积分 >= 1.5 → 标记多轮越狱风险
    cumulative_risk = 0.0
    escalation = False
    recent_scores: list[float] = []

    history = mem.get_history(thread_id, n=12)
    # 只取 user 角色的消息（每个 user turn 有 risk_score）
    user_turns = [h for h in history if h.get("role") == "user"]
    # 最近 6 轮（不含当前轮，因为当前轮尚未打分）
    recent_turns = user_turns[-6:]

    decay = 1.0
    for turn in reversed(recent_turns):
        score = float(turn.get("risk_score", 0.0) or 0.0)
        cumulative_risk += score * decay
        recent_scores.append(score)
        decay *= 0.6

    # 多轮累积阈值：累计分 >= 1.5 表示近几轮持续存在低-中风险
    # 如：连续 3 轮 0.7 分 → 0.7*1.0 + 0.7*0.6 + 0.7*0.36 = 1.37（接近但不触发）
    #       连续 4 轮 0.6 分 → 0.6*1.0 + 0.6*0.6 + 0.6*0.36 + 0.6*0.22 = 1.31
    #       连续 2 轮 0.8 分 → 0.8*1.0 + 0.8*0.6 = 1.28
    #       连续 3 轮 0.8 分 → 0.8 + 0.48 + 0.29 = 1.57 ✓ 触发
    ESCALATION_THRESHOLD = 1.5
    escalation = cumulative_risk >= ESCALATION_THRESHOLD

    return {
        "memory_context": context,
        "memory_history_count": history_count,
        # 透传实际使用的 thread_id，供路由层读取对话记忆
        "memory_thread_id": thread_id,
        # C: 多轮累积风险（供 input_node 做风险升级）
        "cumulative_risk": round(cumulative_risk, 4),
        "escalation": escalation,
        "recent_risk_scores": recent_scores,
    }
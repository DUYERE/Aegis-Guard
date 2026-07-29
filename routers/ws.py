"""WebSocket 实时监控路由：/ws/live。

鉴权：通过 query 参数 token 携带 JWT，未通过则关闭连接（code 4401）。
"""
import logging

from fastapi import APIRouter, WebSocket, WebSocketDisconnect

from core.ws_manager import ws_manager
from security.user_auth import decode_token, get_user_by_id, _revoked_jtis, _revoked_lock
from database.models import SessionLocal

logger = logging.getLogger("ai-security")

router = APIRouter(tags=["websocket"])


@router.websocket("/ws/live")
async def websocket_live(websocket: WebSocket):
    # WebSocket 鉴权：从 query 参数 token 解析 JWT
    token = websocket.query_params.get("token", "")
    user = None
    if token:
        payload = decode_token(token)
        if payload:
            # 安全修复（H-004）：与 HTTP 路径保持一致，校验 jti 吊销状态与 token_version
            # 避免登出/改密后旧 token 仍可建立 WS 连接继续接收推送
            jti = payload.get("jti")
            if jti:
                with _revoked_lock:
                    if jti in _revoked_jtis:
                        await websocket.close(code=4401, reason="令牌已吊销")
                        return
            try:
                user_id = int(payload.get("sub", "0"))
                db = SessionLocal()
                try:
                    user = get_user_by_id(db, user_id)
                    if user is not None:
                        # 改密失效：令牌版本与用户当前版本不一致
                        token_tv = payload.get("tv", 0)
                        if int(token_tv or 0) != int(getattr(user, "token_version", 0) or 0):
                            logger.warning(
                                "WS rejected: token_version mismatch for user %s",
                                user.username,
                            )
                            await websocket.close(code=4401, reason="令牌版本不匹配，请重新登录")
                            return
                finally:
                    db.close()
            except (TypeError, ValueError):
                pass
    if user is None:
        # 鉴权失败：用 4401 自定义关闭码区分于 401 HTTP
        await websocket.close(code=4401, reason="登录已过期或未登录")
        return

    # connect 保存 user_id 和 role，供按用户隔离广播使用（防止跨用户泄露）
    connected = await ws_manager.connect(websocket, user_id=user.username, role=user.role)
    if not connected:
        return

    try:
        while True:
            data = await websocket.receive_json()
            if data.get("type") == "ping":
                await websocket.send_json({"type": "pong"})
    except WebSocketDisconnect:
        await ws_manager.disconnect(websocket)
    except Exception as e:
        # 记录异常原因，便于排查 WebSocket 连接问题
        logger.warning("WebSocket connection error: %s", e)
        await ws_manager.disconnect(websocket)

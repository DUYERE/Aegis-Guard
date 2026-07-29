"""WebSocket 连接管理器（原 app.py 中的 ConnectionManager）。

线程安全改进：
- 使用 asyncio.Lock 保护 _connections 列表，防止并发竞态导致列表损坏
- 失败连接主动调用 ws.close() 优雅关闭，避免半开连接
- 限制最大连接数，防止资源耗尽攻击
- 记录连接元信息（含 user_id），便于按用户定向广播

P0 安全修复：
- connect() 接收并保存 user_id，支持按用户隔离广播
- 新增 broadcast_to_user() 仅向指定用户的连接推送（防止跨用户泄露扫描内容）
- 新增 broadcast_admins() 仅向 admin 角色连接推送（用于全局视图）
- broadcast() 保留，仅用于真正的全局事件（如系统公告）
"""
from __future__ import annotations

import asyncio
import logging
import time
from typing import Optional

from fastapi import WebSocket

logger = logging.getLogger("ai-security")

# 最大并发 WebSocket 连接数，防止资源耗尽攻击
_MAX_CONNECTIONS = 200


class ConnectionManager:
    """WebSocket 连接管理器：维护活动连接列表，支持按用户隔离广播。"""

    def __init__(self, max_connections: int = _MAX_CONNECTIONS):
        self._connections: list[WebSocket] = []
        self._conn_meta: dict[int, dict] = {}  # id(ws) -> {connected_at, user_id, role}
        self._lock = asyncio.Lock()
        self._max_connections = max_connections

    async def connect(self, ws: WebSocket, user_id: str = "", role: str = "user") -> bool:
        """接受连接并加入列表。返回 True 表示成功，False 表示超出连接上限。

        保存 user_id 和 role 到连接元信息，供后续按用户隔离广播使用。
        """
        async with self._lock:
            if len(self._connections) >= self._max_connections:
                logger.warning(
                    "WebSocket connection rejected: max_connections=%d reached",
                    self._max_connections,
                )
                await ws.close(code=1013, reason="Maximum connections exceeded")
                return False
            await ws.accept()
            self._connections.append(ws)
            self._conn_meta[id(ws)] = {
                "connected_at": time.time(),
                "user_id": user_id,
                "role": role,
            }
            logger.info(
                "WebSocket connected: user=%s role=%s total=%d",
                user_id or "anonymous", role, len(self._connections),
            )
            return True

    async def disconnect(self, ws: WebSocket):
        """从列表移除连接（不主动关闭，因为通常已断开）。"""
        async with self._lock:
            if ws in self._connections:
                self._connections.remove(ws)
            self._conn_meta.pop(id(ws), None)

    async def broadcast(self, data: dict):
        """向所有连接广播数据。失败的连接会被移除并优雅关闭。

        ⚠️ 仅用于真正的全局事件（如系统公告），不要用于携带用户敏感数据的事件。
        含用户数据的扫描事件请用 broadcast_to_user()。
        """
        # 在锁外复制列表，避免长时间持锁；逐个发送时其他连接仍可变化
        async with self._lock:
            snapshot = self._connections[:]

        stale: list[WebSocket] = []
        for ws in snapshot:
            try:
                await ws.send_json(data)
            except Exception as e:
                logger.debug("WebSocket broadcast failed, will close: %s", e)
                stale.append(ws)

        # 清理失败连接并尝试优雅关闭
        if stale:
            async with self._lock:
                for ws in stale:
                    if ws in self._connections:
                        self._connections.remove(ws)
                    self._conn_meta.pop(id(ws), None)
            for ws in stale:
                try:
                    await ws.close()
                except Exception:
                    pass  # 已断开则忽略

    async def broadcast_to_user(self, user_id: str, data: dict):
        """仅向指定用户的所有连接广播（防止跨用户泄露扫描内容）。

        同时向 admin 角色连接广播一份（管理员可看全局视图）。
        """
        if not user_id:
            # 无 user_id 时不广播，避免匿名连接收到他人数据
            return
        async with self._lock:
            # 目标：该用户自己的连接 + 所有 admin 连接
            targets = [
                ws for ws in self._connections
                if self._conn_meta.get(id(ws), {}).get("user_id") == user_id
                or self._conn_meta.get(id(ws), {}).get("role") == "admin"
            ]

        stale: list[WebSocket] = []
        for ws in targets:
            try:
                await ws.send_json(data)
            except Exception as e:
                logger.debug("WebSocket broadcast_to_user failed, will close: %s", e)
                stale.append(ws)

        if stale:
            async with self._lock:
                for ws in stale:
                    if ws in self._connections:
                        self._connections.remove(ws)
                    self._conn_meta.pop(id(ws), None)
            for ws in stale:
                try:
                    await ws.close()
                except Exception:
                    pass

    async def broadcast_admins(self, data: dict):
        """仅向 admin 角色连接广播（用于管理员全局视图事件）。"""
        async with self._lock:
            targets = [
                ws for ws in self._connections
                if self._conn_meta.get(id(ws), {}).get("role") == "admin"
            ]

        stale: list[WebSocket] = []
        for ws in targets:
            try:
                await ws.send_json(data)
            except Exception as e:
                logger.debug("WebSocket broadcast_admins failed, will close: %s", e)
                stale.append(ws)

        if stale:
            async with self._lock:
                for ws in stale:
                    if ws in self._connections:
                        self._connections.remove(ws)
                    self._conn_meta.pop(id(ws), None)
            for ws in stale:
                try:
                    await ws.close()
                except Exception:
                    pass

    def count(self) -> int:
        """当前连接数（用于监控）。"""
        return len(self._connections)


# 全局单例
ws_manager = ConnectionManager()

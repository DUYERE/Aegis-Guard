"""MCP 工具管理路由：/mcp/*。"""
import os
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from agent.mcp_tool import get_mcp_executor, get_mcp_registry
from core.schemas import MCPExecuteRequest
from security.user_auth import require_login, require_user_admin, User

router = APIRouter(prefix="/mcp", tags=["mcp"])

# ═══════════════════════════════════════════════════════════════
# MCP Server 子进程管理
# agent/mcp_server.py 以 streamable-http 传输独立监听端口（默认 9100），
# 外部 MCP 客户端通过 http://127.0.0.1:9100/mcp 连接。此处用 subprocess
# 拉起该子进程并跟踪其生命周期，避免阻塞 FastAPI 主事件循环。
# ═══════════════════════════════════════════════════════════════
_MCP_HOST = "127.0.0.1"
_MCP_DEFAULT_PORT = 9100
_mcp_process: Optional[subprocess.Popen] = None
_mcp_port: int = _MCP_DEFAULT_PORT
_mcp_lock = threading.Lock()


class MCPServerAction(BaseModel):
    port: Optional[int] = None


def _is_port_in_use(host: str, port: int) -> bool:
    """检测端口是否可连（有进程在监听）。"""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.5)
        return s.connect_ex((host, port)) == 0


def _mcp_auth_info(project_root: Path) -> dict:
    """返回 MCP 认证提示，不暴露 token 明文。"""
    return {
        "auth_required": True,
        "auth_token_file": None
        if os.getenv("MCP_SERVER_TOKEN")
        else str(project_root / "data" / "mcp_server_token.txt"),
    }


@router.post("/server/start")
def mcp_server_start(body: Optional[MCPServerAction] = None, _admin: User = Depends(require_user_admin)):
    """启动 MCP Server 子进程（streamable-http 传输）。

    子进程运行 `python -m agent.mcp_server --host 127.0.0.1 --port <port>`，
    独立监听端口；所有工具调用仍经 MCPExecutor 安全扫描。
    """
    global _mcp_process, _mcp_port
    project_root = Path(__file__).parent.parent.resolve()

    with _mcp_lock:
        # 已有进程存活 → 直接返回
        if _mcp_process is not None and _mcp_process.poll() is None:
            return {
                "status": "running",
                "host": _MCP_HOST,
                "port": _mcp_port,
                "url": f"http://{_MCP_HOST}:{_mcp_port}/mcp",
                "pid": _mcp_process.pid,
                "tools_count": len(get_mcp_registry().list_tools()),
                "message": "MCP Server 已在运行",
                **_mcp_auth_info(project_root),
            }

        port = (body.port if body and body.port else _MCP_DEFAULT_PORT)
        if not isinstance(port, int) or not (1 <= port <= 65535):
            raise HTTPException(status_code=400, detail=f"无效端口: {port}（应为 1-65535）")

        # 端口被占用但本地无进程句柄 → 提示冲突（可能是残留进程）
        if _is_port_in_use(_MCP_HOST, port):
            raise HTTPException(
                status_code=409,
                detail=f"端口 {port} 已被占用，请先释放该端口或指定其他端口",
            )

        creationflags = 0
        if sys.platform == "win32":
            # 独立进程组，便于 terminate 时干净退出，不受 Ctrl+C 信号干扰
            creationflags = subprocess.CREATE_NEW_PROCESS_GROUP

        # stderr 重定向到日志文件，便于诊断子进程启动失败的原因
        # stdin=DEVNULL：后端服务是后台进程，stdin 无效，子进程若继承会导致异常退出
        err_log = project_root / "logs" / "mcp_server_stderr.log"
        err_fp = None
        try:
            err_log.parent.mkdir(parents=True, exist_ok=True)
            err_fp = open(err_log, "a", encoding="utf-8")
        except Exception:
            err_fp = None

        try:
            proc = subprocess.Popen(
                [sys.executable, "-m", "agent.mcp_server",
                 "--host", _MCP_HOST, "--port", str(port)],
                cwd=str(project_root),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=err_fp if err_fp is not None else subprocess.DEVNULL,
                creationflags=creationflags,
            )
        except Exception as exc:
            if err_fp is not None:
                try:
                    err_fp.close()
                except Exception:
                    pass
            raise HTTPException(status_code=500, detail=f"启动 MCP Server 失败: {exc}")

        # 子进程已继承 fd/句柄，父进程不再需要持有该文件对象（避免句柄泄漏）
        if err_fp is not None:
            try:
                err_fp.close()
            except Exception:
                pass

        _mcp_process = proc
        _mcp_port = port

    # 等待端口就绪或进程退出（最多 ~5s）
    ready = False
    for _ in range(25):
        if proc.poll() is not None:
            with _mcp_lock:
                _mcp_process = None
            raise HTTPException(
                status_code=500,
                detail="MCP Server 子进程启动后立即退出，请检查 agent/mcp_server.py 与依赖",
            )
        if _is_port_in_use(_MCP_HOST, port):
            ready = True
            break
        time.sleep(0.2)

    return {
        "status": "running" if ready else "starting",
        "host": _MCP_HOST,
        "port": port,
        "url": f"http://{_MCP_HOST}:{port}/mcp",
        "pid": proc.pid,
        "tools_count": len(get_mcp_registry().list_tools()),
        "message": "MCP Server 已启动" if ready else "MCP Server 正在启动中",
        **_mcp_auth_info(project_root),
    }


@router.post("/server/stop")
def mcp_server_stop(_admin: User = Depends(require_user_admin)):
    """停止 MCP Server 子进程。"""
    global _mcp_process
    with _mcp_lock:
        if _mcp_process is None or _mcp_process.poll() is not None:
            _mcp_process = None
            return {"status": "stopped", "message": "MCP Server 未在运行"}

        proc = _mcp_process
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                pass
        pid = proc.pid
        _mcp_process = None
    return {"status": "stopped", "message": "MCP Server 已停止", "pid": pid}


@router.get("/server/status")
def mcp_server_status(_user: User = Depends(require_login)):
    """查询 MCP Server 运行状态。"""
    running = _mcp_process is not None and _mcp_process.poll() is None
    port_in_use = _is_port_in_use(_MCP_HOST, _mcp_port)
    if running:
        status = "running"
    elif port_in_use:
        # 端口在用但无本地句柄：可能是其他进程占用，状态未知
        status = "unknown"
    else:
        status = "stopped"
    return {
        "status": status,
        "host": _MCP_HOST,
        "port": _mcp_port,
        "url": f"http://{_MCP_HOST}:{_mcp_port}/mcp",
        "pid": _mcp_process.pid if running else None,
        "tools_count": len(get_mcp_registry().list_tools()),
        **_mcp_auth_info(Path(__file__).parent.parent.resolve()),
    }


@router.get("/info")
def mcp_server_info(_user: User = Depends(require_login)):
    """获取 MCP Server 信息。"""
    registry = get_mcp_registry()
    return registry.server_info


@router.get("/tools")
def mcp_list_tools(_user: User = Depends(require_login)):
    """列出所有注册的 MCP 工具。"""
    registry = get_mcp_registry()
    return {"total": len(registry.list_tools()), "tools": registry.list_tools()}


@router.get("/tools/{tool_name}")
def mcp_get_tool(tool_name: str, _user: User = Depends(require_login)):
    """获取指定 MCP 工具的详细信息。"""
    registry = get_mcp_registry()
    tool = registry.get(tool_name)
    if not tool:
        raise HTTPException(status_code=404, detail=f"MCP tool '{tool_name}' not found")
    return {
        "name": tool.name,
        "description": tool.description,
        "input_schema": tool.input_schema,
        "risk_level": tool.risk_level,
        "requires_approval": tool.requires_approval,
        "category": tool.category,
    }


@router.post("/execute")
def mcp_execute(body: MCPExecuteRequest, _admin: User = Depends(require_user_admin)):
    """安全执行 MCP 工具调用。"""
    executor = get_mcp_executor()
    # 角色以服务端登录态为准，不信任请求体中的 user_role
    user_role = getattr(_admin, "role", "admin") or "admin"
    result = executor.execute(body.tool_name, body.arguments, user_role, body.dry_run)
    return result


@router.post("/scan")
def mcp_scan(body: MCPExecuteRequest, _user: User = Depends(require_login)):
    """仅扫描 MCP 工具调用（不执行）。"""
    executor = get_mcp_executor()
    user_role = getattr(_user, "role", "user") or "user"
    scan_result = executor.scanner.scan_tool_call(body.tool_name, body.arguments, user_role)
    return scan_result

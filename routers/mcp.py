"""MCP 工具管理路由：/mcp/*。"""
from fastapi import APIRouter, Depends, HTTPException

from agent.mcp_tool import get_mcp_executor, get_mcp_registry
from core.schemas import MCPExecuteRequest
from security.user_auth import require_login, require_user_admin, User

router = APIRouter(prefix="/mcp", tags=["mcp"])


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
    result = executor.execute(body.tool_name, body.arguments, body.user_role, body.dry_run)
    return result


@router.post("/scan")
def mcp_scan(body: MCPExecuteRequest, _user: User = Depends(require_login)):
    """仅扫描 MCP 工具调用（不执行）。"""
    executor = get_mcp_executor()
    scan_result = executor.scanner.scan_tool_call(body.tool_name, body.arguments, body.user_role)
    return scan_result

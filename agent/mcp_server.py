"""标准 MCP Server 入口：将 Aegis Guard 的 9 个安全工具通过 MCP 协议对外暴露。

使用方式（独立进程）：
    python -m agent.mcp_server --host 127.0.0.1 --port 9100

外部 MCP 客户端（Claude Desktop、Cursor、VS Code 等）通过 Streamable HTTP 连接：
    http://127.0.0.1:9100/mcp

所有工具调用都经过 MCPExecutor 的安全扫描（注入检测 + 权限控制）。
外部客户端必须携带 Bearer token；默认以 user 角色执行，只有 mcp:admin scope
才允许 admin 角色。高风险工具在 user 角色下会进入 REVIEW，不会直接执行。
"""
import argparse
import asyncio
import hmac
import inspect
import json
import logging
import os
import secrets
import sys
from pathlib import Path
from typing import Any

from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.provider import AccessToken
from mcp.server.auth.settings import AuthSettings

# Windows 下默认 ProactorEventLoop 的 socketpair().bind() 会间歇性触发
# WinError 10013（与 app.py 保持一致，强制 SelectorEventLoop 规避）。
# 必须在 anyio/mcp 创建事件循环前设置。
if sys.platform == "win32":
    asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())

logger = logging.getLogger("aegis.mcp_server")

_TOKEN_FILE = Path(__file__).resolve().parent.parent / "data" / "mcp_server_token.txt"


class _StaticTokenVerifier:
    """单 token 校验器：仅用于本地 MCP Server，避免引入完整 OAuth 授权服务器。"""

    def __init__(self, token: str, role: str, resource: str):
        self._token = token
        self._role = role
        self._resource = resource

    async def verify_token(self, token: str) -> AccessToken | None:
        if not hmac.compare_digest(token, self._token):
            return None
        scopes = ["mcp"]
        if self._role == "admin":
            scopes.append("mcp:admin")
        return AccessToken(
            token=token,
            client_id="aegis-mcp",
            scopes=scopes,
            resource=self._resource,
        )


def _resolve_server_token() -> str:
    """读取服务端 token；未配置时生成随机 token 并写入 data/，不打印明文。"""
    token = (os.getenv("MCP_SERVER_TOKEN") or "").strip()
    if token:
        if len(token) < 24:
            raise RuntimeError("MCP_SERVER_TOKEN 至少需要 24 个字符")
        return token

    try:
        if _TOKEN_FILE.exists():
            existing = _TOKEN_FILE.read_text(encoding="utf-8").strip()
            if len(existing) >= 24:
                return existing

        generated = secrets.token_urlsafe(32)
        _TOKEN_FILE.parent.mkdir(parents=True, exist_ok=True)
        _TOKEN_FILE.write_text(generated + "\n", encoding="utf-8")
        try:
            os.chmod(_TOKEN_FILE, 0o600)
        except OSError:
            pass
        logger.warning(
            "MCP_SERVER_TOKEN 未配置，已生成随机 token 并写入：%s（请限制该文件访问权限）",
            _TOKEN_FILE,
        )
        return generated
    except Exception as exc:
        raise RuntimeError(f"无法初始化 MCP Server 认证 token: {exc}") from exc


def _resolve_server_role() -> str:
    role = (os.getenv("MCP_SERVER_ROLE") or "user").strip().lower()
    if role not in ("user", "admin"):
        raise RuntimeError("MCP_SERVER_ROLE 只能是 user 或 admin")
    return role


def _current_role() -> str:
    """从 bearer token scope 推导工具执行角色；无认证上下文时按最小权限 user。"""
    token = get_access_token()
    if token and "mcp:admin" in (token.scopes or []):
        return "admin"
    return "user"


def _build_tool_fn(tool_def: dict, executor) -> Any:
    """从 MCPRegistry 的工具定义动态创建带正确签名的 async 函数。

    MCPServer.add_tool() 从函数签名推断 input_schema，
    因此需要根据 tool_def["input_schema"] 构建匹配的参数列表。
    """
    tool_name = tool_def["name"]
    schema = tool_def.get("input_schema", {})
    props = schema.get("properties", {})
    required = set(schema.get("required", []))

    async def _tool_fn(**kwargs):
        """MCP 工具执行入口。"""
        # 外部 MCP 调用默认 user；只有携带 mcp:admin scope 的 token 才能用 admin 角色。
        result = executor.execute(tool_name, kwargs, user_role=_current_role())
        # MCP 协议要求返回字符串或内容块列表
        if result.get("success"):
            output = result.get("result", "")
        else:
            output = result.get("error", "Tool execution failed")
        # 如果 result 是 dict/list，序列化为 JSON 字符串
        if isinstance(output, (dict, list)):
            output = json.dumps(output, ensure_ascii=False, indent=2)
        return str(output)

    # 构建 inspect.Signature，让 MCPServer 能推断出正确的 input_schema
    params = []
    for prop_name, prop_schema in props.items():
        # JSON Schema type → Python annotation（简化：统一用 str）
        default = inspect.Parameter.empty if prop_name in required else None
        params.append(inspect.Parameter(
            prop_name,
            inspect.Parameter.KEYWORD_ONLY,
            default=default,
            annotation=str,
        ))
    _tool_fn.__signature__ = inspect.Signature(params)
    _tool_fn.__name__ = tool_name.replace("mcp__", "")
    _tool_fn.__doc__ = tool_def.get("description", "")
    return _tool_fn


def create_mcp_server(host: str = "127.0.0.1", port: int = 9100):
    """创建并返回配置好的 MCPServer 实例（注册全部 9 个工具）。

    认证：默认要求 Bearer token。token 优先取 MCP_SERVER_TOKEN；未配置时自动生成
    并写入 data/mcp_server_token.txt。角色由 MCP_SERVER_ROLE 控制，默认 user；
    只有 admin 角色会拿到 mcp:admin scope，高风险工具才会进入 admin 分支。
    """
    from mcp.server.mcpserver import MCPServer
    from agent.mcp_tool import get_mcp_executor, get_mcp_registry

    token = _resolve_server_token()
    role = _resolve_server_role()
    resource_url = f"http://{host}:{port}"
    auth_settings = AuthSettings(
        issuer_url=resource_url,
        resource_server_url=resource_url,
        required_scopes=["mcp"],
        validate_token_resource=True,
    )

    server = MCPServer(
        name="AI Security MCP Server",
        version="1.0",
        description="Security-enhanced MCP server with tool injection detection and permission control",
        token_verifier=_StaticTokenVerifier(token, role, resource_url),
        auth=auth_settings,
    )

    registry = get_mcp_registry()
    executor = get_mcp_executor()

    for tool_def in registry.list_tools():
        fn = _build_tool_fn(tool_def, executor)
        server.add_tool(
            fn,
            name=tool_def["name"].replace("mcp__", ""),
            description=tool_def.get("description", ""),
        )
        logger.info("已注册 MCP 工具: %s", tool_def["name"])

    return server


def main():
    parser = argparse.ArgumentParser(description="Aegis Guard MCP Server")
    parser.add_argument("--host", default="127.0.0.1", help="监听地址")
    parser.add_argument("--port", type=int, default=9100, help="监听端口")
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(name)s] %(levelname)s: %(message)s",
        stream=sys.stderr,
    )

    logger.info("启动 MCP Server: %s:%d (streamable-http)", args.host, args.port)
    server = create_mcp_server(args.host, args.port)
    server.run(transport="streamable-http", host=args.host, port=args.port)


if __name__ == "__main__":
    main()

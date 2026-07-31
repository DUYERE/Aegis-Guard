"""标准 MCP Server 入口：将 Aegis Guard 的 9 个安全工具通过 MCP 协议对外暴露。

使用方式（独立进程）：
    python -m agent.mcp_server --host 127.0.0.1 --port 9100

外部 MCP 客户端（Claude Desktop、Cursor、VS Code 等）通过 Streamable HTTP 连接：
    http://127.0.0.1:9100/mcp

所有工具调用都经过 MCPExecutor 的安全扫描（注入检测 + 权限控制），
以 admin 角色执行（内容感知审批可自动放行安全调用）。
"""
import argparse
import asyncio
import inspect
import json
import logging
import sys
from typing import Any

# Windows 下默认 ProactorEventLoop 的 socketpair().bind() 会间歇性触发
# WinError 10013（与 app.py 保持一致，强制 SelectorEventLoop 规避）。
# 必须在 anyio/mcp 创建事件循环前设置。
if sys.platform == "win32":
    asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())

logger = logging.getLogger("aegis.mcp_server")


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
        result = executor.execute(tool_name, kwargs, user_role="admin")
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
    """创建并返回配置好的 MCPServer 实例（注册全部 9 个工具）。"""
    from mcp.server.mcpserver import MCPServer
    from agent.mcp_tool import get_mcp_executor, get_mcp_registry

    server = MCPServer(
        name="AI Security MCP Server",
        version="1.0",
        description="Security-enhanced MCP server with tool injection detection and permission control",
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

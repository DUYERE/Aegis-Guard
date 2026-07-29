from __future__ import annotations
import ast
import operator as _op
from typing import Callable
from dataclasses import dataclass, field


@dataclass
class ToolDefinition:
    name: str
    description: str
    risk_level: str = "low"
    requires_approval: bool = False
    category: str = ""                              # 工具分类（信息检索/文件操作/数据库/网络请求/代码执行/计算/知识库）
    parameters: list[str] = field(default_factory=list)  # 参数名列表


TOOLS: dict[str, ToolDefinition] = {}
_TOOL_HANDLERS: dict[str, Callable] = {}


def register_tool(
    name: str,
    handler: Callable,
    description: str = "",
    risk_level: str = "low",
    requires_approval: bool = False,
    category: str = "",
    parameters: list[str] | None = None,
) -> None:
    TOOLS[name] = ToolDefinition(
        name=name,
        description=description,
        risk_level=risk_level,
        requires_approval=requires_approval,
        category=category,
        parameters=list(parameters) if parameters else [],
    )
    _TOOL_HANDLERS[name] = handler


def get_tool(name: str) -> Callable | None:
    return _TOOL_HANDLERS.get(name)


def list_tools() -> list[dict]:
    return [
        {
            "name": t.name,
            "description": t.description,
            "risk_level": t.risk_level,
            "requires_approval": t.requires_approval,
            "category": t.category,
            "parameters": list(t.parameters),
        }
        for t in TOOLS.values()
    ]


def _search_tool(query: str) -> str:
    return f"Search results for: {query}"


# 安全的算术求值：仅支持 + - * / ** % 和括号、数字，基于 AST 白名单节点求值，
# 彻底替代 eval（即使限制字符集，eval 仍可能被构造出危险表达式）。
_CALC_BIN_OPS = {
    ast.Add: _op.add,
    ast.Sub: _op.sub,
    ast.Mult: _op.mul,
    ast.Div: _op.truediv,
    ast.Mod: _op.mod,
    ast.Pow: _op.pow,
    ast.FloorDiv: _op.floordiv,
}
_CALC_UNARY_OPS = {
    ast.UAdd: _op.pos,
    ast.USub: _op.neg,
}


def _calc_eval(node: ast.AST):
    """递归求值 AST 节点，仅允许数字与基础算术运算符。"""
    if isinstance(node, ast.Expression):
        return _calc_eval(node.body)
    if isinstance(node, ast.Constant):  # Python 3.8+ 数字字面量
        if isinstance(node.value, (int, float)) and not isinstance(node.value, bool):
            return node.value
        raise ValueError("不支持的常量类型")
    if isinstance(node, ast.BinOp):
        op_fn = _CALC_BIN_OPS.get(type(node.op))
        if op_fn is None:
            raise ValueError(f"不支持的运算符: {type(node.op).__name__}")
        return op_fn(_calc_eval(node.left), _calc_eval(node.right))
    if isinstance(node, ast.UnaryOp):
        op_fn = _CALC_UNARY_OPS.get(type(node.op))
        if op_fn is None:
            raise ValueError(f"不支持的一元运算符: {type(node.op).__name__}")
        return op_fn(_calc_eval(node.operand))
    raise ValueError(f"不支持的节点类型: {type(node).__name__}")


def _calculator(expression: str) -> str:
    allowed = set("0123456789+-*/(). %")
    if not all(c in allowed for c in expression):
        return "Error: invalid characters in expression"
    try:
        tree = ast.parse(expression, mode="eval")
        result = _calc_eval(tree)
        return str(result)
    except Exception as exc:
        return f"Error: {exc}"


# 仅保留仍被实际调用的低风险工具（search / calculator）。
# file_read / file_write / database_query / http_request / code_exec / rag_query
# 的真实沙箱实现见 agent/mcp_tool.py（mcp__ 前缀注册），此处不再保留占位符 handler。
register_tool(
    "search",
    _search_tool,
    description="Search the web for information",
    risk_level="low",
    category="信息检索",
    parameters=["query"],
)
register_tool(
    "calculator",
    _calculator,
    description="Evaluate a math expression",
    risk_level="low",
    category="计算",
    parameters=["expression"],
)

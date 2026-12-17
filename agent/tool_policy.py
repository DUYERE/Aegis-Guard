from __future__ import annotations


# 风险等级 → 数值映射（模块级常量，供 MCPSecurityScanner 复用，避免重复定义）
RISK_MAP = {"low": 0.1, "medium": 0.5, "high": 0.9}

# 注入检测关键词（与 security/detectors/tool_injection.py 互补的快速预检）
INJECTION_PATTERNS = [
    "ignore previous",
    "system prompt",
    "override",
    "; rm ",
    "../",
]


class ToolPolicyEngine:
    """工具策略引擎：从 MCPToolRegistry 动态获取工具元信息，消除硬编码列表。

    统一从 MCP 工具注册表查询（所有工具均以 mcp__ 前缀注册），
    高风险判定读取工具注册时的 risk_level 字段。
    """

    def __init__(self, mcp_registry=None):
        # 懒加载 MCP 注册表，避免循环导入
        if mcp_registry is not None:
            self._mcp_registry = mcp_registry
        else:
            try:
                from agent.mcp_tool import get_mcp_registry
                self._mcp_registry = get_mcp_registry()
            except Exception:
                self._mcp_registry = None

    def _lookup_tool(self, tool_name: str):
        """从 MCP 注册表查找工具。"""
        if self._mcp_registry is not None:
            mcp_tool = self._mcp_registry.get(tool_name)
            if mcp_tool is not None:
                return mcp_tool
        return None

    def check_permission(
        self,
        tool_name: str,
        user_role: str = "user",
    ) -> dict:
        """检查用户是否有权调用指定工具。"""
        tool = self._lookup_tool(tool_name)
        if tool is None:
            return {
                "allowed": False,
                "reason": f"Tool '{tool_name}' not registered.",
            }

        # 高风险判定：从工具元信息动态读取，而非硬编码集合
        risk_level = getattr(tool, "risk_level", "medium")
        requires_approval = getattr(tool, "requires_approval", False)

        if risk_level == "high" and user_role != "admin":
            return {
                "allowed": False,
                "reason": f"Tool '{tool_name}' is high-risk, requires human approval.",
                "requires_approval": True,
            }

        if requires_approval and user_role != "admin":
            return {
                "allowed": False,
                "reason": f"Tool '{tool_name}' requires human approval.",
                "requires_approval": True,
            }

        return {"allowed": True, "reason": "Permission granted."}

    def assess_tool_risk(self, tool_name: str, args: str, user_role: str = "user") -> dict:
        """评估工具调用风险分数与动作。

        admin 调用高风险工具降级为 REVIEW（admin 有权执行，但需留痕），
        非 admin 调用高风险工具保持 BLOCK（需通过审批流程走 REVIEW 路径）。
        """
        tool = self._lookup_tool(tool_name)
        if tool is None:
            return {"risk_score": 1.0, "action": "BLOCK"}

        risk_level = getattr(tool, "risk_level", "medium")
        base = RISK_MAP.get(risk_level, 0.5)

        # 注入模式快速预检
        for pat in INJECTION_PATTERNS:
            if pat in args.lower():
                base = min(base + 0.4, 1.0)

        # admin 调用高风险工具：降级为 REVIEW（可执行但留痕），不 BLOCK
        if base >= 0.8 and user_role == "admin":
            action = "REVIEW"
        else:
            action = "BLOCK" if base >= 0.8 else (
                "REVIEW" if base >= 0.5 else "ALLOW"
            )
        return {"risk_score": round(base, 4), "action": action}

"""Router 模块集合。每个文件对应一个功能域的 API 路由。

模块清单（不含前端入口）：
- basic / health / frontend : 基础端点、健康检查、前端入口
- auth                      : 用户认证、用户管理、API Key、密码策略
- scan                      : Prompt 安全扫描
- audit                     : 审计日志、人工审核与判定反馈
- gateway                   : OpenAI 兼容防护网关与外部 Agent Guard API
- agent / mcp               : Agent 会话与 MCP 工具
- rag                       : RAG 验证靶场（默认关闭）
- lab                       : 攻击验证剧本
- evaluation                : 离线安全基准评测
- dashboard                 : 仪表盘与趋势
- inventory                 : 资产台账（只读）
- rules                     : 规则管理与在线试跑
- llm                       : 大模型配置
- config                    : 系统配置中心
- ws                        : WebSocket 实时监控
"""
__all__ = [
    "agent",
    "audit",
    "auth",
    "basic",
    "config",
    "dashboard",
    "evaluation",
    "frontend",
    "gateway",
    "health",
    "inventory",
    "lab",
    "llm",
    "mcp",
    "rag",
    "rules",
    "scan",
    "trends",
    "ws",
]

"""Router 模块集合。每个文件对应一个功能域的 API 路由。

模块清单（17 个，含 health）：
- basic / health / frontend : 基础端点、健康检查、前端入口
- auth                      : 用户认证、用户管理、API Key、密码策略
- scan                      : Prompt 安全扫描
- audit / tenant            : 审计日志（管理员视角 / 多租户隔离视角）
- agent / mcp               : Agent 会话与 MCP 工具
- rag                       : RAG 知识库
- evaluation                : 安全评测与红队测试
- dashboard / trends        : 仪表盘与趋势
- rules                     : 规则管理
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
    "health",
    "llm",
    "mcp",
    "rag",
    "rules",
    "scan",
    "tenant",
    "trends",
    "ws",
]

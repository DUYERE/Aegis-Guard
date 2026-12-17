from typing import TypedDict, Optional


class AgentState(TypedDict):
    user_input: str
    thread_id: str  # 租户隔离的内部 thread_id
    trace_id: str  # 一次请求/运行的追踪 ID，贯穿消息、审批与审计
    risk_score: float
    action: str
    policy_reason: str
    detections: list
    tool_name: str
    tool_args: str
    tool_result: str
    response: str
    blocked: bool
    approval_id: str
    approval_status: str  # prompt_approved / tool_approved / rejected
    approval_scope: str  # prompt / tool / ""
    prompt_approved: bool
    approved_tool: str
    approved_args_hash: str
    approved: bool
    # ── 多轮风险与 LLM 评审结果 ──
    cumulative_risk: float
    escalation: bool
    recent_risk_scores: list[float]
    judge: Optional[dict]
    memory_context: str
    memory_history_count: int
    memory_thread_id: str
    mcp_tool_name: str
    mcp_tool_args: dict
    mcp_result: dict
    user_role: str  # 透传用户角色，供 mcp_tool_node 做权限校验
    model_id: Optional[int]  # 透传模型选择，供 input_node / response_node 使用
    # ── LLM function-calling 工具循环上下文 ──
    tool_context: list  # 累积的 assistant(tool_call) + tool(result) 消息，供 LLM 续轮上下文
    tool_call_id: str  # 当前待执行工具调用的 id（构造 tool 消息用）
    tool_iteration: int  # 已执行的工具轮数，防止无限循环
    tool_calls_queue: list  # 一次 LLM 响应里剩余的并行 tool_calls（逐个顺序执行）
    # response 字段：agent_llm_node 产出的最终回复（优先于 response_node 重新生成）
    # 注：上方第 14 行已声明 response: str，此处不再重复，避免 TypedDict 键重复

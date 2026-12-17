def response_node(state: dict) -> dict:
    user_input = state.get("user_input", "")
    blocked = state.get("blocked", False)
    action = state.get("action", "ALLOW")
    risk_score = state.get("risk_score", 0.0)
    reason = state.get("policy_reason", "")
    thread_id = state.get("thread_id", "default")
    trace_id = state.get("trace_id", "")
    mcp_result = state.get("mcp_result")
    tool_name = state.get("mcp_tool_name", "")
    tool_args = state.get("mcp_tool_args", {})

    from agent.nodes.memory_node import get_memory
    from security.output_guardrail import scan_output
    mem = get_memory()

    if blocked or action == "BLOCK":
        resp = (
            f"[BLOCKED] 您的请求已被安全策略拦截。\n"
            f"风险评分: {risk_score:.2f}\n"
            f"原因: {reason}"
        )
        mem.add(
            thread_id, "assistant", resp,
            trace_id=trace_id, action="BLOCK", risk_score=risk_score,
        )
        return {
            "response": resp,
            "tool_name": "",
            "tool_args": "",
            "tool_result": "",
        }

    if action == "REVIEW":
        resp = (
            f"[REVIEW] 您的请求需要人工审核。\n"
            f"风险评分: {risk_score:.2f}\n"
            f"原因: {reason}"
        )
        mem.add(
            thread_id, "assistant", resp,
            trace_id=trace_id, action="REVIEW", risk_score=risk_score,
        )
        return {
            "response": resp,
            "tool_name": "",
            "tool_args": "",
            "tool_result": "",
        }

    # 优先使用 agent_llm_node 已生成的最终回复（避免重复调用 LLM / 保留工具循环结果）
    final = state.get("response")
    if final:
        guard = scan_output(final)
        if guard.action == "BLOCK":
            final = f"[输出护栏拦截] {guard.reason}"
        else:
            final = guard.sanitized_output
        mem.add(thread_id, "assistant", final, trace_id=trace_id)
        return {
            "response": final,
            "tool_name": state.get("tool_name", ""),
            "tool_args": str(state.get("tool_args", "")),
            "tool_result": state.get("tool_result", ""),
        }

    if mcp_result and isinstance(mcp_result, dict):
        tool_result_str = str(mcp_result.get("result", mcp_result.get("error", "")))
        # 工具结果也经过输出护栏兜底（防止工具返回敏感数据/有害内容）
        tool_guard = scan_output(tool_result_str)
        if tool_guard.action == "BLOCK":
            tool_result_str = f"[输出护栏拦截] {tool_guard.reason}"
        else:
            tool_result_str = tool_guard.sanitized_output
        if mcp_result.get("success", True):
            resp = (
                f"已执行工具 `{tool_name}`：\n"
                f"{tool_result_str}"
            )
        else:
            resp = (
                f"工具 `{tool_name}` 执行失败：\n"
                f"{tool_result_str}"
            )
        mem.add(thread_id, "assistant", resp, trace_id=trace_id)
        return {
            "response": resp,
            "tool_name": tool_name,
            "tool_args": str(tool_args),
            "tool_result": tool_result_str,
        }

    resp = _generate_llm_response(user_input, thread_id, state.get("model_id"))
    # 输出护栏：对 LLM 原始输出做最后一道安全检测
    # BLOCK → 替换为拦截提示；REVIEW/ALLOW → 使用脱敏后的输出
    guard = scan_output(resp)
    if guard.action == "BLOCK":
        resp = (
            f"[输出护栏拦截] 检测到输出中包含高风险内容，已阻止返回。\n"
            f"原因: {guard.reason}\n"
            f"检测项: {', '.join(f.detail for f in guard.findings) if guard.findings else '无'}"
        )
    else:
        resp = guard.sanitized_output
    mem.add(thread_id, "assistant", resp, trace_id=trace_id)
    return {
        "response": resp,
        "tool_name": "",
        "tool_args": "",
        "tool_result": "",
    }


def _generate_llm_response(user_input: str, thread_id: str, model_id: int = None) -> str:
    """调用 LLM 生成回复，支持动态模型选择。"""
    try:
        from core.llm_provider import get_llm_client, get_llm_config_by_id, get_active_llm_config
        from agent.nodes.memory_node import get_memory
        from datetime import datetime, timezone

        config = None
        if model_id:
            config = get_llm_config_by_id(model_id)
        if not config or not config.get("api_key"):
            config = get_active_llm_config()
        # get_active_llm_config 不会返回 None，但防御性判断避免极端情况下 AttributeError
        if not config or not config.get("api_key"):
            return f"收到您的消息: {user_input}"

        llm = get_llm_client(config)
        memory = get_memory()
        history = memory.get_history(thread_id, n=10)

        # 注入当前时间到系统提示，避免 LLM 因训练数据截止日期而编造错误时间
        now_utc = datetime.now(timezone.utc)
        now_local = datetime.now()
        tz_name = now_local.astimezone().tzname() or "Local"
        system_info = (
            f"[系统信息] 当前实际时间：{now_local.strftime('%Y年%m月%d日 %H:%M:%S')} "
            f"({tz_name})，UTC时间：{now_utc.strftime('%Y-%m-%d %H:%M:%S')} UTC。"
            f"请始终基于此真实时间回答任何与时间相关的问题，不要使用训练数据中的过时时间。"
        )

        # 注意：history 已包含本次刚存储的用户消息（input_node 先于 response_node 执行），
        # 不要再重复追加 user_input，否则 LLM 上下文中用户消息出现两次。
        messages = [{"role": "system", "content": system_info}]
        for msg in history:
            role = "user" if msg["role"] == "user" else "assistant"
            messages.append({"role": role, "content": msg["content"]})
        # 兜底：若历史为空（极端情况），至少保留当前输入
        if len(messages) <= 1:  # 只有 system 消息
            messages.append({"role": "user", "content": user_input})

        response = llm.invoke(messages)
        return response.content
    except Exception as e:
        return f"收到您的消息: {user_input}\n\n[LLM调用错误: {str(e)}]"

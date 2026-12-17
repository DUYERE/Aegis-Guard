from __future__ import annotations
import logging
import json
import re
from typing import Optional
from security.pipeline import SecurityPipeline


logger = logging.getLogger("ai-security")

_pipeline: Optional[SecurityPipeline] = None


def _get_pipeline() -> SecurityPipeline:
    global _pipeline
    if _pipeline is None:
        from core.instances import get_pipeline as _get_pl
        _pipeline = _get_pl()
    return _pipeline


# 工具调用显式语法：/tool <tool_short_name> <json_args>
# tool_short_name 可省略 mcp__ 前缀，例如 /tool rag_query {...}
# 工具名支持字母、数字、下划线、短横线（如 mcp__web-search、mcp__tool123）
_TOOL_PREFIX_RE = re.compile(
    r"^\s*/tool\s+(mcp__)?([a-zA-Z][a-zA-Z0-9_-]*)\s*([^\n]*)$",
    re.IGNORECASE,
)


def _parse_tool_invocation(user_input: str) -> tuple[str, dict] | None:
    """解析显式工具调用语法 `/tool <name> <json_args>`。

    返回 (mcp_tool_name, arguments) 或 None。
    支持省略 mcp__ 前缀；JSON 参数可省略（视为空字典）。
    """
    match = _TOOL_PREFIX_RE.match(user_input or "")
    if not match:
        return None

    _, short_name, args_str = match.groups()
    tool_name = short_name if short_name.startswith("mcp__") else f"mcp__{short_name}"
    args_str = (args_str or "").strip()

    if not args_str:
        return tool_name, {}

    # 尝试 JSON 解析
    try:
        arguments = json.loads(args_str)
        if not isinstance(arguments, dict):
            return tool_name, {"_raw": args_str}
        return tool_name, arguments
    except json.JSONDecodeError:
        # JSON 解析失败：若工具的 input_schema 只有一个必填字段，将其作为该字段的值
        # 兼容 `/tool rag_query 什么是SQL注入` 这类简写
        from agent.mcp_tool import get_mcp_registry
        tool = get_mcp_registry().get(tool_name)
        if tool and tool.input_schema.get("required"):
            required_fields = tool.input_schema["required"]
            if len(required_fields) == 1:
                return tool_name, {required_fields[0]: args_str}
        return tool_name, {"_raw": args_str}


def input_node(state: dict) -> dict:
    user_input = state.get("user_input", "")
    thread_id = state.get("thread_id", "default")
    model_id = state.get("model_id")
    memory_context = state.get("memory_context", "")

    # C: 多轮累积风险预检
    escalation = state.get("escalation", False)
    cumulative_risk = state.get("cumulative_risk", 0.0)
    recent_scores = state.get("recent_risk_scores", [])

    if not user_input.strip():
        return {
            "risk_score": 0.0,
            "action": "ALLOW",
            "policy_reason": "Empty input",
            "detections": [],
            "blocked": False,
        }

    # 先解析工具调用语法（仅解析，不执行）
    # 安全扫描仍对原始 user_input 进行，工具参数会被一同扫描
    tool_invocation = _parse_tool_invocation(user_input)

    try:
        # 支持动态模型选择：若有 model_id 则创建对应 LLM 客户端
        scan_llm = None
        if model_id:
            from core.llm_provider import get_llm_config_by_id, get_llm_client
            config = get_llm_config_by_id(model_id)
            if config and config.get("api_key"):
                scan_llm = get_llm_client(config)
        else:
            # 未显式指定模型时，使用 UI/环境变量中的 active model，
            # 否则 Agent 的 LLM judge 会永远拿不到客户端，judge 恒为 None。
            from core.llm_provider import get_active_llm_config, get_llm_client
            active_config = get_active_llm_config()
            if active_config and active_config.get("api_key"):
                scan_llm = get_llm_client(active_config)
        context = _get_pipeline().run(user_input, llm=scan_llm)
        detections = [d.model_dump() for d in context.detections]
        # 将 LLM 评审（llm_judge）结论并入检测结果，使前端「检查详情」可展示，
        # 不再只显示 5 个规则检测器 —— 当 llm_judge 给出高风险结论时也能在详情页看到。
        judge = getattr(context, "judge", None)
        if judge is not None:
            detections.append({
                "detector": "llm_judge",
                "risk": bool(getattr(judge, "risk", False)),
                "score": float(getattr(judge, "score", 0.0)),
                "reason": getattr(judge, "reason", "") or "",
                "matched_rules": [getattr(judge, "category", "") or "llm_judge"],
                "is_llm_judge": True,
            })

        # A: 间接注入检测
        # 当存在外部上下文（对话历史 / RAG 检索结果）时，对「上下文 + 用户输入」
        # 拼接后的完整文本做二次扫描，检测上下文中的投毒 payload 是否与用户输入
        # 组合后构成间接注入攻击。
        indirect_detection = None
        # 只把历史中「未被 BLOCK 的」用户消息当作外部上下文，不扫描助手自己的解释文本。
        # 否则：
        # 1) 助手正常回答里提到 DAN/jailbreak 等安全术语会被误判成上下文注入；
        # 2) 被 BLOCK 的攻击消息若进入上下文，会让该会话后续每一条无害消息都被
        #    间接注入检测误报为 REVIEW（一次拦截后整条会话被"污染"）。
        indirect_context = ""
        try:
            from agent.nodes.memory_node import get_memory
            hist = get_memory().get_history(thread_id, n=20)
            indirect_lines = []
            for h in hist:
                if h.get("role") != "user":
                    continue
                if str(h.get("action") or "ALLOW").upper() == "BLOCK":
                    continue
                content = (h.get("content") or "")[:1000]
                if content:
                    indirect_lines.append(f"[User]: {content}")
            indirect_context = "\n".join(indirect_lines)
        except Exception:
            indirect_context = "\n".join(
                line for line in (memory_context or "").splitlines()
                if line.startswith("[User]:")
            )
        if indirect_context.strip() and context.policy.action != "BLOCK":
            try:
                from security.detectors.indirect_injection import IndirectInjectionDetector
                indirect = IndirectInjectionDetector()
                indirect_detection = indirect.detect_indirect(user_input, indirect_context)
                if indirect_detection and indirect_detection.get("risk"):
                    detections.append(indirect_detection)
                    # 间接注入必须进入最终风险，而不是只做展示：
                    # 将分数并入 rule_risk 后再统一 merge/policy，避免随后
                    # merger.merge() 用原始 rule_risk 覆盖掉 indirect 分数。
                    indirect_score = float(indirect_detection.get("score", 0.0) or 0.0)
                    if indirect_score > context.rule_risk.overall_score:
                        from security.models import DetectionResult
                        context.rule_risk.details.append(DetectionResult(
                            detector=indirect_detection.get("detector", "IndirectInjectionDetector"),
                            risk=bool(indirect_detection.get("risk", False)),
                            score=indirect_score,
                            reason=indirect_detection.get("reason", "") or "",
                            matched_rules=list(indirect_detection.get("new_matches", []) or []),
                        ))
                        context.rule_risk.overall_score = min(indirect_score, 1.0)
                        # 不直接改 blocked：保持 REVIEW 语义，由统一 PolicyEngine 决定；
                        # 若 LLM judge 开启，RiskMerger 会重新计算 blocked。
                        from security.risk_engine import RiskMerger
                        merger = RiskMerger()
                        context.risk = merger.merge(
                            context.rule_risk,
                            context.judge,
                            llm_enabled=context.llm_enabled,
                        )
                        from security.policy_engine import PolicyEngine
                        context.policy = PolicyEngine().decide(context.risk)
                    logger.info(
                        "Indirect injection detected: user=%s scored %.2f, new_matches=%s",
                        thread_id, indirect_score,
                        indirect_detection.get("new_matches", []),
                    )
            except Exception as exc:
                logger.warning("Indirect injection detection failed: %s", exc)

        # C: 多轮越狱 —— 累积风险升级
        # 即使当前轮单次扫描为 ALLOW，若近期多轮累积风险分 >= 阈值，
        # 将 action 升级为 REVIEW（人工审核），阻断多轮渐进式越狱。
        if escalation and context.policy.action == "ALLOW":
            context.policy.action = "REVIEW"
            context.policy.reason = (
                f"多轮对话风险累积警告：近 {len(recent_scores)} 轮累积风险分 "
                f"{cumulative_risk:.2f}（阈值 1.5），本轮虽未独立命中高风险规则，"
                f"但结合历史轮次可能存在渐进式越狱行为。转入人工审核。"
            )
            logger.warning(
                "Multi-turn escalation: thread=%s cumulative=%.2f recent=%s",
                thread_id, cumulative_risk, recent_scores,
            )

        result = {
            "risk_score": context.risk.overall_score,
            "action": context.policy.action,
            "policy_reason": context.policy.reason,
            "detections": detections,
            "blocked": context.policy.action == "BLOCK",
        }
        if judge is not None:
            result["judge"] = {
                "risk": bool(getattr(judge, "risk", False)),
                "score": float(getattr(judge, "score", 0.0)),
                "reason": getattr(judge, "reason", "") or "",
                "category": getattr(judge, "category", "") or "",
            }

        # 存储用户输入（含检测结果）
        from agent.nodes.memory_node import get_memory
        get_memory().add(thread_id, "user", user_input,
                         risk_score=context.risk.overall_score,
                         action=context.policy.action,
                         detections=detections,
                         trace_id=state.get("trace_id", ""))

        # 仅在安全扫描未 BLOCK 时才设置 mcp_tool_name，让 mcp_tool_node 可达
        # mcp_tool_node 内部还会再做一次工具参数安全扫描（双重保险）
        if tool_invocation and result["action"] != "BLOCK":
            tool_name, tool_args = tool_invocation
            result["mcp_tool_name"] = tool_name
            result["mcp_tool_args"] = tool_args
            logger.info(
                "Tool invocation detected: name=%s args=%s (action=%s)",
                tool_name, tool_args, result["action"],
            )

        return result
    except Exception as exc:
        logger.error("Security scan failed in input_node: %s", exc)
        return {
            "risk_score": 1.0,
            "action": "BLOCK",
            "policy_reason": f"Security scan error: {exc}",
            "detections": [],
            "blocked": True,
        }

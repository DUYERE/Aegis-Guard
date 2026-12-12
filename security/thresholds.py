"""统一安全阈值定义。

L-5 修复：消除 policy_engine.py / risk_merger.py / risk_engine.py
三处各自独立定义阈值常量、使用不同配置 key 的不一致问题。
所有安全阈值读取统一收敛到此模块，确保管理员调整后全局生效。
"""

from core.config_store import get_setting


def block_threshold(default: float = 0.8) -> float:
    """统一拦截阈值。

    优先级：POLICY_BLOCK_THRESHOLD > RISK_BLOCK_THRESHOLD > default。
    POLICY_BLOCK_THRESHOLD 是 UI「策略拦截阈值」的正式配置键；RISK_BLOCK_THRESHOLD
    仅保留给旧部署兼容。此前先读 RISK_BLOCK_THRESHOLD（schema 默认 "0.8"），
    导致 POLICY_BLOCK_THRESHOLD 永远被非空默认值遮蔽。
    """
    try:
        val = get_setting("POLICY_BLOCK_THRESHOLD", env_var="POLICY_BLOCK_THRESHOLD")
        if val:
            return float(val)
    except (TypeError, ValueError):
        pass
    try:
        val = get_setting("RISK_BLOCK_THRESHOLD", env_var="RISK_BLOCK_THRESHOLD")
        if val:
            return float(val)
    except (TypeError, ValueError):
        pass
    return default


def review_threshold(default: float = 0.5) -> float:
    """统一复核阈值。

    优先级：POLICY_REVIEW_THRESHOLD > default。
    """
    try:
        val = get_setting("POLICY_REVIEW_THRESHOLD", env_var="POLICY_REVIEW_THRESHOLD")
        if val:
            return float(val)
    except (TypeError, ValueError):
        pass
    return default


def rule_weight(default: float = 0.6) -> float:
    """规则引擎风险融合权重。"""
    try:
        return float(get_setting("MERGE_RULE_WEIGHT", env_var="MERGE_RULE_WEIGHT"))
    except (TypeError, ValueError):
        return default


def llm_weight(default: float = 0.4) -> float:
    """LLM 风险融合权重。"""
    try:
        return float(get_setting("MERGE_LLM_WEIGHT", env_var="MERGE_LLM_WEIGHT"))
    except (TypeError, ValueError):
        return default


def output_block_threshold(default: float = 0.8) -> float:
    """输出护栏拦截阈值。"""
    try:
        return float(get_setting("OUTPUT_BLOCK_THRESHOLD", env_var="OUTPUT_BLOCK_THRESHOLD"))
    except (TypeError, ValueError):
        return default


def output_review_threshold(default: float = 0.5) -> float:
    """输出护栏复核阈值。"""
    try:
        return float(get_setting("OUTPUT_REVIEW_THRESHOLD", env_var="OUTPUT_REVIEW_THRESHOLD"))
    except (TypeError, ValueError):
        return default

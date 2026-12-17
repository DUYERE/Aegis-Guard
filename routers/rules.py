"""规则管理路由：/rules/*。"""
import logging

from fastapi import APIRouter, Body, Depends, HTTPException

from core.schemas import RuleCreateRequest, RuleUpdateRequest
from core.utils import _apply_rule_change_and_reload, _find_rule_in_files, _reload_security_rules
from security.rule_repository import DETECTOR_TO_FILE, RuleRepository
from security.user_auth import require_login, require_user_admin, User

logger = logging.getLogger("ai-security")

router = APIRouter(prefix="/rules", tags=["rules"])


@router.get("")
def list_rules(_user: User = Depends(require_login)):
    """列出所有已加载的安全规则。"""
    file_to_detector = {v: k for k, v in DETECTOR_TO_FILE.items()}
    all_rules = []
    rule_files = ["injection", "jailbreak", "prompt_leak", "memory_poisoning", "tool_injection", "adversarial_suffix"]
    for rule_file in rule_files:
        try:
            rules = RuleRepository.load(rule_file)
            detector_name = file_to_detector.get(rule_file, f"{rule_file}Detector")
            for rule in rules:
                pattern = rule.pattern
                if hasattr(pattern, 'pattern'):
                    pattern = pattern.pattern
                all_rules.append({
                    "detector": detector_name,
                    "name": rule.name,
                    "type": rule.type,
                    "pattern": str(pattern),
                    "score": rule.score,
                })
        except Exception as e:
            # 不再静默跳过，记录日志便于排障
            logger.error("Failed to load rules from %s.yaml: %s", rule_file, e, exc_info=True)

    # 真实注册的检测器总数（含无 yaml 规则的检测器，如 EncodingBypassDetector）
    # 前端"检测器"统计卡片用此值，避免与规则去重数不一致。
    # 不再实例化整套 PromptScanner（那会加载 YAML 并构建 AC 自动机）。
    try:
        from security.prompt_scanner import PromptScanner
        detectors_total = PromptScanner.detector_count()
    except Exception as exc:
        logger.warning("Failed to count registered detectors: %s", exc)
        detectors_total = len(set(r["detector"] for r in all_rules))

    return {
        "total": len(all_rules),
        "detectors_total": detectors_total,
        "rules": all_rules,
        "message": "规则通过 YAML 文件管理。修改 security/rules/*.yaml 后调用 POST /rules/reload 热加载。",
    }


@router.post("/reload")
def reload_rules(_admin: User = Depends(require_user_admin)):
    """热加载所有安全规则（无需重启服务）。"""
    rule_files = ["injection", "jailbreak", "prompt_leak", "memory_poisoning", "tool_injection", "adversarial_suffix"]

    # 统一热加载：刷新规则仓库/检测器并同步更新主 pipeline 与网关 rules-only pipeline
    _reload_security_rules()

    reloaded = []
    for rule_file in rule_files:
        rules = RuleRepository.load(rule_file)
        reloaded.append({"file": f"security/rules/{rule_file}.yaml", "count": len(rules)})

    # 同步热加载 RAG 扫描规则（rag/rules.yaml）
    try:
        from rag.document_scanner import reload_rules as _reload_rag_rules
        m_count, s_count = _reload_rag_rules()
        reloaded.append({"file": "rag/rules.yaml", "count": m_count + s_count,
                         "detail": f"{m_count} malicious + {s_count} sensitive"})
    except Exception as exc:
        reloaded.append({"file": "rag/rules.yaml", "error": str(exc)})

    return {"status": "reloaded", "details": reloaded}


@router.post("/trial")
def trial_rules(payload: dict = Body(...), _user: User = Depends(require_login)):
    """规则试跑：用当前已加载的规则集扫描一段文本，返回命中规则与判定结果。"""
    text = str(payload.get("text") or payload.get("prompt") or "")
    if not text.strip():
        raise HTTPException(status_code=400, detail="text 不能为空")
    if len(text) > 20000:
        raise HTTPException(status_code=400, detail="text 过长（上限 20000 字符）")
    detector_filter = str(payload.get("detector") or "").strip()
    rule_filter = str(payload.get("rule_name") or "").strip()
    try:
        from core.instances import get_rules_pipeline
        context = get_rules_pipeline().run(text)
    except Exception as exc:
        logger.exception("Rule trial failed")
        raise HTTPException(status_code=500, detail=f"规则试跑失败: {exc}") from exc

    detections = []
    matched_rules = []
    seen = set()
    for det in getattr(context, "detections", None) or []:
        det_name = getattr(det, "detector", "") or ""
        det_rules = list(getattr(det, "matched_rules", None) or [])
        if detector_filter and det_name != detector_filter:
            continue
        if rule_filter and rule_filter not in det_rules:
            continue
        if not getattr(det, "risk", False) and not det_rules:
            continue
        det_dict = {
            "detector": det_name,
            "score": float(getattr(det, "score", 0.0) or 0.0),
            "risk": bool(getattr(det, "risk", False)),
            "reason": getattr(det, "reason", "") or "",
            "matched_rules": det_rules,
        }
        detections.append(det_dict)
        for name in det_rules:
            if name not in seen:
                seen.add(name)
                matched_rules.append(name)
    def _overall_score(value) -> float:
        """兼容 float / RiskReport / PolicyDecision 三种分值载体。"""
        if value is None:
            return 0.0
        if isinstance(value, (int, float)):
            return float(value)
        return float(getattr(value, "overall_score", getattr(value, "risk_score", 0.0)) or 0.0)

    if detector_filter or rule_filter:
        max_score = max((d["score"] for d in detections), default=0.0)
        risk_score = round(max_score, 4)
        action = "BLOCK" if risk_score >= 0.8 else ("REVIEW" if risk_score >= 0.5 else "ALLOW")
    else:
        policy = getattr(context, "policy", None)
        risk_score = _overall_score(policy)
        if not risk_score:
            risk_score = _overall_score(getattr(context, "risk", None))
        action = str(getattr(policy, "action", "ALLOW") or "ALLOW")

    return {
        "action": action,
        "risk_score": round(risk_score, 4),
        "rule_risk": round(_overall_score(getattr(context, "rule_risk", None)), 4),
        "reason": str(getattr(getattr(context, "policy", None), "reason", "") or ""),
        "latency_ms": round(float(getattr(context, "latency_ms", 0.0) or 0.0), 2),
        "matched_rules": matched_rules,
        "detections": detections,
    }


@router.post("")
def create_rule(req: RuleCreateRequest, _admin: User = Depends(require_user_admin)):
    """新增规则。同 name（跨文件）已存在则返回 409。"""
    try:
        RuleRepository.validate_rule_dict({
            "name": req.name,
            "type": req.type,
            "pattern": req.pattern,
            "score": req.score,
        })
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    file_name = RuleRepository.get_file_for_detector(req.detector)
    if not file_name:
        raise HTTPException(
            status_code=400,
            detail=f"未知的 detector: {req.detector}，支持的检测器: {list(DETECTOR_TO_FILE.keys())}",
        )

    if _find_rule_in_files(req.name) is not None:
        raise HTTPException(status_code=409, detail=f"规则名已存在: {req.name}")

    rules = RuleRepository.load_raw(file_name)
    rules.append({
        "name": req.name,
        "type": req.type,
        "pattern": req.pattern,
        "score": req.score,
    })
    try:
        RuleRepository.save_raw(file_name, rules)
    except OSError as exc:
        raise HTTPException(status_code=500, detail=f"规则文件写入失败: {exc}")

    _apply_rule_change_and_reload()
    return {
        "status": "created",
        "rule": {"detector": req.detector, "name": req.name, "type": req.type, "pattern": req.pattern, "score": req.score},
    }


@router.put("/{rule_name}")
def update_rule(rule_name: str, req: RuleUpdateRequest, _admin: User = Depends(require_user_admin)):
    """更新规则。可改字段：detector(移动)、name、type、pattern、score。"""
    found = _find_rule_in_files(rule_name)
    if not found:
        raise HTTPException(status_code=404, detail=f"规则不存在: {rule_name}")
    file_name, existing = found

    updated = dict(existing)
    current_detector = next(
        (det for det, fn in DETECTOR_TO_FILE.items() if fn == file_name),
        None,
    )
    target_detector = req.detector if req.detector else current_detector
    if req.detector and RuleRepository.get_file_for_detector(req.detector) is None:
        raise HTTPException(
            status_code=400,
            detail=f"未知的 detector: {req.detector}，支持的检测器: {list(DETECTOR_TO_FILE.keys())}",
        )
    target_file = RuleRepository.get_file_for_detector(target_detector) if target_detector else file_name

    if req.name is not None:
        updated["name"] = req.name
    if req.type is not None:
        updated["type"] = req.type
    if req.pattern is not None:
        updated["pattern"] = req.pattern
    if req.score is not None:
        updated["score"] = req.score

    try:
        RuleRepository.validate_rule_dict(updated)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    final_name = updated["name"]
    if final_name != rule_name:
        if _find_rule_in_files(final_name) is not None:
            raise HTTPException(status_code=409, detail=f"规则名已存在: {final_name}")

    src_rules = [r for r in RuleRepository.load_raw(file_name) if r.get("name") != rule_name]
    RuleRepository.save_raw(file_name, src_rules)

    dst_rules = RuleRepository.load_raw(target_file)
    dst_rules.append(updated)
    RuleRepository.save_raw(target_file, dst_rules)

    _apply_rule_change_and_reload()
    return {
        "status": "updated",
        "rule": {"detector": target_detector, "name": updated["name"], "type": updated["type"], "pattern": updated["pattern"], "score": updated["score"]},
    }


@router.delete("/{rule_name}")
def delete_rule(rule_name: str, _admin: User = Depends(require_user_admin)):
    """删除规则。"""
    found = _find_rule_in_files(rule_name)
    if not found:
        raise HTTPException(status_code=404, detail=f"规则不存在: {rule_name}")
    file_name, _ = found

    rules = [r for r in RuleRepository.load_raw(file_name) if r.get("name") != rule_name]
    try:
        RuleRepository.save_raw(file_name, rules)
    except OSError as exc:
        raise HTTPException(status_code=500, detail=f"规则文件写入失败: {exc}")

    _apply_rule_change_and_reload()
    return {"status": "deleted", "name": rule_name}

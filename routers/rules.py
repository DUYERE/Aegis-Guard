"""规则管理路由：/rules/*。"""
import importlib
import logging
import sys

from fastapi import APIRouter, Depends, HTTPException

from core.instances import get_pipeline
from core.schemas import RuleCreateRequest, RuleUpdateRequest
from core.utils import _apply_rule_change_and_reload, _find_rule_in_files
from security.rule_repository import DETECTOR_TO_FILE, RuleLoader
from security.user_auth import require_login, require_user_admin, User

logger = logging.getLogger("ai-security")

router = APIRouter(prefix="/rules", tags=["rules"])


@router.get("")
def list_rules(_user: User = Depends(require_login)):
    """列出所有已加载的安全规则。"""
    file_to_detector = {v: k for k, v in DETECTOR_TO_FILE.items()}
    all_rules = []
    rule_files = ["injection", "jailbreak", "prompt_leak", "memory_poisoning", "tool_injection"]
    for rule_file in rule_files:
        try:
            rules = RuleLoader.load(rule_file)
            detector_name = file_to_detector.get(rule_file, f"{rule_file}Detector")
            for rule in rules:
                pattern = rule.pattern
                if hasattr(pattern, 'pattern'):
                    pattern = pattern.pattern
                all_rules.append({
                    "detector": detector_name,
                    "name": rule.name,
                    "type": rule.type,
                    "pattern": str(pattern)[:200],
                    "score": rule.score,
                })
        except Exception as e:
            # 不再静默跳过，记录日志便于排障
            logger.error("Failed to load rules from %s.yaml: %s", rule_file, e, exc_info=True)
    return {
        "total": len(all_rules),
        "rules": all_rules,
        "message": "规则通过 YAML 文件管理。修改 security/rules/*.yaml 后调用 POST /rules/reload 热加载。",
    }


@router.post("/reload")
def reload_rules(_admin: User = Depends(require_user_admin)):
    """热加载所有安全规则（无需重启服务）。"""
    rule_files = ["injection", "jailbreak", "prompt_leak", "memory_poisoning", "tool_injection"]
    modules_to_reload = [
        "security.detectors.injection",
        "security.detectors.jailbreak",
        "security.detectors.prompt_leak",
        "security.detectors.memory_poisoning",
        "security.detectors.tool_injection",
    ]

    reloaded = []
    for mod_name in modules_to_reload:
        if mod_name in sys.modules:
            importlib.reload(sys.modules[mod_name])
    if "security.rule_repository" in sys.modules:
        importlib.reload(sys.modules["security.rule_repository"])
    if "security.rule" in sys.modules:
        importlib.reload(sys.modules["security.rule"])

    for rule_file in rule_files:
        rules = RuleLoader.load(rule_file)
        reloaded.append({"file": f"security/rules/{rule_file}.yaml", "count": len(rules)})

    if "security.scanner" in sys.modules:
        importlib.reload(sys.modules["security.scanner"])
    from security.scanner import PromptScanner
    get_pipeline().scanner = PromptScanner()

    # 同步热加载 RAG 扫描规则（rag/rules.yaml）
    try:
        from rag.scanner import reload_rules as _reload_rag_rules
        m_count, s_count = _reload_rag_rules()
        reloaded.append({"file": "rag/rules.yaml", "count": m_count + s_count,
                         "detail": f"{m_count} malicious + {s_count} sensitive"})
    except Exception as exc:
        reloaded.append({"file": "rag/rules.yaml", "error": str(exc)})

    return {"status": "reloaded", "details": reloaded}


@router.post("")
def create_rule(req: RuleCreateRequest, _admin: User = Depends(require_user_admin)):
    """新增规则。同 name（跨文件）已存在则返回 409。"""
    try:
        RuleLoader.validate_rule_dict({
            "name": req.name,
            "type": req.type,
            "pattern": req.pattern,
            "score": req.score,
        })
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    file_name = RuleLoader.get_file_for_detector(req.detector)
    if not file_name:
        raise HTTPException(
            status_code=400,
            detail=f"未知的 detector: {req.detector}，支持的检测器: {list(DETECTOR_TO_FILE.keys())}",
        )

    if _find_rule_in_files(req.name) is not None:
        raise HTTPException(status_code=409, detail=f"规则名已存在: {req.name}")

    rules = RuleLoader.load_raw(file_name)
    rules.append({
        "name": req.name,
        "type": req.type,
        "pattern": req.pattern,
        "score": req.score,
    })
    try:
        RuleLoader.save_raw(file_name, rules)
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
    if req.detector and RuleLoader.get_file_for_detector(req.detector) is None:
        raise HTTPException(
            status_code=400,
            detail=f"未知的 detector: {req.detector}，支持的检测器: {list(DETECTOR_TO_FILE.keys())}",
        )
    target_file = RuleLoader.get_file_for_detector(target_detector) if target_detector else file_name

    if req.name is not None:
        updated["name"] = req.name
    if req.type is not None:
        updated["type"] = req.type
    if req.pattern is not None:
        updated["pattern"] = req.pattern
    if req.score is not None:
        updated["score"] = req.score

    try:
        RuleLoader.validate_rule_dict(updated)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    final_name = updated["name"]
    if final_name != rule_name:
        if _find_rule_in_files(final_name) is not None:
            raise HTTPException(status_code=409, detail=f"规则名已存在: {final_name}")

    src_rules = [r for r in RuleLoader.load_raw(file_name) if r.get("name") != rule_name]
    RuleLoader.save_raw(file_name, src_rules)

    dst_rules = RuleLoader.load_raw(target_file)
    dst_rules.append(updated)
    RuleLoader.save_raw(target_file, dst_rules)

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

    rules = [r for r in RuleLoader.load_raw(file_name) if r.get("name") != rule_name]
    try:
        RuleLoader.save_raw(file_name, rules)
    except OSError as exc:
        raise HTTPException(status_code=500, detail=f"规则文件写入失败: {exc}")

    _apply_rule_change_and_reload()
    return {"status": "deleted", "name": rule_name}

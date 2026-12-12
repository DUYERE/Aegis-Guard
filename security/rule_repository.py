from pathlib import Path
import logging
import os
import re
import tempfile
import yaml
from security.rule import Rule

logger = logging.getLogger("ai-security")


# 检测器名 → YAML 文件名映射（前端增删改按 detector 归类落盘）
DETECTOR_TO_FILE: dict[str, str] = {
    "InjectionDetector": "injection",
    "JailbreakDetector": "jailbreak",
    "PromptLeakDetector": "prompt_leak",
    "MemoryPoisoningDetector": "memory_poisoning",
    "ToolInjectionDetector": "tool_injection",
    "AdversarialSuffixDetector": "adversarial_suffix",
}

# 合法的规则类型
VALID_RULE_TYPES = {"keyword", "regex"}


class RuleRepository:

    @staticmethod
    def load(rule_file: str) -> list[Rule]:
        file_path = (
            Path(__file__).parent / "rules" / f"{rule_file}.yaml"
        )

        if not file_path.exists():
            logger.warning("Rule file not found: %s", file_path)
            return []

        try:
            with open(file_path, "r", encoding="utf-8") as f:
                data = yaml.safe_load(f)
        except yaml.YAMLError as exc:
            logger.error("Failed to parse YAML %s: %s", file_path, exc)
            return []
        except OSError as exc:
            logger.error("Failed to read rule file %s: %s", file_path, exc)
            return []

        if not data or "rules" not in data:
            logger.warning("Rule file %s has no 'rules' key", file_path)
            return []

        rules = []
        for item in data["rules"]:
            try:
                if not isinstance(item, dict):
                    logger.error("Skipping non-dict rule entry in %s", file_path)
                    continue
                rule_type = item.get("type", "keyword")
                if rule_type not in VALID_RULE_TYPES:
                    logger.error(
                        "Skipping rule '%s' with invalid type '%s' (allowed: %s)",
                        item.get("name", "unknown"), rule_type, VALID_RULE_TYPES,
                    )
                    continue
                pattern = item["pattern"]
                if rule_type == "regex":
                    try:
                        pattern = re.compile(pattern, re.IGNORECASE)
                    except re.error as exc:
                        logger.error("Invalid regex pattern in rule '%s': %s", item.get("name", "unknown"), exc)
                        continue
                score = item["score"]
                try:
                    score = float(score)
                except (TypeError, ValueError):
                    logger.error(
                        "Skipping rule '%s' with non-numeric score '%s'",
                        item.get("name", "unknown"), score,
                    )
                    continue
                rules.append(
                    Rule(
                        name=item["name"],
                        pattern=pattern,
                        score=score,
                        type=rule_type,
                    )
                )
            except Exception as exc:  # 单条规则缺陷不应导致整个应用启动失败
                logger.error(
                    "Skipping malformed rule entry in %s: %s", file_path, exc
                )
                continue

        return rules

    @staticmethod
    def get_file_for_detector(detector: str) -> str | None:
        """根据检测器名返回 YAML 文件名（不含扩展名）。"""
        return DETECTOR_TO_FILE.get(detector)

    @staticmethod
    def load_raw(rule_file: str) -> list[dict]:
        """以原始 dict 形式加载规则（保留 type=regex 的字符串 pattern，便于编辑回写）。"""
        file_path = Path(__file__).parent / "rules" / f"{rule_file}.yaml"
        if not file_path.exists():
            return []
        try:
            with open(file_path, "r", encoding="utf-8") as f:
                data = yaml.safe_load(f)
        except (yaml.YAMLError, OSError) as exc:
            logger.error("Failed to load raw rules %s: %s", file_path, exc)
            return []
        return (data or {}).get("rules", []) or []

    @staticmethod
    def save_raw(rule_file: str, rules: list[dict]) -> None:
        """将规则列表写回 YAML 文件（同目录临时文件 + os.replace 原子替换）。

        不能直接 open("w")：进程崩溃/磁盘满会留下半截 YAML，而 load() 在解析
        失败时返回空列表，检测器会静默 fail-open。
        """
        file_path = Path(__file__).parent / "rules" / f"{rule_file}.yaml"
        # 排序保证可读性：按 name 字母序
        sorted_rules = sorted(rules, key=lambda r: r.get("name", ""))
        tmp_path = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=str(file_path.parent),
                prefix=f".{file_path.stem}.",
                suffix=".yaml.tmp",
                delete=False,
            ) as f:
                tmp_path = Path(f.name)
                yaml.safe_dump(
                    {"rules": sorted_rules},
                    f,
                    allow_unicode=True,
                    sort_keys=False,
                    default_flow_style=False,
                )
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp_path, file_path)
            tmp_path = None
        except OSError as exc:
            logger.error("Failed to save rules %s: %s", file_path, exc)
            raise
        finally:
            if tmp_path is not None:
                try:
                    tmp_path.unlink(missing_ok=True)
                except OSError:
                    pass

    @staticmethod
    def validate_rule_dict(rule: dict, *, partial: bool = False) -> None:
        """校验规则 dict 字段。partial=True 时允许部分字段缺失（用于更新）。
        校验失败抛出 ValueError，由调用方转换为 HTTPException。
        """
        if not isinstance(rule, dict):
            raise ValueError("规则必须是对象")

        # 名称：必填，且只允许 大写字母/数字/下划线（与现有命名保持一致）
        if "name" in rule:
            name = rule.get("name")
            if not isinstance(name, str) or not name:
                raise ValueError("name 不能为空")
            if not re.fullmatch(r"[A-Z][A-Z0-9_]*", name):
                raise ValueError(f"name 必须为大写字母/数字/下划线组合且以字母开头: {name}")
        elif not partial:
            raise ValueError("name 字段必填")

        # 类型
        if "type" in rule:
            if rule["type"] not in VALID_RULE_TYPES:
                raise ValueError(f"type 必须为 {VALID_RULE_TYPES} 之一: {rule['type']}")
        elif not partial:
            raise ValueError("type 字段必填")

        # pattern
        if "pattern" in rule:
            pattern = rule.get("pattern")
            if not isinstance(pattern, str) or not pattern:
                raise ValueError("pattern 不能为空")
            # regex 类型预校验，避免落盘后加载失败
            if rule.get("type", "keyword") == "regex":
                try:
                    re.compile(pattern)
                except re.error as exc:
                    raise ValueError(f"regex 模式无效: {exc}")
        elif not partial:
            raise ValueError("pattern 字段必填")

        # score
        if "score" in rule:
            score = rule.get("score")
            if not isinstance(score, (int, float)):
                raise ValueError("score 必须为数字")
            if not 0.0 <= float(score) <= 1.0:
                raise ValueError(f"score 必须在 [0.0, 1.0] 范围内: {score}")
        elif not partial:
            raise ValueError("score 字段必填")
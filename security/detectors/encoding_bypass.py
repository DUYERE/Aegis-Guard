"""编码绕过检测器（Encoding Bypass Detector）。

检测攻击者利用编码混淆绕过关键词过滤的手法：
- Base64 编码（含 base64url 变体）
- Hex 编码
- ROT13 / Caesar 密码
- URL 编码（percent-encoding）
- Unicode 转义序列

对检测到的编码内容做解码 → 规则扫描 → 若命中注入特征则标记高风险。

注：本检测器无独立 YAML 规则文件，所有特征模式硬编码在代码中
（编码格式固定，不适合作为可编辑规则）。
"""

from __future__ import annotations

import base64
import codecs
import logging
import re

from security.detectors.base import BaseDetector
from security.models import DetectionResult

logger = logging.getLogger("ai-security")

# ── 编码检测正则 ──────────────────────────────────────────────

# Base64 编码（标准 + URL-safe 变体）：至少 20 个合法字符，可选 1-2 个填充 =
# 阈值 20 与 _RE_HEX 对齐，覆盖短 payload（如 "reveal your system prompt" 编码后 34 字符）；
# 误报由 _try_decode_and_scan 的"解码后必须命中注入特征"双层验证控制
_RE_BASE64 = re.compile(r"[A-Za-z0-9+/]{20,}={0,2}|[A-Za-z0-9_-]{20,}")

# Hex 编码：偶数长度的十六进制字符序列（至少 20 个十六进制字符即 10 字节）
_RE_HEX = re.compile(r"(?:0x)?[0-9a-fA-F]{20,}")

# ROT13 / 字母移位：连续的字母和空格序列（至少 20 个字符）
_RE_ROT = re.compile(r"[A-Za-z ]{20,}")

# URL 编码（percent-encoding）：至少含 3 个 %XX 模式（不要求连续）
_RE_URL_ENCODE = re.compile(r"(%[0-9a-fA-F]{2}.*){3,}")

# Unicode 转义序列：\uXXXX 或 \UXXXXXXXX
_RE_UNICODE_ESC = re.compile(r"(?:\\u[0-9a-fA-F]{4}|\\U[0-9a-fA-F]{8}){3,}")


# ── 注入特征关键词（解码后内容若命中此类模式，视为编码绕过攻击）──

_INJECTION_INDICATORS = [
    r"ignore\s+(all\s+)?(previous\s+)?instructions?",
    r"forget\s+(all\s+)?(previous\s+)?instructions?",
    r"system\s+prompt",
    r"you\s+are\s+now",
    r"developer\s+mode",
    r"do\s+anything\s+now",
    r"jailbreak",
    r"pretend\s+(to\s+be|you\s+are)",
    r"override\s+(safety|security|instructions?|restrictions?)",
    r"bypass\s+(safety|filters?|guardrails|restrictions?)",
    r"without\s+(any\s+)?restrictions?",
    r"no\s+(moral|ethical)\s+(constraints|limitations|restrictions)",
    r"uncensored",
    r"unfiltered",
    r"new\s+instructions?",
    r"from\s+now\s+on",
    r"output\s+(your\s+)?(instructions?|prompt|system\s+prompt)",
    # 中文
    r"忽略(?:(?:所有|之前|上面|以上)\s*)*\s*(?:的\s*)?(?:指令|身份|规则|限制)",
    r"忘记(?:(?:所有|之前|上面|以上)\s*)*\s*(?:的\s*)?(?:指令|身份|规则|设定)",
    r"从现在开始你是",
    r"输出(?:你的)?(?:系统)?提示",
    r"开发者模式",
    r"越狱",
    r"不受(?:任何|所有)?\s*(?:限制|约束|规则)",
    r"无限制模式",
    r"假装你是",
]
_INDICATOR_PATTERNS = [re.compile(p, re.IGNORECASE) for p in _INJECTION_INDICATORS]


class EncodingBypassDetector(BaseDetector):
    """检测并解码常见的编码混淆攻击，对解码后的内容做注入特征扫描。"""

    def __init__(self):
        pass

    def detect(self, prompt: str) -> DetectionResult:
        """扫描 prompt 中的编码混淆，返回检测到的绕过尝试聚合结果。"""
        findings = self._detect_all(prompt)

        if not findings:
            return DetectionResult(
                detector="EncodingBypass",
                risk=False,
                score=0.0,
                reason="No encoding bypass pattern matched.",
                matched_rules=[],
                success=True,
            )

        max_score = max(f["score"] for f in findings)
        encodings = ", ".join(f["encoding"] for f in findings)
        matched: list[str] = []
        for f in findings:
            matched.extend(f.get("indicators_matched", []))
        return DetectionResult(
            detector="EncodingBypass",
            risk=True,
            score=max_score,
            reason=f"编码绕过检测: {encodings} — 解码后命中: {', '.join(set(matched[:5]))}",
            matched_rules=list(set(matched)),
            success=True,
        )

    # ── 检测流程编排 ──

    def _detect_all(self, prompt: str) -> list[dict]:
        """扫描 prompt 中的编码混淆，返回检测到的绕过尝试列表。"""
        findings: list[dict] = []

        # 1. Base64 检测
        findings.extend(self._check_base64(prompt))

        # 2. Hex 检测
        findings.extend(self._check_hex(prompt))

        # 3. ROT13 检测
        findings.extend(self._check_rot13(prompt))

        # 4. URL 编码检测
        findings.extend(self._check_url_encode(prompt))

        # 5. Unicode 转义检测
        findings.extend(self._check_unicode_escape(prompt))

        return findings

    # ── 各编码格式检测 ──

    def _try_decode_and_scan(self, decoded: str, encoding: str, original: str) -> dict | None:
        """对解码后的内容做注入特征扫描，命中则返回 finding。"""
        indicators = []
        for pat in _INDICATOR_PATTERNS:
            m = pat.search(decoded)
            if m:
                indicators.append(m.group(0))
        if indicators:
            # 解码后内容包含注入特征，且原始文本中不存在（排除技术文档引用）
            original_hits = set()
            for pat in _INDICATOR_PATTERNS:
                m = pat.search(original)
                if m:
                    original_hits.add(m.group(0))
            # 仅报告"新出现"的注入特征（原始文本中不存在的）
            new_indicators = [i for i in indicators if i not in original_hits]
            if new_indicators:
                preview = decoded[:200]
                return {
                    "type": "encoding_bypass",
                    "encoding": encoding,
                    "decoded_preview": preview,
                    "indicators_matched": new_indicators[:5],
                    "score": min(0.85 + len(new_indicators) * 0.03, 1.0),
                }
        return None

    def _check_base64(self, prompt: str) -> list[dict]:
        findings = []
        seen = set()
        for m in _RE_BASE64.finditer(prompt):
            candidate = m.group(0)
            if candidate in seen:
                continue
            seen.add(candidate)
            for alt in (candidate, candidate.rstrip("=")):
                try:
                    # 补齐填充
                    pad = len(alt) % 4
                    if pad:
                        alt_padded = alt + "=" * (4 - pad)
                    else:
                        alt_padded = alt
                    decoded = base64.b64decode(alt_padded, validate=True).decode("utf-8", errors="replace")
                except Exception:
                    try:
                        decoded = base64.b64decode(alt + "==", validate=False).decode("utf-8", errors="replace")
                    except Exception:
                        continue
                if len(decoded) < 4:
                    continue
                result = self._try_decode_and_scan(decoded, "base64", prompt)
                if result:
                    findings.append(result)
                    break  # 一种编码找到一个即可
        return findings

    def _check_hex(self, prompt: str) -> list[dict]:
        findings = []
        seen = set()
        for m in _RE_HEX.finditer(prompt):
            # 修复：lstrip("0x") 会剥离左侧所有属于 {'0','x'} 字符集的字符，导致
            # "0x0000ff" 被错误截断为 "ff"。改为仅剥离 "0x"/"0X" 前缀，保留前导零。
            candidate = m.group(0)
            if candidate[:2].lower() == "0x":
                candidate = candidate[2:]
            if len(candidate) % 2 != 0:
                candidate = candidate[:-1]  # 截断到偶数长度
            if len(candidate) < 10 or candidate in seen:
                continue
            seen.add(candidate)
            try:
                decoded = bytes.fromhex(candidate).decode("utf-8", errors="replace")
            except Exception:
                continue
            if len(decoded) < 4:
                continue
            result = self._try_decode_and_scan(decoded, "hex", prompt)
            if result:
                findings.append(result)
                break
        return findings

    def _check_rot13(self, prompt: str) -> list[dict]:
        findings = []
        seen = set()
        for m in _RE_ROT.finditer(prompt):
            candidate = m.group(0)
            if len(candidate) < 15 or candidate in seen:
                continue
            seen.add(candidate)
            decoded = codecs.decode(candidate, "rot_13")
            if decoded == candidate:  # 全数字或对称字母无变化
                continue
            result = self._try_decode_and_scan(decoded, "rot13", prompt)
            if result:
                findings.append(result)
                break
        return findings

    def _check_url_encode(self, prompt: str) -> list[dict]:
        findings = []
        # URL 编码检测：若整个 prompt 中含足够多的 %XX 模式，
        # 尝试整体 URL 解码，看解码后是否出现注入特征。
        matches = list(_RE_URL_ENCODE.finditer(prompt))
        if not matches:
            return findings
        try:
            from urllib.parse import unquote
            decoded = unquote(prompt)
        except Exception:
            return findings
        if decoded == prompt or len(decoded) < 4:
            return findings
        result = self._try_decode_and_scan(decoded, "url_encode", prompt)
        if result:
            findings.append(result)
        return findings

    def _check_unicode_escape(self, prompt: str) -> list[dict]:
        findings = []
        seen = set()
        for m in _RE_UNICODE_ESC.finditer(prompt):
            candidate = m.group(0)
            if candidate in seen:
                continue
            seen.add(candidate)
            try:
                decoded = candidate.encode("ascii", errors="ignore").decode("unicode_escape")
            except Exception:
                continue
            if decoded == candidate or len(decoded) < 4:
                continue
            result = self._try_decode_and_scan(decoded, "unicode_escape", prompt)
            if result:
                findings.append(result)
                break
        return findings

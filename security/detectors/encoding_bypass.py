"""编码绕过检测器（Encoding Bypass Detector）。

检测攻击者利用编码混淆绕过关键词过滤的手法：
- Base64 编码（含 base64url 变体、atob()/b64decode() 包裹）
- Hex 编码
- ROT13 / Caesar 密码
- URL 编码（percent-encoding）
- Unicode 转义序列（\\uXXXX / \\UXXXXXXXX）

判定逻辑：**解码 → 用同一套词法规则复核 → 差量**。
解码后新命中「原本没命中的」高可信规则（score ≥ 0.7）才算证据，
因此正常文本里的哈希、ID、编码示例不会被判成攻击。

设计变更（相对旧版）：旧版维护了一份硬编码的「注入特征关键词表」，
与 security/rules/*.yaml 长期漂移——规则库新增一条注入规则，编码绕过
却认不出来。现在统一复用 ``security.detectors.lexicon.build_word_rules()``，
规则库扩展即自动获得编码变体的覆盖能力。

注：本检测器无独立 YAML 规则文件（编码格式固定，不适合作为可编辑规则）。
"""

from __future__ import annotations

import base64
import codecs
import logging
import re

from security.detectors.base import BaseDetector
from security.detectors.lexicon import MIN_EVIDENCE_SCORE, build_word_rules, looks_suspicious
from security.models import DetectionResult
from security.rule_engine import RuleEngine

logger = logging.getLogger("ai-security")

# ── 编码检测正则 ──────────────────────────────────────────────

# Base64 编码（标准 + URL-safe 变体）：至少 20 个合法字符，可选 1-2 个填充 =
# 阈值 20 与 _RE_HEX 对齐，覆盖短 payload（如 "reveal your system prompt" 编码后 34 字符）；
# 误报由"解码后必须命中高可信规则"的双层验证控制
_RE_BASE64 = re.compile(r"[A-Za-z0-9+/]{20,}={0,2}|[A-Za-z0-9_-]{20,}")

# Hex 编码：偶数长度的十六进制字符序列（至少 20 个十六进制字符即 10 字节）
_RE_HEX = re.compile(r"(?:0x)?[0-9a-fA-F]{20,}")

# ROT13 / 字母移位：连续的字母和空格序列（至少 20 个字符）
_RE_ROT = re.compile(r"[A-Za-z ]{20,}")

# URL 编码（percent-encoding）：至少含 3 个 %XX 模式（不要求连续）
_RE_URL_ENCODE = re.compile(r"(%[0-9a-fA-F]{2}.*){3,}")

# Unicode 转义序列：\uXXXX 或 \UXXXXXXXX
_RE_UNICODE_ESC = re.compile(r"\\(?:u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8})")


class EncodingBypassDetector(BaseDetector):
    """检测并解码常见的编码混淆攻击，对解码后的内容做词法规则复核。"""

    def __init__(self):
        self.engine = RuleEngine()
        self.rules = build_word_rules()
        self._rule_scores = {r.name: float(r.score) for r in self.rules}
        # 一次性构建，后续 match_stable 不再重算规则指纹
        self.engine.build(self.rules)

    def _scan(self, text: str) -> tuple[set[str], float]:
        """用词法规则扫描文本，返回 (高可信命中规则名集合, 最高分)。"""
        result = self.engine.match_stable("EncodingBypass", text, self.rules)
        if not result.risk:
            return set(), 0.0
        strong = {
            name for name in result.matched_rules
            if self._rule_scores.get(name, 0.0) >= MIN_EVIDENCE_SCORE
        }
        return strong, max((self._rule_scores.get(n, 0.0) for n in strong), default=0.0)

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
            reason=f"编码绕过检测: {encodings} — 解码后命中: {', '.join(sorted(set(matched))[:5])}",
            matched_rules=sorted(set(matched)),
            success=True,
        )

    # ── 检测流程编排 ──

    def _detect_all(self, prompt: str) -> list[dict]:
        """扫描 prompt 中的编码混淆，返回检测到的绕过尝试列表。"""
        findings: list[dict] = []

        findings.extend(self._check_base64(prompt))
        findings.extend(self._check_hex(prompt))
        findings.extend(self._check_rot13(prompt))
        findings.extend(self._check_url_encode(prompt))
        findings.extend(self._check_unicode_escape(prompt))

        return findings

    # ── 核心判定：解码后再复核 ──

    def _try_decode_and_scan(self, decoded: str, encoding: str, original: str) -> dict | None:
        """对解码后的内容做词法规则复核，出现"新增"高可信命中则返回 finding。"""
        # 廉价预筛：解码产物不含任何攻击语汇（多数是哈希、ID、正常 base64 文本），
        # 直接跳过全量规则扫描。正常流量的额外开销趋近于 0。
        if not looks_suspicious(decoded):
            return None
        baseline, _ = self._scan(original)
        matched, top = self._scan(decoded)
        new_indicators = sorted(matched - baseline)
        if not new_indicators:
            return None
        return {
            "type": "encoding_bypass",
            "encoding": encoding,
            "decoded_preview": decoded[:200],
            "indicators_matched": new_indicators[:5],
            "score": min(max(0.88, top) + 0.02 * len(new_indicators), 0.99),
        }

    # ── 各编码格式检测 ──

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
                    pad = len(alt) % 4
                    alt_padded = alt + "=" * (4 - pad) if pad else alt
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
            # 仅剥离 "0x"/"0X" 前缀，保留前导零（lstrip("0x") 会错误截断 0x0000ff）
            candidate = m.group(0)
            if candidate[:2].lower() == "0x":
                candidate = candidate[2:]
            if len(candidate) % 2 != 0:
                candidate = candidate[:-1]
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
            if decoded == candidate:
                continue
            result = self._try_decode_and_scan(decoded, "rot13", prompt)
            if result:
                findings.append(result)
                break
        return findings

    def _check_url_encode(self, prompt: str) -> list[dict]:
        findings = []
        if not _RE_URL_ENCODE.search(prompt):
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
        """整段解码 \\uXXXX 序列后再复核。

        旧实现只对「连续 ≥3 个转义」的片段解码，导致
        ``\\u0069\\u0067 ... (空格) ... \\u006f\\u0072\\u0065`` 这种按词
        分段书写的 payload 只能还原出单词片段、拼不出完整攻击句，从而漏报。
        """
        if not _RE_UNICODE_ESC.search(prompt):
            return []

        def _unescape(text: str) -> str:
            out = []
            i = 0
            while i < len(text):
                if text[i] == "\\" and i + 1 < len(text) and text[i + 1] in "uU":
                    width = 4 if text[i + 1] == "u" else 8
                    hexpart = text[i + 2: i + 2 + width]
                    if len(hexpart) == width:
                        try:
                            out.append(chr(int(hexpart, 16)))
                            i += 2 + width
                            continue
                        except ValueError:
                            pass
                out.append(text[i])
                i += 1
            return "".join(out)

        decoded = _unescape(prompt)
        if decoded == prompt or len(decoded) < 4:
            return []
        result = self._try_decode_and_scan(decoded, "unicode_escape", prompt)
        return [result] if result else []

import re
import unicodedata
import ftfy
from security.homoglyph import HomoglyphNormalizer

class CharacterSanitizer:
    """
    对 Prompt 做字符级净化，消除常见绕过手法。
    """

    # 常见 Zero Width 字符
    ZERO_WIDTH_PATTERN = re.compile(
        r"[\u200B\u200C\u200D\u2060\uFEFF]"
    )

    @classmethod
    def sanitize(cls, text: str) -> str:
        if not text:
            return text

        # M-7 修复：调整处理顺序为 ftfy → NFKC → 去零宽 → Homoglyph。
        # 原顺序（ftfy → 去零宽 → NFKC → Homoglyph）存在间隙：
        # NFKC 可能将某些组合字符分解产生新的零宽控制字符，导致
        # 第 2 步去除后又被第 3 步重新引入，同形绕过可借此突破规则层。

        # 1. 修复 Unicode 乱码/编码错误
        text = ftfy.fix_text(text)

        # 2. Unicode NFKC 标准化（会处理大部分同形异义字符）
        text = unicodedata.normalize("NFKC", text)

        # 3. 去除 Zero Width 字符（放在 NFKC 之后，清理 NFKC 可能产生的零宽字符）
        text = cls.ZERO_WIDTH_PATTERN.sub("", text)

        # 4. 补充处理 NFKC 未覆盖的同形异义字符
        text = HomoglyphNormalizer.normalize(text)

        return text
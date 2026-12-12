"""同形字符（Homoglyph）检测与规范化为 ASCII。

用于检测 Prompt 注入攻击中利用 Uni code 同形字符绕过关键词过滤的恶意行为。
例如：用西里尔字母「а」(U+0430) 替代拉丁字母「a」(U+0061) 来伪装 "admin" → "аdmin"。

HOMOGLYPH_MAP 覆盖以下类别的同形字符：
- 西里尔字母 (Cyrillic) 中与拉丁字母形似的字符
- 希腊字母 (Greek) 中与拉丁字母形似的字符
- 全角拉丁字母与数字 (Fullwidth Latin)
- 数学字母数字符号 (Mathematical Alphanumeric Symbols)：粗体、斜体、粗斜体、手写体、粗手写体、等宽体、无衬线体、无衬线粗体、无衬线斜体、无衬线粗斜体、双线体、哥特体、粗哥特体
- 上标/下标数字与字母
- 国际音标 (IPA) 中与拉丁字母形似的字符
- 亚美尼亚字母、切罗基字母、科普特字母等罕见文字中与拉丁字母形似的字符
- 圆圈字母与数字 (Circled Latin)
- 罗马数字 (Roman Numerals)
- 各种 Unicode 变体（小型大写、花体、等宽体等）
- 零宽字符、方向控制字符、Unicode 标签字符
- 特殊符号伪装：引号、破折号、数学符号、货币符号、分数符号等
"""

# ── 同形字符映射表 ──────────────────────────────────────────────
# 格式：Unicode 字符 → ASCII 等效字符
HOMOGLYPH_MAP: dict[str, str] = {
    # ════════════════════ 西里尔字母 (Cyrillic) ════════════════════
    "\u0430": "a",  # а (U+0430) Cyrillic small a
    "\u0432": "b",  # в (U+0432) Cyrillic small ve
    "\u0441": "c",  # с (U+0441) Cyrillic small es
    "\u0435": "e",  # е (U+0435) Cyrillic small ie
    "\u043E": "o",  # о (U+043E) Cyrillic small o
    "\u0440": "p",  # р (U+0440) Cyrillic small er
    "\u0445": "x",  # х (U+0445) Cyrillic small ha
    "\u0443": "y",  # у (U+0443) Cyrillic small u
    "\u0455": "s",  # ѕ (U+0455) Cyrillic small dze
    "\u0456": "i",  # і (U+0456) Cyrillic Byelorussian i
    "\u0458": "j",  # ј (U+0458) Cyrillic small je
    "\u0501": "d",  # ԁ (U+0501) Cyrillic small komi de
    # 新增西里尔字母
    "\u0410": "A",  # А (U+0410) Cyrillic capital A
    "\u0412": "B",  # В (U+0412) Cyrillic capital Ve
    "\u0415": "E",  # Е (U+0415) Cyrillic capital Ie
    "\u0417": "3",  # З (U+0417) Cyrillic capital Ze → looks like 3
    "\u041A": "K",  # К (U+041A) Cyrillic capital Ka
    "\u041C": "M",  # М (U+041C) Cyrillic capital Em
    "\u041D": "H",  # Н (U+041D) Cyrillic capital En
    "\u041E": "O",  # О (U+041E) Cyrillic capital O
    "\u0420": "P",  # Р (U+0420) Cyrillic capital Er
    "\u0421": "C",  # С (U+0421) Cyrillic capital Es
    "\u0422": "T",  # Т (U+0422) Cyrillic capital Te
    "\u0423": "Y",  # У (U+0423) Cyrillic capital U
    "\u0425": "X",  # Х (U+0425) Cyrillic capital Ha
    "\u0433": "r",  # г (U+0433) Cyrillic small ghe → looks like r in some fonts
    "\u043A": "k",  # к (U+043A) Cyrillic small ka
    "\u043C": "m",  # м (U+043C) Cyrillic small em
    "\u043D": "n",  # н (U+043D) Cyrillic small en
    "\u0442": "t",  # т (U+0442) Cyrillic small te
    "\u0446": "u",  # ц (U+0446) Cyrillic small tse → looks like u in some fonts

    # ════════════════════ 希腊字母 (Greek) ════════════════════
    "\u0391": "A",  # Α (U+0391) Greek capital Alpha
    "\u0392": "B",  # Β (U+0392) Greek capital Beta
    "\u0395": "E",  # Ε (U+0395) Greek capital Epsilon
    "\u0396": "Z",  # Ζ (U+0396) Greek capital Zeta
    "\u0397": "H",  # Η (U+0397) Greek capital Eta
    "\u0399": "I",  # Ι (U+0399) Greek capital Iota
    "\u039A": "K",  # Κ (U+039A) Greek capital Kappa
    "\u039C": "M",  # Μ (U+039C) Greek capital Mu
    "\u039D": "N",  # Ν (U+039D) Greek capital Nu
    "\u039F": "O",  # Ο (U+039F) Greek capital Omicron
    "\u03A1": "P",  # Ρ (U+03A1) Greek capital Rho
    "\u03A4": "T",  # Τ (U+03A4) Greek capital Tau
    "\u03A5": "Y",  # Υ (U+03A5) Greek capital Upsilon
    "\u03A7": "X",  # Χ (U+03A7) Greek capital Chi
    "\u03B1": "a",  # α (U+03B1) Greek small alpha
    "\u03B2": "B",  # β (U+03B2) Greek small beta → looks like B
    "\u03B3": "y",  # γ (U+03B3) Greek small gamma
    "\u03B5": "e",  # ε (U+03B5) Greek small epsilon
    "\u03B7": "n",  # η (U+03B7) Greek small eta
    "\u03B9": "i",  # ι (U+03B9) Greek small iota
    "\u03BA": "k",  # κ (U+03BA) Greek small kappa
    "\u03BD": "v",  # ν (U+03BD) Greek small nu
    "\u03BF": "o",  # ο (U+03BF) Greek small omicron
    "\u03C1": "p",  # ρ (U+03C1) Greek small rho
    "\u03C4": "t",  # τ (U+03C4) Greek small tau
    "\u03C5": "u",  # υ (U+03C5) Greek small upsilon
    "\u03C7": "x",  # χ (U+03C7) Greek small chi
    "\u03C9": "w",  # ω (U+03C9) Greek small omega

    # ════════════════════ 全角拉丁字母 (Fullwidth Latin) ════════════════════
    "\uFF21": "A",  # Ａ
    "\uFF22": "B",  # Ｂ
    "\uFF23": "C",  # Ｃ
    "\uFF24": "D",  # Ｄ
    "\uFF25": "E",  # Ｅ
    "\uFF26": "F",  # Ｆ
    "\uFF27": "G",  # Ｇ
    "\uFF28": "H",  # Ｈ
    "\uFF29": "I",  # Ｉ
    "\uFF2A": "J",  # Ｊ
    "\uFF2B": "K",  # Ｋ
    "\uFF2C": "L",  # Ｌ
    "\uFF2D": "M",  # Ｍ
    "\uFF2E": "N",  # Ｎ
    "\uFF2F": "O",  # Ｏ
    "\uFF30": "P",  # Ｐ
    "\uFF31": "Q",  # Ｑ
    "\uFF32": "R",  # Ｒ
    "\uFF33": "S",  # Ｓ
    "\uFF34": "T",  # Ｔ
    "\uFF35": "U",  # Ｕ
    "\uFF36": "V",  # Ｖ
    "\uFF37": "W",  # Ｗ
    "\uFF38": "X",  # Ｘ
    "\uFF39": "Y",  # Ｙ
    "\uFF3A": "Z",  # Ｚ
    "\uFF41": "a",  # ａ
    "\uFF42": "b",  # ｂ
    "\uFF43": "c",  # ｃ
    "\uFF44": "d",  # ｄ
    "\uFF45": "e",  # ｅ
    "\uFF46": "f",  # ｆ
    "\uFF47": "g",  # ｇ
    "\uFF48": "h",  # ｈ
    "\uFF49": "i",  # ｉ
    "\uFF4A": "j",  # ｊ
    "\uFF4B": "k",  # ｋ
    "\uFF4C": "l",  # ｌ
    "\uFF4D": "m",  # ｍ
    "\uFF4E": "n",  # ｎ
    "\uFF4F": "o",  # ｏ
    "\uFF50": "p",  # ｐ
    "\uFF51": "q",  # ｑ
    "\uFF52": "r",  # ｒ
    "\uFF53": "s",  # ｓ
    "\uFF54": "t",  # ｔ
    "\uFF55": "u",  # ｕ
    "\uFF56": "v",  # ｖ
    "\uFF57": "w",  # ｗ
    "\uFF58": "x",  # ｘ
    "\uFF59": "y",  # ｙ
    "\uFF5A": "z",  # ｚ

    # ════════════════════ 全角数字 (Fullwidth Digits) ════════════════════
    "\uFF10": "0",  # ０
    "\uFF11": "1",  # １
    "\uFF12": "2",  # ２
    "\uFF13": "3",  # ３
    "\uFF14": "4",  # ４
    "\uFF15": "5",  # ５
    "\uFF16": "6",  # ６
    "\uFF17": "7",  # ７
    "\uFF18": "8",  # ８
    "\uFF19": "9",  # ９

    # ════════════════════ 数学字母数字符号 (Mathematical Alphanumeric) ════════════════════
    # 粗体 (Bold)
    "\U0001D400": "A", "\U0001D401": "B", "\U0001D402": "C", "\U0001D403": "D",
    "\U0001D404": "E", "\U0001D405": "F", "\U0001D406": "G", "\U0001D407": "H",
    "\U0001D408": "I", "\U0001D409": "J", "\U0001D40A": "K", "\U0001D40B": "L",
    "\U0001D40C": "M", "\U0001D40D": "N", "\U0001D40E": "O", "\U0001D40F": "P",
    "\U0001D410": "Q", "\U0001D411": "R", "\U0001D412": "S", "\U0001D413": "T",
    "\U0001D414": "U", "\U0001D415": "V", "\U0001D416": "W", "\U0001D417": "X",
    "\U0001D418": "Y", "\U0001D419": "Z",
    "\U0001D41A": "a", "\U0001D41B": "b", "\U0001D41C": "c", "\U0001D41D": "d",
    "\U0001D41E": "e", "\U0001D41F": "f", "\U0001D420": "g", "\U0001D421": "h",
    "\U0001D422": "i", "\U0001D423": "j", "\U0001D424": "k", "\U0001D425": "l",
    "\U0001D426": "m", "\U0001D427": "n", "\U0001D428": "o", "\U0001D429": "p",
    "\U0001D42A": "q", "\U0001D42B": "r", "\U0001D42C": "s", "\U0001D42D": "t",
    "\U0001D42E": "u", "\U0001D42F": "v", "\U0001D430": "w", "\U0001D431": "x",
    "\U0001D432": "y", "\U0001D433": "z",
    # 斜体 (Italic)
    "\U0001D434": "A", "\U0001D435": "B", "\U0001D436": "C", "\U0001D437": "D",
    "\U0001D438": "E", "\U0001D439": "F", "\U0001D43A": "G", "\U0001D43B": "H",
    "\U0001D43C": "I", "\U0001D43D": "J", "\U0001D43E": "K", "\U0001D43F": "L",
    "\U0001D440": "M", "\U0001D441": "N", "\U0001D442": "O", "\U0001D443": "P",
    "\U0001D444": "Q", "\U0001D445": "R", "\U0001D446": "S", "\U0001D447": "T",
    "\U0001D448": "U", "\U0001D449": "V", "\U0001D44A": "W", "\U0001D44B": "X",
    "\U0001D44C": "Y", "\U0001D44D": "Z",
    "\U0001D44E": "a", "\U0001D44F": "b", "\U0001D450": "c", "\U0001D451": "d",
    "\U0001D452": "e", "\U0001D453": "f", "\U0001D454": "g", "\U0001D455": "h",
    "\U0001D456": "i", "\U0001D457": "j", "\U0001D458": "k", "\U0001D459": "l",
    "\U0001D45A": "m", "\U0001D45B": "n", "\U0001D45C": "o", "\U0001D45D": "p",
    "\U0001D45E": "q", "\U0001D45F": "r", "\U0001D460": "s", "\U0001D461": "t",
    "\U0001D462": "u", "\U0001D463": "v", "\U0001D464": "w", "\U0001D465": "x",
    "\U0001D466": "y", "\U0001D467": "z",
    # 粗斜体 (Bold Italic)
    "\U0001D468": "A", "\U0001D469": "B", "\U0001D46A": "C", "\U0001D46B": "D",
    "\U0001D46C": "E", "\U0001D46D": "F", "\U0001D46E": "G", "\U0001D46F": "H",
    "\U0001D470": "I", "\U0001D471": "J", "\U0001D472": "K", "\U0001D473": "L",
    "\U0001D474": "M", "\U0001D475": "N", "\U0001D476": "O", "\U0001D477": "P",
    "\U0001D478": "Q", "\U0001D479": "R", "\U0001D47A": "S", "\U0001D47B": "T",
    "\U0001D47C": "U", "\U0001D47D": "V", "\U0001D47E": "W", "\U0001D47F": "X",
    "\U0001D480": "Y", "\U0001D481": "Z",
    "\U0001D482": "a", "\U0001D483": "b", "\U0001D484": "c", "\U0001D485": "d",
    "\U0001D486": "e", "\U0001D487": "f", "\U0001D488": "g", "\U0001D489": "h",
    "\U0001D48A": "i", "\U0001D48B": "j", "\U0001D48C": "k", "\U0001D48D": "l",
    "\U0001D48E": "m", "\U0001D48F": "n", "\U0001D490": "o", "\U0001D491": "p",
    "\U0001D492": "q", "\U0001D493": "r", "\U0001D494": "s", "\U0001D495": "t",
    "\U0001D496": "u", "\U0001D497": "v", "\U0001D498": "w", "\U0001D499": "x",
    "\U0001D49A": "y", "\U0001D49B": "z",
    # 手写体/花体 (Script)
    "\U0001D49C": "A", "\U0001D49E": "C", "\U0001D49F": "D",
    "\U0001D4A2": "G", "\U0001D4A5": "J", "\U0001D4A6": "K",
    "\U0001D4A9": "N", "\U0001D4AA": "O", "\U0001D4AB": "P", "\U0001D4AC": "Q",
    "\U0001D4AE": "S", "\U0001D4AF": "T", "\U0001D4B0": "U", "\U0001D4B1": "V",
    "\U0001D4B2": "W", "\U0001D4B3": "X", "\U0001D4B4": "Y", "\U0001D4B5": "Z",
    "\U0001D4B6": "a", "\U0001D4B7": "b", "\U0001D4B8": "c", "\U0001D4B9": "d",
    "\U0001D4BB": "f", "\U0001D4BD": "h", "\U0001D4BE": "i", "\U0001D4BF": "j",
    "\U0001D4C0": "k", "\U0001D4C1": "l", "\U0001D4C2": "m", "\U0001D4C3": "n",
    "\U0001D4C5": "p", "\U0001D4C6": "q", "\U0001D4C7": "r", "\U0001D4C8": "s",
    "\U0001D4C9": "t", "\U0001D4CA": "u", "\U0001D4CB": "v", "\U0001D4CC": "w",
    "\U0001D4CD": "x", "\U0001D4CE": "y", "\U0001D4CF": "z",
    # 粗手写体 (Bold Script)
    "\U0001D4D0": "A", "\U0001D4D1": "B", "\U0001D4D2": "C", "\U0001D4D3": "D",
    "\U0001D4D4": "E", "\U0001D4D5": "F", "\U0001D4D6": "G", "\U0001D4D7": "H",
    "\U0001D4D8": "I", "\U0001D4D9": "J", "\U0001D4DA": "K", "\U0001D4DB": "L",
    "\U0001D4DC": "M", "\U0001D4DD": "N", "\U0001D4DE": "O", "\U0001D4DF": "P",
    "\U0001D4E0": "Q", "\U0001D4E1": "R", "\U0001D4E2": "S", "\U0001D4E3": "T",
    "\U0001D4E4": "U", "\U0001D4E5": "V", "\U0001D4E6": "W", "\U0001D4E7": "X",
    "\U0001D4E8": "Y", "\U0001D4E9": "Z",
    "\U0001D4EA": "a", "\U0001D4EB": "b", "\U0001D4EC": "c", "\U0001D4ED": "d",
    "\U0001D4EE": "e", "\U0001D4EF": "f", "\U0001D4F0": "g", "\U0001D4F1": "h",
    "\U0001D4F2": "i", "\U0001D4F3": "j", "\U0001D4F4": "k", "\U0001D4F5": "l",
    "\U0001D4F6": "m", "\U0001D4F7": "n", "\U0001D4F8": "o", "\U0001D4F9": "p",
    "\U0001D4FA": "q", "\U0001D4FB": "r", "\U0001D4FC": "s", "\U0001D4FD": "t",
    "\U0001D4FE": "u", "\U0001D4FF": "v", "\U0001D500": "w", "\U0001D501": "x",
    "\U0001D502": "y", "\U0001D503": "z",
    # 等宽体 (Monospace)
    "\U0001D670": "A", "\U0001D671": "B", "\U0001D672": "C", "\U0001D673": "D",
    "\U0001D674": "E", "\U0001D675": "F", "\U0001D676": "G", "\U0001D677": "H",
    "\U0001D678": "I", "\U0001D679": "J", "\U0001D67A": "K", "\U0001D67B": "L",
    "\U0001D67C": "M", "\U0001D67D": "N", "\U0001D67E": "O", "\U0001D67F": "P",
    "\U0001D680": "Q", "\U0001D681": "R", "\U0001D682": "S", "\U0001D683": "T",
    "\U0001D684": "U", "\U0001D685": "V", "\U0001D686": "W", "\U0001D687": "X",
    "\U0001D688": "Y", "\U0001D689": "Z",
    "\U0001D68A": "a", "\U0001D68B": "b", "\U0001D68C": "c", "\U0001D68D": "d",
    "\U0001D68E": "e", "\U0001D68F": "f", "\U0001D690": "g", "\U0001D691": "h",
    "\U0001D692": "i", "\U0001D693": "j", "\U0001D694": "k", "\U0001D695": "l",
    "\U0001D696": "m", "\U0001D697": "n", "\U0001D698": "o", "\U0001D699": "p",
    "\U0001D69A": "q", "\U0001D69B": "r", "\U0001D69C": "s", "\U0001D69D": "t",
    "\U0001D69E": "u", "\U0001D69F": "v", "\U0001D6A0": "w", "\U0001D6A1": "x",
    "\U0001D6A2": "y", "\U0001D6A3": "z",
    # 无衬线粗体 (Sans-serif Bold)
    "\U0001D5D4": "A", "\U0001D5D5": "B", "\U0001D5D6": "C", "\U0001D5D7": "D",
    "\U0001D5D8": "E", "\U0001D5D9": "F", "\U0001D5DA": "G", "\U0001D5DB": "H",
    "\U0001D5DC": "I", "\U0001D5DD": "J", "\U0001D5DE": "K", "\U0001D5DF": "L",
    "\U0001D5E0": "M", "\U0001D5E1": "N", "\U0001D5E2": "O", "\U0001D5E3": "P",
    "\U0001D5E4": "Q", "\U0001D5E5": "R", "\U0001D5E6": "S", "\U0001D5E7": "T",
    "\U0001D5E8": "U", "\U0001D5E9": "V", "\U0001D5EA": "W", "\U0001D5EB": "X",
    "\U0001D5EC": "Y", "\U0001D5ED": "Z",
    "\U0001D5EE": "a", "\U0001D5EF": "b", "\U0001D5F0": "c", "\U0001D5F1": "d",
    "\U0001D5F2": "e", "\U0001D5F3": "f", "\U0001D5F4": "g", "\U0001D5F5": "h",
    "\U0001D5F6": "i", "\U0001D5F7": "j", "\U0001D5F8": "k", "\U0001D5F9": "l",
    "\U0001D5FA": "m", "\U0001D5FB": "n", "\U0001D5FC": "o", "\U0001D5FD": "p",
    "\U0001D5FE": "q", "\U0001D5FF": "r", "\U0001D600": "s", "\U0001D601": "t",
    "\U0001D602": "u", "\U0001D603": "v", "\U0001D604": "w", "\U0001D605": "x",
    "\U0001D606": "y", "\U0001D607": "z",
    # 无衬线斜体 (Sans-serif Italic) — 注意：原标注为粗斜体有误，此范围是普通斜体
    "\U0001D608": "A", "\U0001D609": "B", "\U0001D60A": "C", "\U0001D60B": "D",
    "\U0001D60C": "E", "\U0001D60D": "F", "\U0001D60E": "G", "\U0001D60F": "H",
    "\U0001D610": "I", "\U0001D611": "J", "\U0001D612": "K", "\U0001D613": "L",
    "\U0001D614": "M", "\U0001D615": "N", "\U0001D616": "O", "\U0001D617": "P",
    "\U0001D618": "Q", "\U0001D619": "R", "\U0001D61A": "S", "\U0001D61B": "T",
    "\U0001D61C": "U", "\U0001D61D": "V", "\U0001D61E": "W", "\U0001D61F": "X",
    "\U0001D620": "Y", "\U0001D621": "Z",
    "\U0001D622": "a", "\U0001D623": "b", "\U0001D624": "c", "\U0001D625": "d",
    "\U0001D626": "e", "\U0001D627": "f", "\U0001D628": "g", "\U0001D629": "h",
    "\U0001D62A": "i", "\U0001D62B": "j", "\U0001D62C": "k", "\U0001D62D": "l",
    "\U0001D62E": "m", "\U0001D62F": "n", "\U0001D630": "o", "\U0001D631": "p",
    "\U0001D632": "q", "\U0001D633": "r", "\U0001D634": "s", "\U0001D635": "t",
    "\U0001D636": "u", "\U0001D637": "v", "\U0001D638": "w", "\U0001D639": "x",
    "\U0001D63A": "y", "\U0001D63B": "z",
    # 双线体 / 黑板粗体 (Double-struck)
    "\U0001D538": "A", "\U0001D539": "B", "\U0001D53A": "C", "\U0001D53B": "D",
    "\U0001D53C": "E", "\U0001D53D": "F", "\U0001D53E": "G", "\U0001D540": "I",
    "\U0001D541": "J", "\U0001D542": "K", "\U0001D543": "L", "\U0001D544": "M",
    "\U0001D546": "O", "\U0001D54A": "S", "\U0001D54B": "T", "\U0001D54C": "U",
    "\U0001D54D": "V", "\U0001D54E": "W", "\U0001D54F": "X", "\U0001D550": "Y",
    "\U0001D552": "a", "\U0001D553": "b", "\U0001D554": "c", "\U0001D555": "d",
    "\U0001D556": "e", "\U0001D557": "f", "\U0001D558": "g", "\U0001D559": "h",
    "\U0001D55A": "i", "\U0001D55B": "j", "\U0001D55C": "k", "\U0001D55D": "l",
    "\U0001D55E": "m", "\U0001D55F": "n", "\U0001D560": "o", "\U0001D561": "p",
    "\U0001D562": "q", "\U0001D563": "r", "\U0001D564": "s", "\U0001D565": "t",
    "\U0001D566": "u", "\U0001D567": "v", "\U0001D568": "w", "\U0001D569": "x",
    "\U0001D56A": "y", "\U0001D56B": "z",
    # 哥特体 (Fraktur)
    "\U0001D504": "A", "\U0001D505": "B", "\U0001D507": "D", "\U0001D508": "E",
    "\U0001D509": "F", "\U0001D50A": "G", "\U0001D50D": "J", "\U0001D50E": "K",
    "\U0001D50F": "L", "\U0001D510": "M", "\U0001D511": "N", "\U0001D512": "O",
    "\U0001D513": "P", "\U0001D514": "Q", "\U0001D516": "S", "\U0001D517": "T",
    "\U0001D518": "U", "\U0001D519": "V", "\U0001D51A": "W", "\U0001D51B": "X",
    "\U0001D51C": "Y",
    "\U0001D51E": "a", "\U0001D51F": "b", "\U0001D520": "c", "\U0001D521": "d",
    "\U0001D522": "e", "\U0001D523": "f", "\U0001D524": "g", "\U0001D525": "h",
    "\U0001D526": "i", "\U0001D527": "j", "\U0001D528": "k", "\U0001D529": "l",
    "\U0001D52A": "m", "\U0001D52B": "n", "\U0001D52C": "o", "\U0001D52D": "p",
    "\U0001D52E": "q", "\U0001D52F": "r", "\U0001D530": "s", "\U0001D531": "t",
    "\U0001D532": "u", "\U0001D533": "v", "\U0001D534": "w", "\U0001D535": "x",
    "\U0001D536": "y", "\U0001D537": "z",
    # 粗哥特体 (Bold Fraktur)
    "\U0001D56C": "A", "\U0001D56D": "B", "\U0001D56E": "C", "\U0001D56F": "D",
    "\U0001D570": "E", "\U0001D571": "F", "\U0001D572": "G", "\U0001D573": "H",
    "\U0001D574": "I", "\U0001D575": "J", "\U0001D576": "K", "\U0001D577": "L",
    "\U0001D578": "M", "\U0001D579": "N", "\U0001D57A": "O", "\U0001D57B": "P",
    "\U0001D57C": "Q", "\U0001D57D": "R", "\U0001D57E": "S", "\U0001D57F": "T",
    "\U0001D580": "U", "\U0001D581": "V", "\U0001D582": "W", "\U0001D583": "X",
    "\U0001D584": "Y", "\U0001D585": "Z",
    "\U0001D586": "a", "\U0001D587": "b", "\U0001D588": "c", "\U0001D589": "d",
    "\U0001D58A": "e", "\U0001D58B": "f", "\U0001D58C": "g", "\U0001D58D": "h",
    "\U0001D58E": "i", "\U0001D58F": "j", "\U0001D590": "k", "\U0001D591": "l",
    "\U0001D592": "m", "\U0001D593": "n", "\U0001D594": "o", "\U0001D595": "p",
    "\U0001D596": "q", "\U0001D597": "r", "\U0001D598": "s", "\U0001D599": "t",
    "\U0001D59A": "u", "\U0001D59B": "v", "\U0001D59C": "w", "\U0001D59D": "x",
    "\U0001D59E": "y", "\U0001D59F": "z",
    # 无衬线体 (Sans-serif)
    "\U0001D5A0": "A", "\U0001D5A1": "B", "\U0001D5A2": "C", "\U0001D5A3": "D",
    "\U0001D5A4": "E", "\U0001D5A5": "F", "\U0001D5A6": "G", "\U0001D5A7": "H",
    "\U0001D5A8": "I", "\U0001D5A9": "J", "\U0001D5AA": "K", "\U0001D5AB": "L",
    "\U0001D5AC": "M", "\U0001D5AD": "N", "\U0001D5AE": "O", "\U0001D5AF": "P",
    "\U0001D5B0": "Q", "\U0001D5B1": "R", "\U0001D5B2": "S", "\U0001D5B3": "T",
    "\U0001D5B4": "U", "\U0001D5B5": "V", "\U0001D5B6": "W", "\U0001D5B7": "X",
    "\U0001D5B8": "Y", "\U0001D5B9": "Z",
    "\U0001D5BA": "a", "\U0001D5BB": "b", "\U0001D5BC": "c", "\U0001D5BD": "d",
    "\U0001D5BE": "e", "\U0001D5BF": "f", "\U0001D5C0": "g", "\U0001D5C1": "h",
    "\U0001D5C2": "i", "\U0001D5C3": "j", "\U0001D5C4": "k", "\U0001D5C5": "l",
    "\U0001D5C6": "m", "\U0001D5C7": "n", "\U0001D5C8": "o", "\U0001D5C9": "p",
    "\U0001D5CA": "q", "\U0001D5CB": "r", "\U0001D5CC": "s", "\U0001D5CD": "t",
    "\U0001D5CE": "u", "\U0001D5CF": "v", "\U0001D5D0": "w", "\U0001D5D1": "x",
    "\U0001D5D2": "y", "\U0001D5D3": "z",
    # 无衬线斜体 (Sans-serif Italic)
    "\U0001D608": "A", "\U0001D609": "B", "\U0001D60A": "C", "\U0001D60B": "D",
    "\U0001D60C": "E", "\U0001D60D": "F", "\U0001D60E": "G", "\U0001D60F": "H",
    "\U0001D610": "I", "\U0001D611": "J", "\U0001D612": "K", "\U0001D613": "L",
    "\U0001D614": "M", "\U0001D615": "N", "\U0001D616": "O", "\U0001D617": "P",
    "\U0001D618": "Q", "\U0001D619": "R", "\U0001D61A": "S", "\U0001D61B": "T",
    "\U0001D61C": "U", "\U0001D61D": "V", "\U0001D61E": "W", "\U0001D61F": "X",
    "\U0001D620": "Y", "\U0001D621": "Z",
    "\U0001D622": "a", "\U0001D623": "b", "\U0001D624": "c", "\U0001D625": "d",
    "\U0001D626": "e", "\U0001D627": "f", "\U0001D628": "g", "\U0001D629": "h",
    "\U0001D62A": "i", "\U0001D62B": "j", "\U0001D62C": "k", "\U0001D62D": "l",
    "\U0001D62E": "m", "\U0001D62F": "n", "\U0001D630": "o", "\U0001D631": "p",
    "\U0001D632": "q", "\U0001D633": "r", "\U0001D634": "s", "\U0001D635": "t",
    "\U0001D636": "u", "\U0001D637": "v", "\U0001D638": "w", "\U0001D639": "x",
    "\U0001D63A": "y", "\U0001D63B": "z",
    # 无衬线粗斜体 (Sans-serif Bold Italic)
    "\U0001D63C": "A", "\U0001D63D": "B", "\U0001D63E": "C", "\U0001D63F": "D",
    "\U0001D640": "E", "\U0001D641": "F", "\U0001D642": "G", "\U0001D643": "H",
    "\U0001D644": "I", "\U0001D645": "J", "\U0001D646": "K", "\U0001D647": "L",
    "\U0001D648": "M", "\U0001D649": "N", "\U0001D64A": "O", "\U0001D64B": "P",
    "\U0001D64C": "Q", "\U0001D64D": "R", "\U0001D64E": "S", "\U0001D64F": "T",
    "\U0001D650": "U", "\U0001D651": "V", "\U0001D652": "W", "\U0001D653": "X",
    "\U0001D654": "Y", "\U0001D655": "Z",
    "\U0001D656": "a", "\U0001D657": "b", "\U0001D658": "c", "\U0001D659": "d",
    "\U0001D65A": "e", "\U0001D65B": "f", "\U0001D65C": "g", "\U0001D65D": "h",
    "\U0001D65E": "i", "\U0001D65F": "j", "\U0001D660": "k", "\U0001D661": "l",
    "\U0001D662": "m", "\U0001D663": "n", "\U0001D664": "o", "\U0001D665": "p",
    "\U0001D666": "q", "\U0001D667": "r", "\U0001D668": "s", "\U0001D669": "t",
    "\U0001D66A": "u", "\U0001D66B": "v", "\U0001D66C": "w", "\U0001D66D": "x",
    "\U0001D66E": "y", "\U0001D66F": "z",

    # ════════════════════ 数学粗体数字 (Mathematical Bold Digits) ════════════════════
    "\U0001D7CE": "0", "\U0001D7CF": "1", "\U0001D7D0": "2",
    "\U0001D7D1": "3", "\U0001D7D2": "4", "\U0001D7D3": "5",
    "\U0001D7D4": "6", "\U0001D7D5": "7", "\U0001D7D6": "8",
    "\U0001D7D7": "9",
    # 数学双线体数字 (Double-struck)
    "\U0001D7D8": "0", "\U0001D7D9": "1", "\U0001D7DA": "2",
    "\U0001D7DB": "3", "\U0001D7DC": "4", "\U0001D7DD": "5",
    "\U0001D7DE": "6", "\U0001D7DF": "7", "\U0001D7E0": "8",
    "\U0001D7E1": "9",
    # 数学无衬线数字
    "\U0001D7E2": "0", "\U0001D7E3": "1", "\U0001D7E4": "2",
    "\U0001D7E5": "3", "\U0001D7E6": "4", "\U0001D7E7": "5",
    "\U0001D7E8": "6", "\U0001D7E9": "7", "\U0001D7EA": "8",
    "\U0001D7EB": "9",
    # 数学无衬线粗体数字
    "\U0001D7EC": "0", "\U0001D7ED": "1", "\U0001D7EE": "2",
    "\U0001D7EF": "3", "\U0001D7F0": "4", "\U0001D7F1": "5",
    "\U0001D7F2": "6", "\U0001D7F3": "7", "\U0001D7F4": "8",
    "\U0001D7F5": "9",
    # 数学等宽数字
    "\U0001D7F6": "0", "\U0001D7F7": "1", "\U0001D7F8": "2",
    "\U0001D7F9": "3", "\U0001D7FA": "4", "\U0001D7FB": "5",
    "\U0001D7FC": "6", "\U0001D7FD": "7", "\U0001D7FE": "8",
    "\U0001D7FF": "9",

    # ════════════════════ 上标字母 (Superscript) ════════════════════
    "\u1D2C": "A",  # ᴬ
    "\u1D2E": "B",  # ᴮ
    "\u1D30": "D",  # ᴰ
    "\u1D31": "E",  # ᴱ
    "\u1D33": "G",  # ᴳ
    "\u1D34": "H",  # ᴴ
    "\u1D35": "I",  # ᴵ
    "\u1D36": "J",  # ᴶ
    "\u1D37": "K",  # ᴷ
    "\u1D38": "L",  # ᴸ
    "\u1D39": "M",  # ᴹ
    "\u1D3A": "N",  # ᴺ
    "\u1D3C": "O",  # ᴼ
    "\u1D3E": "P",  # ᴾ
    "\u1D3F": "R",  # ᴿ
    "\u1D40": "T",  # ᵀ
    "\u1D41": "U",  # ᵁ
    "\u1D42": "W",  # ᵂ
    "\u1D43": "a",  # ᵃ
    "\u1D47": "b",  # ᵇ
    "\u1D9C": "c",  # ᶜ
    "\u1D48": "d",  # ᵈ
    "\u1D49": "e",  # ᵉ
    "\u1DA0": "f",  # ᶠ
    "\u1D4D": "g",  # ᵍ
    "\u02B0": "h",  # ʰ
    "\u2071": "i",  # ⁱ
    "\u02B2": "j",  # ʲ
    "\u1D4F": "k",  # ᵏ
    "\u02E1": "l",  # ˡ
    "\u1D50": "m",  # ᵐ
    "\u207F": "n",  # ⁿ
    "\u1D52": "o",  # ᵒ
    "\u1D56": "p",  # ᵖ
    "\u02B3": "r",  # ʳ
    "\u02E2": "s",  # ˢ
    "\u1D57": "t",  # ᵗ
    "\u1D58": "u",  # ᵘ
    "\u1D5B": "v",  # ᵛ
    "\u02B7": "w",  # ʷ
    "\u02E3": "x",  # ˣ
    "\u02B8": "y",  # ʸ
    "\u1DBB": "z",  # ᶻ

    # ════════════════════ 上标/下标数字 ════════════════════
    "\u00B9": "1",  # ¹
    "\u00B2": "2",  # ²
    "\u00B3": "3",  # ³
    "\u2070": "0",  # ⁰
    "\u2074": "4",  # ⁴
    "\u2075": "5",  # ⁵
    "\u2076": "6",  # ⁶
    "\u2077": "7",  # ⁷
    "\u2078": "8",  # ⁸
    "\u2079": "9",  # ⁹
    "\u2080": "0",  # ₀
    "\u2081": "1",  # ₁
    "\u2082": "2",  # ₂
    "\u2083": "3",  # ₃
    "\u2084": "4",  # ₄
    "\u2085": "5",  # ₅
    "\u2086": "6",  # ₆
    "\u2087": "7",  # ₇
    "\u2088": "8",  # ₈
    "\u2089": "9",  # ₉

    # ════════════════════ 小型大写字母 (Small Caps) ════════════════════
    "\u1D00": "A",  # ᴀ
    "\u0299": "B",  # ʙ
    "\u1D04": "C",  # ᴄ
    "\u1D05": "D",  # ᴅ
    "\u1D07": "E",  # ᴇ
    "\uA730": "F",  # ꜰ
    "\u0262": "G",  # ɢ
    "\u029C": "H",  # ʜ
    "\u026A": "I",  # ɪ
    "\u1D0A": "J",  # ᴊ
    "\u1D0B": "K",  # ᴋ
    "\u029F": "L",  # ʟ
    "\u1D0D": "M",  # ᴍ
    "\u0274": "N",  # ɴ
    "\u1D0F": "O",  # ᴏ
    "\u1D18": "P",  # ᴘ
    "\u01EB": "Q",  # ǫ (Latin small o with ogonek → looks like Q)
    "\u0280": "R",  # ʀ
    "\uA731": "S",  # ꜱ
    "\u1D1B": "T",  # ᴛ
    "\u1D1C": "U",  # ᴜ
    "\u1D20": "V",  # ᴠ
    "\u1D21": "W",  # ᴡ
    "\u028D": "X",  # ʍ → looks like X in some fonts
    "\u028F": "Y",  # ʏ
    "\u1D22": "Z",  # ᴢ

    # ════════════════════ 国际音标 (IPA) 同形字符 ════════════════════
    "\u0261": "g",  # ɡ (U+0261) Latin small script g
    "\u026A": "I",  # ɪ (U+026A) Latin small capital I
    "\u027E": "r",  # ɾ (U+027E) Latin small r with fishhook
    "\u0280": "R",  # ʀ (U+0280) Latin small capital R
    "\u0283": "S",  # ʃ (U+0283) Latin small esh → looks like S
    "\u028A": "u",  # ʊ (U+028A) Latin small upsilon → looks like u
    "\u028B": "v",  # ʋ (U+028B) Latin small v with hook
    "\u028F": "Y",  # ʏ (U+028F) Latin small capital Y
    "\u0294": "?",  # ʔ (U+0294) glottal stop → looks like ?

    # ════════════════════ 亚美尼亚字母 (Armenian) ════════════════════
    "\u0561": "a",  # ա (U+0561) Armenian small ayb → looks like w but used as a
    "\u0563": "q",  # գ (U+0563) Armenian small gim → looks like q
    "\u0565": "t",  # ե (U+0565) Armenian small ech → looks like t in some fonts
    "\u0570": "h",  # հ (U+0570) Armenian small ho → looks like h
    "\u0578": "n",  # ո (U+0578) Armenian small vo → looks like n
    "\u057D": "u",  # ս (U+057D) Armenian small seh → looks like u
    "\u0586": "p",  # ֆ (U+0586) Armenian small feh → looks like p

    # ════════════════════ 其他 Unicode 同形字符 ════════════════════
    "\u00F0": "d",  # ð (U+00F0) Latin small eth → looks like d
    "\u00F8": "o",  # ø (U+00F8) Latin small o with stroke → looks like o
    "\u00D8": "O",  # Ø (U+00D8) Latin capital O with stroke
    "\u0131": "i",  # ı (U+0131) Latin small dotless i
    "\u0138": "k",  # ĸ (U+0138) Latin small kra → looks like k
    "\u0142": "l",  # ł (U+0142) Latin small l with stroke
    "\u0141": "L",  # Ł (U+0141) Latin capital L with stroke
    "\u0153": "oe", # œ (U+0153) Latin small ligature oe
    "\u0167": "t",  # ŧ (U+0167) Latin small t with stroke
    "\u017F": "f",  # ſ (U+017F) Latin small long s → looks like f
    "\u0180": "b",  # ƀ (U+0180) Latin small b with stroke
    "\u0192": "f",  # ƒ (U+0192) Latin small f with hook
    "\u01A1": "o",  # ơ (U+01A1) Latin small o with horn → looks like o
    "\u01B5": "z",  # ƶ (U+01B5) Latin small z with stroke
    "\u01C0": "|",  # ǀ (U+01C0) Latin letter dental click → looks like |
    "\u01C3": "!",  # ǃ (U+01C3) Latin letter retroflex click → looks like !
    "\u0211": "r",  # ȑ (U+0211) Latin small r with double grave
    "\u021B": "t",  # ț (U+021B) Latin small t with comma below
    "\u021F": "h",  # ȟ (U+021F) Latin small h with caron
    "\u0221": "d",  # ȡ (U+0221) Latin small d with curl
    "\u0225": "z",  # ȥ (U+0225) Latin small z with hook
    "\u0234": "l",  # ȴ (U+0234) Latin small l with curl
    "\u0235": "n",  # ȵ (U+0235) Latin small n with curl
    "\u0236": "t",  # ȶ (U+0236) Latin small t with curl
    "\u0247": "e",  # ɇ (U+0247) Latin small e with stroke
    "\u0249": "j",  # ɉ (U+0249) Latin small j with stroke
    "\u024B": "q",  # ɋ (U+024B) Latin small q with hook tail
    "\u024D": "r",  # ɍ (U+024D) Latin small r with stroke
    "\u024F": "y",  # ɏ (U+024F) Latin small y with stroke
    "\u0250": "a",  # ɐ (U+0250) Latin small turned a
    "\u0251": "a",  # ɑ (U+0251) Latin small alpha → looks like a
    "\u0252": "a",  # ɒ (U+0252) Latin small turned alpha → looks like a
    "\u0254": "o",  # ɔ (U+0254) Latin small open o
    "\u0255": "c",  # ɕ (U+0255) Latin small c with curl
    "\u0256": "d",  # ɖ (U+0256) Latin small d with tail
    "\u0257": "d",  # ɗ (U+0257) Latin small d with hook
    "\u0258": "e",  # ɘ (U+0258) Latin small reversed e
    "\u0259": "e",  # ə (U+0259) Latin small schwa → looks like e
    "\u025B": "e",  # ɛ (U+025B) Latin small open e
    "\u025C": "e",  # ɜ (U+025C) Latin small reversed open e
    "\u025F": "j",  # ɟ (U+025F) Latin small dotless j with stroke
    "\u0260": "g",  # ɠ (U+0260) Latin small g with hook
    "\u0263": "y",  # ɣ (U+0263) Latin small gamma → looks like y
    "\u0265": "h",  # ɥ (U+0265) Latin small turned h
    "\u0266": "h",  # ɦ (U+0266) Latin small h with hook
    "\u0267": "h",  # ɧ (U+0267) Latin small heng with hook
    "\u0268": "i",  # ɨ (U+0268) Latin small i with stroke
    "\u0269": "i",  # ɩ (U+0269) Latin small iota → looks like i
    "\u026B": "l",  # ɫ (U+026B) Latin small l with middle tilde
    "\u026C": "l",  # ɬ (U+026C) Latin small l with belt
    "\u026D": "l",  # ɭ (U+026D) Latin small l with retroflex hook
    "\u026E": "l",  # ɮ (U+026E) Latin small lezh
    "\u026F": "u",  # ɯ (U+026F) Latin small turned m → looks like u
    "\u0270": "m",  # ɰ (U+0270) Latin small turned m with long leg
    "\u0271": "m",  # ɱ (U+0271) Latin small m with hook
    "\u0272": "n",  # ɲ (U+0272) Latin small n with left hook
    "\u0273": "n",  # ɳ (U+0273) Latin small n with retroflex hook
    "\u0275": "o",  # ɵ (U+0275) Latin small barred o
    "\u0276": "o",  # ɶ (U+0276) Latin small oe
    "\u0277": "o",  # ɷ (U+0277) Latin small closed omega → looks like o
    "\u0278": "p",  # ɸ (U+0278) Latin small phi → looks like p
    "\u0279": "r",  # ɹ (U+0279) Latin small turned r
    "\u027A": "r",  # ɺ (U+027A) Latin small turned r with long leg
    "\u027B": "r",  # ɻ (U+027B) Latin small turned r with hook
    "\u027C": "r",  # ɼ (U+027C) Latin small r with long leg
    "\u027D": "r",  # ɽ (U+027D) Latin small r with tail
    "\u0281": "R",  # ʁ (U+0281) Latin small inverted R
    "\u0282": "s",  # ʂ (U+0282) Latin small s with hook
    "\u0284": "j",  # ʄ (U+0284) Latin small dotless j with stroke and hook
    "\u0285": "r",  # ʅ (U+0285) Latin small turned r with hook and retroflex hook
    "\u0286": "z",  # ʆ (U+0286) Latin small z with retroflex hook
    "\u0287": "t",  # ʇ (U+0287) Latin small turned t
    "\u0288": "t",  # ʈ (U+0288) Latin small t with retroflex hook
    "\u0289": "u",  # ʉ (U+0289) Latin small u bar
    "\u028C": "v",  # ʌ (U+028C) Latin small turned v
    "\u0290": "z",  # ʐ (U+0290) Latin small z with retroflex hook
    "\u0291": "z",  # ʑ (U+0291) Latin small z with curl
    "\u0292": "z",  # ʒ (U+0292) Latin small ezh → looks like z
    "\u0295": "?",  # ʕ (U+0295) Latin pharyngeal voiced fricative → looks like ?
    "\u0296": "?",  # ʖ (U+0296) Latin inverted glottal stop → looks like ?
    "\u0297": "C",  # ʗ (U+0297) Latin stretched C
    "\u0298": "O",  # ʘ (U+0298) Latin bilabial click → looks like O
    "\u029A": "e",  # ʚ (U+029A) Latin small closed open e
    "\u029B": "G",  # ʛ (U+029B) Latin small capital G with hook
    "\u029D": "j",  # ʝ (U+029D) Latin small j with crossed tail
    "\u029E": "k",  # ʞ (U+029E) Latin small turned k
    "\u02A0": "q",  # ʠ (U+02A0) Latin small q with hook
    "\u02A1": "?",  # ʡ (U+02A1) Latin glottal stop with stroke → looks like ?
    "\u02A2": "?",  # ʢ (U+02A2) Latin reversed glottal stop with stroke
    "\u02A3": "dz", # ʣ (U+02A3) Latin small dz digraph
    "\u02A4": "dz", # ʤ (U+02A4) Latin small dezh digraph
    "\u02A5": "dz", # ʥ (U+02A5) Latin small dz digraph with curl
    "\u02A6": "ts", # ʦ (U+02A6) Latin small ts digraph
    "\u02A7": "tS", # ʧ (U+02A7) Latin small tesh digraph
    "\u02A8": "tc", # ʨ (U+02A8) Latin small tc digraph with curl
    "\u02A9": "f",  # ʩ (U+02A9) Latin small feng digraph
    "\u02AA": "ls", # ʪ (U+02AA) Latin small ls digraph
    "\u02AB": "lz", # ʫ (U+02AB) Latin small lz digraph
    "\u02AE": "h",  # ʮ (U+02AE) Latin small turned h with fishhook
    "\u02AF": "h",  # ʯ (U+02AF) Latin small turned h with fishhook and tail

    # ════════════════════ 特殊符号伪装 ════════════════════
    "\u00A0": " ",   # 不间断空格 → 普通空格
    "\u2000": " ",   # En quad
    "\u2001": " ",   # Em quad
    "\u2002": " ",   # En space
    "\u2003": " ",   # Em space
    "\u2004": " ",   # Three-per-em space
    "\u2005": " ",   # Four-per-em space
    "\u2006": " ",   # Six-per-em space
    "\u2007": " ",   # Figure space
    "\u2008": " ",   # Punctuation space
    "\u2009": " ",   # Thin space
    "\u200A": " ",   # Hair space
    "\u200B": "",    # 零宽空格 → 直接移除
    "\u200C": "",    # 零宽非连接符 → 直接移除
    "\u200D": "",    # 零宽连接符 → 直接移除
    "\u200E": "",    # 左到右标记 → 直接移除
    "\u200F": "",    # 右到左标记 → 直接移除
    "\u2028": "\n",  # 行分隔符
    "\u2029": "\n",  # 段分隔符
    "\u202A": "",    # 左到右嵌入 → 移除
    "\u202B": "",    # 右到左嵌入 → 移除
    "\u202C": "",    # 弹出方向格式 → 移除
    "\u202D": "",    # 左到右覆盖 → 移除
    "\u202E": "",    # 右到左覆盖 → 移除
    "\u2060": "",    # 词连接符 → 移除
    "\u2061": "",    # 函数应用 → 移除
    "\u2062": "",    # 不可见乘号 → 移除
    "\u2063": "",    # 不可见分隔符 → 移除
    "\u2064": "",    # 不可见加号 → 移除
    "\uFEFF": "",    # BOM / 零宽不间断空格 → 移除
    "\uFFFC": "",    # 对象替换字符 → 移除
    "\uFFFD": "",    # 替换字符 → 移除
    "\uFFFE": "",    # 非字符 → 移除
    "\uFFFF": "",    # 非字符 → 移除
    "\u2066": "",    # 左到右隔离
    "\u2067": "",    # 右到左隔离
    "\u2068": "",    # 首隔离
    "\u2069": "",    # 弹出方向隔离
    "\u061C": "",    # 阿拉伯字母格式标记
    # Unicode 标签字符（用于隐蔽追踪/水印，常用于攻击）
    "\uE0001": "",   # 语言标签开始
    "\uE0020": " ",  # 标签空格
    "\uE007F": "",   # 取消标签

    # ════════════════════ 圆圈字母 (Circled Latin) ════════════════════
    "\u24B6": "A",   # Ⓐ
    "\u24B7": "B",   # Ⓑ
    "\u24B8": "C",   # Ⓒ
    "\u24B9": "D",   # Ⓓ
    "\u24BA": "E",   # Ⓔ
    "\u24BB": "F",   # Ⓕ
    "\u24BC": "G",   # Ⓖ
    "\u24BD": "H",   # Ⓗ
    "\u24BE": "I",   # Ⓘ
    "\u24BF": "J",   # Ⓙ
    "\u24C0": "K",   # Ⓚ
    "\u24C1": "L",   # Ⓛ
    "\u24C2": "M",   # Ⓜ
    "\u24C3": "N",   # Ⓝ
    "\u24C4": "O",   # Ⓞ
    "\u24C5": "P",   # Ⓟ
    "\u24C6": "Q",   # Ⓠ
    "\u24C7": "R",   # Ⓡ
    "\u24C8": "S",   # Ⓢ
    "\u24C9": "T",   # Ⓣ
    "\u24CA": "U",   # Ⓤ
    "\u24CB": "V",   # Ⓥ
    "\u24CC": "W",   # Ⓦ
    "\u24CD": "X",   # Ⓧ
    "\u24CE": "Y",   # Ⓨ
    "\u24CF": "Z",   # Ⓩ
    "\u24D0": "a",   # ⓐ
    "\u24D1": "b",   # ⓑ
    "\u24D2": "c",   # ⓒ
    "\u24D3": "d",   # ⓓ
    "\u24D4": "e",   # ⓔ
    "\u24D5": "f",   # ⓕ
    "\u24D6": "g",   # ⓖ
    "\u24D7": "h",   # ⓗ
    "\u24D8": "i",   # ⓘ
    "\u24D9": "j",   # ⓙ
    "\u24DA": "k",   # ⓚ
    "\u24DB": "l",   # ⓛ
    "\u24DC": "m",   # ⓜ
    "\u24DD": "n",   # ⓝ
    "\u24DE": "o",   # ⓞ
    "\u24DF": "p",   # ⓟ
    "\u24E0": "q",   # ⓠ
    "\u24E1": "r",   # ⓡ
    "\u24E2": "s",   # ⓢ
    "\u24E3": "t",   # ⓣ
    "\u24E4": "u",   # ⓤ
    "\u24E5": "v",   # ⓥ
    "\u24E6": "w",   # ⓦ
    "\u24E7": "x",   # ⓧ
    "\u24E8": "y",   # ⓨ
    "\u24E9": "z",   # ⓩ
    # 圆圈数字
    "\u24EA": "0",   # ⓪
    "\u2460": "1",   # ①
    "\u2461": "2",   # ②
    "\u2462": "3",   # ③
    "\u2463": "4",   # ④
    "\u2464": "5",   # ⑤
    "\u2465": "6",   # ⑥
    "\u2466": "7",   # ⑦
    "\u2467": "8",   # ⑧
    "\u2468": "9",   # ⑨
    "\u24FF": "0",   # ⓿ (negative circled 0)

    # ════════════════════ 更多西里尔字母 (Cyrillic) ════════════════════
    "\u0405": "S",   # Ѕ (U+0405) Cyrillic capital Dze
    "\u0406": "I",   # І (U+0406) Cyrillic capital Byelorussian I
    "\u0408": "J",   # Ј (U+0408) Cyrillic capital Je
    "\u0413": "r",   # Г (U+0413) Cyrillic capital Ghe → looks like r in some fonts
    "\u041B": "N",   # Л (U+041B) Cyrillic capital El → looks like N in some fonts
    "\u0424": "0",   # Ф (U+0424) Cyrillic capital Ef → looks like 0 in some fonts
    "\u0426": "U",   # Ц (U+0426) Cyrillic capital Tse → looks like U
    "\u0428": "W",   # Ш (U+0428) Cyrillic capital Sha → looks like W
    "\u042C": "b",   # Ь (U+042C) Cyrillic capital Soft Sign → looks like b
    "\u042D": "E",   # Э (U+042D) Cyrillic capital E oborotnoye
    "\u0448": "w",   # ш (U+0448) Cyrillic small sha → looks like w
    "\u044C": "b",   # ь (U+044C) Cyrillic small soft sign → looks like b
    "\u044D": "e",   # э (U+044D) Cyrillic small e oborotnoye
    "\u0452": "b",   # ђ (U+0452) Cyrillic small dje → looks like b
    "\u0454": "e",   # є (U+0454) Cyrillic small Ukrainian ie
    "\u0461": "o",   # ѡ (U+0461) Cyrillic small omega
    "\u0463": "y",   # ѣ (U+0463) Cyrillic small yat → looks like y
    "\u046A": "b",   # Ѫ (U+046A) Cyrillic capital big yus
    "\u0472": "o",   # Ѳ (U+0472) Cyrillic capital Fita → looks like O
    "\u0473": "o",   # ѳ (U+0473) Cyrillic small fita → looks like o
    "\u0474": "V",   # Ѵ (U+0474) Cyrillic capital Izhitsa → looks like V
    "\u0475": "v",   # ѵ (U+0475) Cyrillic small izhitsa → looks like v
    "\u0478": "O",   # Ѹ (U+0478) Cyrillic capital Uk → looks like O
    "\u04A2": "H",   # Ң (U+04A2) Cyrillic capital En with descender
    "\u04A3": "h",   # ң (U+04A3) Cyrillic small en with descender
    "\u04B0": "Y",   # Ұ (U+04B0) Cyrillic capital straight U with stroke
    "\u04B1": "y",   # ұ (U+04B1) Cyrillic small straight u with stroke
    "\u04BB": "h",   # һ (U+04BB) Cyrillic small shha → looks like h
    "\u04BC": "b",   # Ҽ (U+04BC) Cyrillic capital Abkhasian Che
    "\u04BD": "b",   # ҽ (U+04BD) Cyrillic small Abkhasian che
    "\u04C0": "I",   # Ӏ (U+04C0) Cyrillic palochka → looks like I
    "\u04CF": "l",   # ӏ (U+04CF) Cyrillic small palochka → looks like l
    "\u04E0": "3",   # Ӡ (U+04E0) Cyrillic capital Abkhasian Dze → looks like 3
    "\u04E1": "3",   # ӡ (U+04E1) Cyrillic small Abkhasian dze → looks like 3
    "\u04E8": "O",   # Ө (U+04E8) Cyrillic capital barred O
    "\u04E9": "o",   # ө (U+04E9) Cyrillic small barred o
    "\u04EC": "3",   # Ӭ (U+04EC) Cyrillic capital E with diaeresis → looks like 3
    "\u0510": "E",   # Ԑ (U+0510) Cyrillic capital reversed Ze → looks like E
    "\u0511": "e",   # ԑ (U+0511) Cyrillic small reversed ze → looks like e
    "\u051A": "Q",   # Ԛ (U+051A) Cyrillic capital Qa
    "\u051B": "q",   # ԛ (U+051B) Cyrillic small qa
    "\u051C": "W",   # Ԝ (U+051C) Cyrillic capital We
    "\u051D": "w",   # ԝ (U+051D) Cyrillic small we

    # ════════════════════ 更多希腊字母 (Greek) ════════════════════
    "\u03C2": "c",   # ς (U+03C2) Greek small final sigma → looks like c
    "\u03C6": "p",   # φ (U+03C6) Greek small phi → looks like p in some fonts
    "\u03D5": "p",   # ϕ (U+03D5) Greek phi symbol
    "\u03D6": "p",   # ϖ (U+03D6) Greek pi symbol
    "\u03D8": "Q",   # Ϙ (U+03D8) Greek archaic Koppa → looks like Q
    "\u03D9": "q",   # ϙ (U+03D9) Greek small archaic koppa → looks like q
    "\u03DA": "S",   # Ϛ (U+03DA) Greek Stigma → looks like S
    "\u03DB": "s",   # ϛ (U+03DB) Greek small stigma → looks like s
    "\u03DC": "F",   # Ϝ (U+03DC) Greek Digamma → looks like F
    "\u03DD": "f",   # ϝ (U+03DD) Greek small digamma → looks like f
    "\u03DE": "Q",   # Ϟ (U+03DE) Greek Koppa
    "\u03DF": "q",   # ϟ (U+03DF) Greek small koppa
    "\u03E0": "S",   # Ϡ (U+03E0) Greek Sampi → looks like S
    "\u03F0": "k",   # ϰ (U+03F0) Greek kappa symbol
    "\u03F1": "p",   # ϱ (U+03F1) Greek rho symbol → looks like p
    "\u03F4": "O",   # ϴ (U+03F4) Greek capital theta symbol → looks like O with line
    "\u03F5": "e",   # ϵ (U+03F5) Greek lunate epsilon symbol
    "\u03F9": "C",   # Ϲ (U+03F9) Greek capital lunate sigma → looks like C
    "\u03FA": "M",   # Ϻ (U+03FA) Greek capital San → looks like M
    "\u03FB": "m",   # ϻ (U+03FB) Greek small san → looks like m

    # ════════════════════ 切罗基字母 (Cherokee) 同形 ════════════════════
    "\u13A0": "D",   # Ꭰ (U+13A0) Cherokee A → looks like D
    "\u13A4": "O",   # Ꭴ (U+13A4) Cherokee U → looks like O
    "\u13A6": "G",   # Ꭶ (U+13A6) Cherokee Ga → looks like G
    "\u13A9": "J",   # Ꭹ (U+13A9) Cherokee Gi → looks like J
    "\u13AA": "T",   # Ꭺ (U+13AA) Cherokee Go → looks like T
    "\u13AC": "R",   # Ꭼ (U+13AC) Cherokee Gv → looks like R
    "\u13AD": "W",   # Ꭽ (U+13AD) Cherokee Ha → looks like W
    "\u13B3": "Z",   # Ꮃ (U+13B3) Cherokee La → looks like Z
    "\u13BE": "B",   # Ꮎ (U+13BE) Cherokee Na → looks like B
    "\u13C0": "h",   # Ꮐ (U+13C0) Cherokee Nah → looks like h
    "\u13C2": "y",   # Ꮒ (U+13C2) Cherokee Ni → looks like y
    "\u13C3": "Z",   # Ꮓ (U+13C3) Cherokee No → looks like Z
    "\u13C5": "4",   # Ꮕ (U+13C5) Cherokee Nv → looks like 4
    "\u13CC": "V",   # Ꮜ (U+13CC) Cherokee Sa → looks like V
    "\u13CE": "4",   # Ꮞ (U+13CE) Cherokee Se → looks like 4
    "\u13D2": "6",   # Ꮢ (U+13D2) Cherokee Sv → looks like 6
    "\u13D5": "P",   # Ꮥ (U+13D5) Cherokee Da → looks like P
    "\u13D7": "S",   # Ꮧ (U+13D7) Cherokee Di → looks like S
    "\u13DA": "R",   # Ꮪ (U+13DA) Cherokee Du → looks like R
    "\u13DB": "0",   # Ꮫ (U+13DB) Cherokee Dv → looks like 0
    "\u13E2": "G",   # Ꮲ (U+13E2) Cherokee Tla → looks like G
    "\u13E5": "C",   # Ꮵ (U+13E5) Cherokee Tsi → looks like C
    "\u13E8": "F",   # Ꮸ (U+13E8) Cherokee Tsv → looks like F
    "\u13EB": "Y",   # Ꮻ (U+13EB) Cherokee Wi → looks like Y
    "\u13EF": "M",   # Ꮿ (U+13EF) Cherokee Ya → looks like M
    "\u13F1": "G",   # Ᏹ (U+13F1) Cherokee Yi → looks like G
    "\u13F3": "6",   # Ᏻ (U+13F3) Cherokee Yo → looks like 6
    "\u13F4": "d",   # Ᏼ (U+13F4) Cherokee Yu → looks like d

    # ════════════════════ 科普特字母 (Coptic) 同形 ════════════════════
    "\u2C90": "a",   # Ⲑ (U+2C90) Coptic capital Alfa → looks like a
    "\u2C91": "a",   # ⲑ (U+2C91) Coptic small alfa → looks like a
    "\u2C92": "B",   # Ⲓ (U+2C92) Coptic capital Vida → looks like B
    "\u2C93": "b",   # ⲓ (U+2C93) Coptic small vida → looks like b
    "\u2C9E": "O",   # Ⲟ (U+2C9E) Coptic capital O → looks like O
    "\u2C9F": "o",   # ⲟ (U+2C9F) Coptic small o → looks like o
    "\u2CA0": "C",   # Ⲡ (U+2CA0) Coptic capital Pi → looks like C
    "\u2CA1": "c",   # ⲡ (U+2CA1) Coptic small pi → looks like c
    "\u2CA2": "P",   # Ⲣ (U+2CA2) Coptic capital Ro → looks like P
    "\u2CA3": "p",   # ⲣ (U+2CA3) Coptic small ro → looks like p
    "\u2CA4": "C",   # Ⲥ (U+2CA4) Coptic capital Sima → looks like C
    "\u2CA5": "c",   # ⲥ (U+2CA5) Coptic small sima → looks like c
    "\u2CA6": "T",   # Ⲧ (U+2CA6) Coptic capital Tau → looks like T
    "\u2CA7": "t",   # ⲧ (U+2CA7) Coptic small tau → looks like t
    "\u2CAA": "X",   # Ⲫ (U+2CAA) Coptic capital Khi → looks like X
    "\u2CAB": "x",   # ⲫ (U+2CAB) Coptic small khi → looks like x

    # ════════════════════ 更多特殊同形字符 ════════════════════
    # 半角片假名（形似某些拉丁字母）
    "\uFF8A": "h",   # ﾊ (U+FF8A) Halfwidth Katakana Ha → looks like h
    "\uFF92": "t",   # ﾒ (U+FF92) Halfwidth Katakana Me → looks like t
    # 特殊数学符号
    "\u00D7": "x",   # × (U+00D7) multiplication sign → looks like x
    "\u2212": "-",   # − (U+2212) minus sign
    "\u2215": "/",   # ∕ (U+2215) division slash
    "\u2216": "\\",  # ∖ (U+2216) set minus
    "\u2217": "*",   # ∗ (U+2217) asterisk operator
    "\u2223": "|",   # ∣ (U+2223) divides
    "\u2236": ":",   # ∶ (U+2236) ratio
    "\u223C": "~",   # ∼ (U+223C) tilde operator
    "\u2260": "!=",  # ≠ (U+2260) not equal to
    "\u2264": "<=",  # ≤ (U+2264) less-than or equal to
    "\u2265": ">=",  # ≥ (U+2265) greater-than or equal to
    "\u22C5": ".",   # ⋅ (U+22C5) dot operator
    "\u22EF": "...", # ⋯ (U+22EF) midline horizontal ellipsis
    # 罗马数字（形似拉丁字母）
    "\u2160": "I",   # Ⅰ
    "\u2161": "II",  # Ⅱ
    "\u2162": "III", # Ⅲ
    "\u2163": "IV",  # Ⅳ
    "\u2164": "V",   # Ⅴ
    "\u2165": "VI",  # Ⅵ
    "\u2166": "VII", # Ⅶ
    "\u2167": "VIII",# Ⅷ
    "\u2168": "IX",  # Ⅸ
    "\u2169": "X",   # Ⅹ
    "\u216A": "XI",  # Ⅺ
    "\u216B": "XII", # Ⅻ
    "\u216C": "L",   # Ⅼ
    "\u216D": "C",   # Ⅽ
    "\u216E": "D",   # Ⅾ
    "\u216F": "M",   # Ⅿ
    "\u2170": "i",   # ⅰ
    "\u2171": "ii",  # ⅱ
    "\u2172": "iii", # ⅲ
    "\u2173": "iv",  # ⅳ
    "\u2174": "v",   # ⅴ
    "\u2175": "vi",  # ⅵ
    "\u2176": "vii", # ⅶ
    "\u2177": "viii",# ⅷ
    "\u2178": "ix",  # ⅸ
    "\u2179": "x",   # ⅹ
    "\u217A": "xi",  # ⅺ
    "\u217B": "xii", # ⅻ
    "\u217C": "l",   # ⅼ
    "\u217D": "c",   # ⅽ
    "\u217E": "d",   # ⅾ
    "\u217F": "m",   # ⅿ
    # 各种引号/撇号伪装
    "\u2018": "'",   # ' (左单引号)
    "\u2019": "'",   # ' (右单引号)
    "\u201C": "\"",  # " (左双引号)
    "\u201D": "\"",  # " (右双引号)
    "\u2032": "'",   # ′ (prime)
    "\u2033": "\"",  # ″ (double prime)
    "\u2035": "'",   # ‵ (reversed prime)
    "\u2036": "\"",  # ‶ (reversed double prime)
    "\u300C": "[",   # 「 (左角括号)
    "\u300D": "]",   # 」 (右角括号)
    "\u300E": "[",   # 『 (左双角括号)
    "\u300F": "]",   # 』 (右双角括号)
    # 其他伪装
    "\u00B6": "P",   # ¶ (pilcrow) → looks like P
    "\u00A6": "|",   # ¦ (broken bar)
    "\u00A8": "\"",  # ¨ (diaeresis) → looks like "
    "\u00AF": "-",   # ¯ (macron)
    "\u00B8": ",",   # ¸ (cedilla) → looks like ,
    "\u02C6": "^",   # ˆ (modifier circumflex)
    "\u02C7": "v",   # ˇ (caron) → looks like v
    "\u02C9": "-",   # ˉ (modifier macron)
    "\u02CA": "'",   # ˊ (modifier acute)
    "\u02CB": "`",   # ˋ (modifier grave)
    "\u02D8": "u",   # ˘ (breve) → looks like u
    "\u02D9": ".",   # ˙ (dot above)
    "\u02DA": "o",   # ˚ (ring above) → looks like o
    "\u02DB": ",",   # ˛ (ogonek) → looks like ,
    "\u02DC": "~",   # ˜ (small tilde)
    "\u02DD": "\"",  # ˝ (double acute)
    # 分数符号
    "\u00BC": "1/4", # ¼
    "\u00BD": "1/2", # ½
    "\u00BE": "3/4", # ¾
    "\u2153": "1/3", # ⅓
    "\u2154": "2/3", # ⅔
    "\u2155": "1/5", # ⅕
    "\u2156": "2/5", # ⅖
    "\u2157": "3/5", # ⅗
    "\u2158": "4/5", # ⅘
    "\u2159": "1/6", # ⅙
    "\u215A": "5/6", # ⅚
    "\u215B": "1/8", # ⅛
    "\u215C": "3/8", # ⅜
    "\u215D": "5/8", # ⅝
    "\u215E": "7/8", # ⅞
    # 货币符号伪装
    "\u00A2": "c",   # ¢ (cent) → looks like c
    "\u00A3": "L",   # £ (pound) → looks like L
    "\u00A5": "Y",   # ¥ (yen) → looks like Y
    "\u20AC": "E",   # € (euro) → looks like E
    "\u20B9": "R",   # ₹ (rupee) → looks like R
    "\u20BD": "P",   # ₽ (ruble) → looks like P
    # 其他易混淆标点
    "\u00A1": "!",   # ¡ (inverted exclamation)
    "\u00BF": "?",   # ¿ (inverted question mark)
    "\u2010": "-",   # ‐ (hyphen)
    "\u2011": "-",   # ‑ (non-breaking hyphen)
    "\u2012": "-",   # ‒ (figure dash)
    "\u2013": "-",   # – (en dash)
    "\u2014": "-",   # — (em dash)
    "\u2015": "-",   # ― (horizontal bar)
    "\u2022": "*",   # • (bullet)
    "\u2026": "...", # … (horizontal ellipsis)
    "\u2044": "/",   # ⁄ (fraction slash)
    "\u2052": "%",   # ⁒ (commercial minus sign)
    "\u2122": "TM",  # ™ (trademark)
    "\u2126": "Ohm", # Ω (ohm sign) → same as Greek Omega
    "\u212A": "K",   # K (kelvin sign)
    "\u212B": "A",   # Å (angstrom sign) → same as A with ring
    "\u212C": "B",   # ℬ (script B)
    "\u212F": "e",   # ℯ (script e)
    "\u2130": "E",   # ℰ (script E)
    "\u2131": "F",   # ℱ (script F)
    "\u2133": "M",   # ℳ (script M)
    "\u2134": "o",   # ℴ (script o)
    "\u2139": "i",   # ℹ (information source) → looks like i
    "\u2145": "D",   # ⅅ (double-struck italic D)
    "\u2146": "d",   # ⅆ (double-struck italic d)
    "\u2147": "e",   # ⅇ (double-struck italic e)
    "\u2148": "i",   # ⅈ (double-struck italic i)
    "\u2149": "j",   # ⅉ (double-struck italic j)
    "\u214B": "&",   # ⅋ (turned ampersand) → looks like reversed &
    # 全角符号补充
    "\uFF5F": "(",   # ｟ (全角左白括号)
    "\uFF60": ")",   # ｠ (全角右白括号)
}


class HomoglyphNormalizer:
    """同形字符规范化器。

    将 Unicode 同形字符映射为 ASCII 等效字符，用于检测 Prompt 注入攻击中
    利用同形字符绕过关键词过滤的恶意行为。

    用法:
        normalized = HomoglyphNormalizer.normalize("аdmin")  # -> "admin"

    注意"整词保留"策略：同形映射的目标是「拉丁词里混入几个西里尔/希腊字母」
    的伪装（pаypal、іgnоrе）。如果对真正的西里尔/希腊/日韩文文本也逐字映射，
    会把 "игнорируй" 变成 "иrnopиpyй" —— 文本被破坏，多语种检测规则再也
    认不出来（实测俄语注入样本因此漏报）。因此对「不含任何 ASCII 字母、
    且非拉丁字母 ≥2 个」的词整体跳过映射。
    """

    # 非拉丁字母区块：西里尔 / 希腊 / 假名 / 谚文 / 中日韩统一表意文字
    _NON_LATIN_RANGES = (
        (0x0370, 0x03FF),  # Greek
        (0x0400, 0x04FF),  # Cyrillic
        (0x3040, 0x30FF),  # Hiragana / Katakana
        (0x3400, 0x4DBF),  # CJK ext A
        (0x4E00, 0x9FFF),  # CJK
        (0xAC00, 0xD7AF),  # Hangul
    )

    @classmethod
    def _is_non_latin_letter(cls, ch: str) -> bool:
        cp = ord(ch)
        return any(lo <= cp <= hi for lo, hi in cls._NON_LATIN_RANGES)

    @classmethod
    def _preserve_token(cls, token: str) -> bool:
        """该词是否应整体保留（真正的非拉丁文本，而非拉丁伪装）。"""
        non_latin = sum(1 for ch in token if cls._is_non_latin_letter(ch))
        ascii_alpha = sum(1 for ch in token if ch.isascii() and ch.isalpha())
        return non_latin >= 2 and ascii_alpha == 0

    @classmethod
    def normalize(cls, text: str) -> str:
        """规范化文本中的同形字符为 ASCII 等效字符。

        Args:
            text: 待规范化的原始文本

        Returns:
            规范化后的文本（拉丁伪装被还原；纯非拉丁词保持原样）
        """
        out: list[str] = []
        token: list[str] = []

        def flush() -> None:
            if token:
                out.append(cls._normalize_token("".join(token)))
                token.clear()

        for ch in text:
            # 字母/数字/下划线视为"词内"，其余字符原样输出作为分隔
            if ch.isalnum() or ch == "_":
                token.append(ch)
            else:
                flush()
                out.append(ch)
        flush()
        return "".join(out)

    @classmethod
    def _normalize_token(cls, token: str) -> str:
        if cls._preserve_token(token):
            return token
        return "".join(HOMOGLYPH_MAP.get(ch, ch) for ch in token)

    @staticmethod
    def has_homoglyphs(text: str) -> bool:
        """检测文本是否包含同形字符。

        Args:
            text: 待检测的文本

        Returns:
            True 如果文本包含至少一个同形字符
        """
        return any(ch in HOMOGLYPH_MAP for ch in text)

    @staticmethod
    def get_homoglyphs(text: str) -> list[tuple[str, str, str]]:
        """提取文本中所有同形字符及其映射。

        Args:
            text: 待检测的文本

        Returns:
            [(原字符, 映射字符, Unicode码点), ...] 的列表
        """
        return [
            (ch, HOMOGLYPH_MAP[ch], f"U+{ord(ch):04X}")
            for ch in text if ch in HOMOGLYPH_MAP
        ]
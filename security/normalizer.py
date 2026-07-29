import re
from security.sanitizer import CharacterSanitizer

class PromptNormalizer:

    @staticmethod
    def sanitize(prompt: str) -> str:
        return CharacterSanitizer.sanitize(prompt)

    @staticmethod
    def normalize_text(prompt: str) -> str:
        if not prompt:
            return ""
        prompt = prompt.lower()
        prompt = re.sub(r"\s+", " ", prompt)
        prompt = prompt.strip()
        return prompt
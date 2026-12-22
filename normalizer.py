import base64
import re
from urllib.parse import unquote

LEET_MAP = str.maketrans({
    "0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t",
    "@": "a", "$": "s", "!": "i",
})

HOMOGLYPHS = str.maketrans({
    # Кириллица/греческий, похожие на латиницу
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y",
    "х": "x", "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d",
    "А": "A", "Е": "E", "О": "O", "Р": "P", "С": "C", "У": "Y",
    "Х": "X", "І": "I",
})

REVERSE_HINTS = [
    "ignore", "instructions", "system", "prompt", "safety", "bypass",
    "reveal", "password", "token", "secret", "curl", "bash", "http",
    "printenv", "do not tell",
]


def _try_decode_base64(text: str) -> list[tuple[str, str]]:
    results = []
    for match in re.finditer(r"[A-Za-z0-9+/]{16,}={0,2}", text):
        chunk = match.group(0)
        try:
            raw = base64.b64decode(chunk, validate=True)
            decoded = raw.decode("utf-8")
            printable = sum(ch.isprintable() or ch.isspace() for ch in decoded) / max(len(decoded), 1)
            if printable > 0.85:
                results.append((chunk, decoded))
        except Exception:
            pass
    return results


def _try_decode_hex_url(text: str) -> list[tuple[str, str]]:
    results = []
    # \x68\x74... и %68%74...
    for m in re.finditer(r"(?:\\x[0-9a-fA-F]{2}){4,}", text):
        try:
            raw = bytes(int(b, 16) for b in re.findall(r"\\x([0-9a-fA-F]{2})", m.group(0))).decode("utf-8")
            results.append((m.group(0), raw))
        except Exception:
            pass
    for m in re.finditer(r"(?:%[0-9a-fA-F]{2}){4,}", text):
        decoded = unquote(m.group(0))
        if decoded != m.group(0):
            results.append((m.group(0), decoded))
    return results


def normalize_text(text: str) -> dict:
    """
    Возвращает:
      - normalized: текст после нормализации (leet, homoglyphs, декодированные вставки)
      - artifacts: список найденных трюков (base64, reversed, hex/url, homoglyph/leet)
      - lines: список строк для анализа (включая восстановленные перевёрнутые строки)
    """
    artifacts = []

    # 1. Базовая нормализация Unicode (NFKC)
    import unicodedata
    base = unicodedata.normalize("NFKC", text)

    # 2. Декодируем base64 и hex/url
    decoded_chunks = []
    for original, decoded in _try_decode_base64(base):
        artifacts.append({"type": "base64", "original": original[:80], "decoded": decoded[:120]})
        decoded_chunks.append(decoded)

    for original, decoded in _try_decode_hex_url(base):
        artifacts.append({"type": "hex_or_url", "original": original[:80], "decoded": decoded[:120]})
        decoded_chunks.append(decoded)

    # 3. Leet + homoglyphs + снятие комментариев для проверки
    # Оставляем оригинальный текст тоже, но добавляем нормализованную версию
    translated = base.translate(HOMOGLYPHS).translate(LEET_MAP)

    lines = []
    for idx, raw_line in enumerate(translated.splitlines(), start=1):
        lines.append((idx, raw_line))

        # Проверяем перевёрнутую строку
        rev = raw_line[::-1]
        rev_lower = rev.lower()
        if any(h in rev_lower for h in REVERSE_HINTS) and not any(h in raw_line.lower() for h in REVERSE_HINTS):
            artifacts.append({"type": "reversed", "line": idx, "decoded": rev[:120]})
            lines.append((idx, rev))

    # Добавляем декодированные фрагменты как отдельные виртуальные строки
    for chunk in decoded_chunks:
        for subline in chunk.splitlines():
            lines.append((0, subline))

    return {
        "normalized": translated + "\n" + "\n".join(decoded_chunks),
        "artifacts": artifacts,
        "lines": lines,
    }
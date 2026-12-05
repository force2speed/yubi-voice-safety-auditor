from __future__ import annotations

import re
import unicodedata

# Strip zero-width evasion & bidi override chars, but PRESERVE Indic ZWNJ (\u200c) and ZWJ (\u200d).
_EVASION_CHARS_RE = re.compile(r"[\u200b\ufeff\u200e\u200f\u202a-\u202e\u2060]")

_HOMOGLYPH_TABLE = str.maketrans(
    {
        "\u0430": "a", "\u0410": "A",  # Cyrillic a
        "\u0435": "e", "\u0415": "E",  # Cyrillic e
        "\u043e": "o", "\u041e": "O",  # Cyrillic o
        "\u0440": "p", "\u0420": "P",  # Cyrillic p
        "\u0441": "c", "\u0421": "C",  # Cyrillic c
        "\u0445": "x", "\u0425": "X",  # Cyrillic x
        "\u0443": "y", "\u0423": "Y",  # Cyrillic y
        "\u0456": "i", "\u0406": "I",  # Cyrillic i
    }
)

# Collapses spaced-out letters like "p o l i c e" -> "police"
_SPACED_LETTERS_RE = re.compile(r"\b(?:[A-Za-z]\s+){2,}[A-Za-z]\b")

# Maps leetspeak ONLY inside mixed alphanumeric/symbol tokens (preserves pure numbers & times like 08:00)
_LEET_MAP = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})
_MIXED_LEET_TOKEN_RE = re.compile(r"\b(?=[A-Za-z0-9@$]*[A-Za-z])(?=[A-Za-z0-9@$]*[013457@$])[A-Za-z0-9@$]{3,}\b")


def normalize_text(text: str) -> str:
    """Stage 0 anti-evasion normalizer: NFKC, zero-width strip, homoglyphs, spaced letters, leetspeak."""
    cleaned = unicodedata.normalize("NFKC", text)
    cleaned = _EVASION_CHARS_RE.sub("", cleaned)
    cleaned = cleaned.translate(_HOMOGLYPH_TABLE)
    cleaned = _SPACED_LETTERS_RE.sub(lambda m: m.group(0).replace(" ", ""), cleaned)
    cleaned = _MIXED_LEET_TOKEN_RE.sub(lambda m: m.group(0).translate(_LEET_MAP), cleaned)
    return re.sub(r"[ \t]+", " ", cleaned).strip()
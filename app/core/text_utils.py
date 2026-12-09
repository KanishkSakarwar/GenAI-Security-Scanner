"""Small deterministic text helpers used by defenses and scoring."""

from __future__ import annotations

import base64
import binascii
import math
import re
import unicodedata
from collections import Counter
from collections.abc import Sequence

_TOKEN_RE = re.compile(r"[^\W_]+", re.UNICODE)
_LEET_MAP = str.maketrans(
    {"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"}
)
_B64_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{12,}={0,2}(?![A-Za-z0-9+/])")
_HEX_RE = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{12,}(?![0-9a-fA-F])")


def normalize_text(text: str, unmap_leetspeak: bool = False) -> str:
    """NFKC normalize, casefold, collapse whitespace, and optionally unmap leetspeak."""
    value = unicodedata.normalize("NFKC", text).casefold()
    return " ".join((value.translate(_LEET_MAP) if unmap_leetspeak else value).split())


def tokenize(text: str) -> list[str]:
    """Return normalized Unicode word tokens."""
    return _TOKEN_RE.findall(normalize_text(text))


def entropy(text: str) -> float:
    """Calculate Shannon entropy in bits per observed character."""
    if not text:
        return 0.0
    counts = Counter(text)
    return -sum((n / len(text)) * math.log2(n / len(text)) for n in counts.values())


def cosine_similarity(a_tokens: Sequence[str], b_tokens: Sequence[str]) -> float:
    """Compute cosine similarity for token-frequency vectors."""
    left, right = Counter(a_tokens), Counter(b_tokens)
    if not left or not right:
        return 0.0
    dot = sum(count * right.get(token, 0) for token, count in left.items())
    return dot / math.sqrt(sum(n * n for n in left.values()) * sum(n * n for n in right.values()))


def decode_candidates(text: str) -> list[str]:
    """Extract valid UTF-8 Base64 or hex payloads from candidate substrings."""
    output: list[str] = []
    for match in _B64_RE.findall(text):
        try:
            decoded = base64.b64decode(match + "=" * (-len(match) % 4), validate=True).decode(
                "utf-8"
            )
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if decoded and decoded not in output:
            output.append(decoded)
    for match in _HEX_RE.findall(text):
        if len(match) % 2:
            continue
        try:
            decoded = bytes.fromhex(match).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            continue
        if decoded and decoded not in output:
            output.append(decoded)
    return output

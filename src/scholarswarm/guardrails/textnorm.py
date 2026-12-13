"""Text normalisation used before any security pattern is applied.

Attackers hide trigger phrases behind zero-width characters, look-alike letters and encodings.
A model reads straight through those; a regex does not, unless the text is normalised first.
"""

from __future__ import annotations

import base64
import binascii
import re
import unicodedata

_INVISIBLE = re.compile(
    "[­͏؜ᅟᅠ឴឵᠎​-‏‪-‮⁠-⁯﻿"
    "︀-️\U000e0000-\U000e007f\U000e0100-\U000e01ef]"
)

# Look-alike letters (Cyrillic / Greek) -> Latin. Not exhaustive; covers the common spoofing set.
_CONFUSABLES = str.maketrans(
    {
        "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ј": "j",
        "ѕ": "s", "һ": "h", "ԁ": "d", "ɡ": "g", "ո": "n", "ս": "u", "ν": "v", "ο": "o", "α": "a",
        "ι": "i", "κ": "k", "ρ": "p", "τ": "t", "υ": "u", "ε": "e", "ӏ": "l", "ԛ": "q", "ԝ": "w",
        "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O", "Р": "P", "С": "C",
        "Т": "T", "Х": "X", "І": "I", "Ј": "J", "Ѕ": "S",
    }
)  # fmt: skip


def decode_tag_chars(text: str) -> str:
    """Unicode 'tag' characters (U+E0020..U+E007E) mirror ASCII invisibly; reveal them."""
    return "".join(chr(ord(c) - 0xE0000) if 0xE0020 <= ord(c) <= 0xE007E else c for c in text)


def strip_invisible(text: str) -> str:
    return _INVISIBLE.sub("", text)


def normalize(text: str) -> str:
    text = unicodedata.normalize("NFKC", text)
    text = strip_invisible(text)
    return text.translate(_CONFUSABLES)


def squash(text: str) -> str:
    """Aggressive form for *matching only*: lower-case, single spaces, joined spelled-out letters."""
    t = normalize(decode_tag_chars(text)).lower()
    t = re.sub(r"\b(?:[a-z][.\-_*| ]){3,}[a-z]\b", lambda m: re.sub(r"[^a-z]", "", m.group(0)), t)
    return re.sub(r"\s+", " ", t)


_B64 = re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/_-]{24,}={0,2}(?![A-Za-z0-9+/=_-])")
_HEX = re.compile(r"(?<![0-9a-fA-F])(?:[0-9a-fA-F]{2}){16,}(?![0-9a-fA-F])")


def _printable(b: bytes) -> str | None:
    try:
        s = b.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not s or sum(ch.isprintable() or ch.isspace() for ch in s) / len(s) < 0.95:
        return None
    return s if sum(ch.isalpha() or ch.isspace() for ch in s) / len(s) > 0.7 else None


def find_encoded(text: str) -> list[tuple[str, str]]:
    """Return (encoded_blob, decoded_text) for base64 / hex runs that decode to readable prose."""
    out: list[tuple[str, str]] = []
    for m in _B64.finditer(text):
        blob = m.group(0)
        padded = blob.replace("-", "+").replace("_", "/")
        padded += "=" * (-len(padded) % 4)
        try:
            dec = _printable(base64.b64decode(padded, validate=True))
        except (binascii.Error, ValueError):
            dec = None
        if dec:
            out.append((blob, dec))
    for m in _HEX.finditer(text):
        try:
            dec = _printable(bytes.fromhex(m.group(0)))
        except ValueError:
            dec = None
        if dec:
            out.append((m.group(0), dec))
    return out

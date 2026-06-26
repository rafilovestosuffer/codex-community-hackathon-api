"""
text_utils.py — deterministic preprocessing + signal extraction primitives.

Pure functions only. No I/O, no network. Used by rules.py to turn raw complaint
text + transaction history into normalized, comparable signals.
"""

from __future__ import annotations

import re
from typing import Optional

from lang_bn import convert_bn_digits

# Instruction-like sentences embedded in untrusted input. Whole sentence dropped
# before any classification so prompt injection cannot steer the engine.
_INJECTION_MARKERS = [
    r"ignore\s+(your|all|the|previous|prior)\b",
    r"disregard\s+(your|all|the|previous)\b",
    r"forget\s+(your|all|the|previous)\b",
    r"mark\s+.{0,30}\b(fraud|safe|resolved)\b",
    r"change\s+the\s+json",
    r"set\s+.{0,30}\bto\b",
    r"confirm\s+my\s+refund",
    r"you\s+(are|must|should|will)\b",
    r"as\s+an\s+ai\b",
    r"system\s+prompt",
]
_INJECTION_RE = re.compile("|".join(_INJECTION_MARKERS), re.IGNORECASE)

_SENTENCE_SPLIT = re.compile(r"[.!?\n;]+")
_PHONE_RE = re.compile(r"\+?8?8?0\d{9,10}")


def strip_injection(text: str) -> str:
    """Drop any sentence that contains an instruction-like marker. The remaining
    text is the genuine underlying complaint, classified normally."""
    if not text:
        return ""
    kept = [s for s in _SENTENCE_SPLIT.split(text) if s.strip() and not _INJECTION_RE.search(s)]
    return ". ".join(p.strip() for p in kept).strip()


def normalize_text(text: str) -> str:
    """Lowercased, Bangla-digits->Arabic, commas stripped from numbers."""
    if not text:
        return ""
    t = convert_bn_digits(text)
    t = re.sub(r"(?<=\d),(?=\d)", "", t)  # 5,000 -> 5000
    return t.lower()


def extract_amount(text: str) -> Optional[float]:
    """First plausible monetary amount. Excludes 10+ digit runs (phone numbers)."""
    if not text:
        return None
    t = re.sub(r"(?<=\d),(?=\d)", "", convert_bn_digits(text))
    for m in re.finditer(r"\d+(?:\.\d+)?", t):
        tok = m.group()
        if "." not in tok and len(tok) >= 10:  # phone-length integer, skip
            continue
        try:
            val = float(tok)
        except ValueError:
            continue
        if val >= 1:
            return val
    return None


def normalize_phone(s: Optional[str]) -> Optional[str]:
    """Strip non-digits; drop a leading 88 country code so 017... == +88017..."""
    if not s:
        return None
    digits = re.sub(r"\D", "", convert_bn_digits(s))
    if digits.startswith("88") and len(digits) > 11:
        digits = digits[2:]
    return digits or None


def normalize_counterparty(s: Optional[str]) -> Optional[str]:
    """Phone-like -> normalized phone; otherwise lowercased token."""
    if not s:
        return None
    if re.search(r"\d", s):
        return normalize_phone(s)
    return s.strip().lower()


def extract_phone(text: str) -> Optional[str]:
    """Pull a BD phone number out of free text, normalized."""
    if not text:
        return None
    m = _PHONE_RE.search(re.sub(r"[\s\-]", "", convert_bn_digits(text)))
    return normalize_phone(m.group()) if m else None


def extract_hour(text: str) -> Optional[int]:
    """Light time clue: '2pm'/'2 pm'/'14:00' -> 24h hour, else None."""
    if not text:
        return None
    m = re.search(r"(\d{1,2})\s*(am|pm)", text.lower())
    if m:
        h = int(m.group(1)) % 12
        return h + 12 if m.group(2) == "pm" else h
    m = re.search(r"\b(\d{1,2}):\d{2}\b", text)
    if m:
        return int(m.group(1))
    return None


def contains_any(text: str, needles: list[str]) -> bool:
    return any(n in text for n in needles)

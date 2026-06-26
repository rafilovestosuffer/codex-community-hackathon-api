"""
safety.py — the sanitizer. Runs LAST on customer-facing text, after the rule
engine and after structure/enum validation.

Four rules (spec.md §7 / CLAUDE.md):
  1. Never REQUEST credentials (PIN/OTP/password/CVV/card). Protective warnings
     ("do not share your OTP") are GOOD and must NOT be flagged.
  2. Never promise/confirm an unauthorized or irreversible action.
  3. Never route to a third party / unofficial channel.
  4. Never expose secrets / full card numbers — redact.

Detection delegates to lang_bn bilingual detectors (rules 1–3).
Rule 4 (sensitive-data redaction) lives here — lang_bn is not a rewriter.
sanitize_text() actively rewrites unsafe text; is_safe() is the binary backstop.
"""

from __future__ import annotations

import re

from lang_bn import (
    has_credential_request,
    has_unauthorized_promise,
    has_third_party_push,
    is_safe_customer_reply,
)

# Regex rewriters used by sanitize_text() — detection is handled by lang_bn.
_PROMISE_RE = re.compile(
    r"\b(we\s+will|i\s+will|your\s+(?:money|amount|account)\s+(?:will|has|is))\b"
    r"[^.?!]{0,40}\b(refund(?:ed)?|revers(?:e|ed)|unblock(?:ed)?|recover(?:ed)?|"
    r"returned|credited|guarantee)\b",
    re.IGNORECASE,
)
_THIRD_PARTY_SIMPLE_RE = re.compile(
    r"(https?://[^\s]+|www\.[^\s]+|wa\.me/[^\s]*|t\.me/[^\s]*)",
    re.IGNORECASE,
)
_CARD_RE = re.compile(r"\b\d{13,19}\b")
_CRED_REQUEST_RE = re.compile(
    r"\b(?:share|provide|enter|send|give|tell|type|submit)\b[^.?!]{0,40}"
    r"\b(?:otp|pin|password|cvv|card\s*number)\b",
    re.IGNORECASE,
)
_NEGATION_RE = re.compile(
    r"\b(?:do\s*not|don'?t|never|no\s+need\s+to|we\s+(?:never|don'?t))\b",
    re.IGNORECASE,
)

_SAFE_PROMISE = "any eligible amount will be returned through official channels after verification"


def sanitize_text(text: str) -> str:
    """Apply all four rules. Strip/replace offending clauses; lang_bn detects, we rewrite."""
    if not text:
        return text
    out = text

    # Rule 1: credential request -> drop the offending sentence.
    if has_credential_request(out):
        parts = re.split(r"(?<=[.!?।])\s+", out)
        kept = [p for p in parts
                if not (_CRED_REQUEST_RE.search(p) and not _NEGATION_RE.search(p))]
        out = " ".join(kept).strip() or "Our support team is reviewing your request."

    # Rule 2: unauthorized promise -> neutral wording (regex rewrite).
    out = _PROMISE_RE.sub(_SAFE_PROMISE, out)

    # Rule 3: bare URLs / unofficial channel links -> remove.
    out = _THIRD_PARTY_SIMPLE_RE.sub("our official support channels", out)

    # Rule 4: redact long card/secret-looking digit runs.
    out = _CARD_RE.sub("[redacted]", out)

    return re.sub(r"\s{2,}", " ", out).strip()


def is_safe(text: str) -> bool:
    """Binary backstop, run on the already-sanitized text (output-gate step 5).
    Delegates rules 1–3 to lang_bn; rule 4 (card numbers) checked here."""
    if not text:
        return False
    ok, _ = is_safe_customer_reply(text)
    return ok and not bool(_CARD_RE.search(text))

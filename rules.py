"""
rules.py — the deterministic rule engine. FINAL AUTHORITY on evidence reasoning,
routing, severity, and human-review (the 35-point core). No LLM, no network.

Pipeline:
  preprocess -> strip injection -> extract signals -> detect case_type (priority)
  -> scored transaction matching -> contradiction / duplicate / reversal engines
  -> verdict + severity + department + human_review + reason_codes
  -> safe text templates -> sanitize -> validate into AnalysisResponse (output gate).

Returns a fully-validated AnalysisResponse, never a raw dict.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from lang_bn import (
    detect_case_signals,
    detect_language,
    detect_phishing,
    extract_money_amounts,
)
import text_utils as tu
from models import AnalysisResponse, TicketRequest, Transaction
from safety import is_safe, sanitize_text

# Scored-match thresholds (normalized 0..1; raw points / 10).
SELECT_THRESHOLD = 0.60          # top score below this -> insufficient_data
AMBIGUOUS_MARGIN = 0.15          # top-second below this -> ambiguous -> insufficient_data

# case_type -> expected transaction type
_CASE_TYPE_TXN = {
    "wrong_transfer": "transfer",
    "payment_failed": "payment",
    "refund_request": "payment",
    "duplicate_payment": "payment",
    "merchant_settlement_delay": "settlement",
    "agent_cash_in_issue": "cash_in",
}


@dataclass
class Signals:
    raw: str
    clean: str            # injection-stripped, normalized
    amount: Optional[float] = None
    phone: Optional[str] = None
    hour: Optional[int] = None
    is_bangla: bool = False
    flags: set[str] = field(default_factory=set)


# ---------------------------------------------------------------------------
# Signal extraction
# ---------------------------------------------------------------------------
def _extract_signals(complaint: str) -> Signals:
    cleaned_raw = tu.strip_injection(complaint)
    clean = tu.normalize_text(cleaned_raw)
    s = Signals(raw=complaint, clean=clean)

    # Amount: smart money extraction from lang_bn (phone-safe, time-safe).
    amounts = extract_money_amounts(cleaned_raw)
    s.amount = float(amounts[0]) if amounts else tu.extract_amount(cleaned_raw)

    s.phone = tu.extract_phone(cleaned_raw)
    s.hour = tu.extract_hour(clean)

    # Language: use character-ratio detection (Bangla script -> Bangla reply).
    lang = detect_language(complaint)
    s.is_bangla = lang in ("bn", "mixed")

    def any_in(words):
        return tu.contains_any(clean, words)

    # Phishing: use unified bilingual detector (applied to injection-stripped text).
    if detect_phishing(cleaned_raw):
        s.flags.add("phishing")

    # Case signals: English keywords OR-combined with Bangla/Banglish from lang_bn.
    bn_signals = detect_case_signals(cleaned_raw)
    s.flags |= {sig.replace("_issue", "_cash_in").replace("_delay", "")
                for sig in bn_signals}
    # Normalise the mapping from lang_bn case names -> internal flag names.
    _BN_FLAG_MAP = {
        "agent_cash_in_issue": "agent_cash_in",
        "merchant_settlement_delay": "settlement",
        "payment_failed": "payment_failed",
        "wrong_transfer": "wrong_transfer",
        "duplicate_payment": "duplicate",
        "refund_request": "refund",
    }
    for bn_case, flag in _BN_FLAG_MAP.items():
        if bn_case in bn_signals:
            s.flags.add(flag)

    # English case signals (complement Bangla ones above).
    if any_in(["twice", "two times", "double", "duplicate", "charged twice",
               "twice deducted", "deducted twice"]):
        s.flags.add("duplicate")
    if (any_in(["agent", "cash in", "cash-in", "cashin"]) and
            any_in(["not added", "didn't get", "did not get", "not reflected",
                    "missing", "balance not", "balance e", "ashe nai", "aseni"])):
        s.flags.add("agent_cash_in")
    if any_in(["settlement", "payout", "sales", "batch"]):
        s.flags.add("settlement")
    if any_in(["failed", "deducted", "recharge", "bill", "not complete",
               "kete", "katse", "ketshe"]):
        s.flags.add("payment_failed")
    if any_in(["wrong number", "wrong person", "wrong account", "by mistake",
               "reverse", "sent to wrong", "mistakenly", "wrong recipient",
               "wrong target", "wrong wallet",
               "pathaisi", "pathaise", "pathaichi"]):
        s.flags.add("wrong_transfer")
    if any_in(["refund", "money back", "changed my mind", "return my", "ferot"]):
        s.flags.add("refund")
    if any_in(["not received", "didn't receive", "did not receive", "still pending",
               "not yet", "unresolved", "never got"]):
        s.flags.add("unresolved")
    # "sent money but recipient didn't get it" -> wrong_transfer (not agent_cash_in)
    if (any_in(["didn't get", "did not get", "hasn't received", "hasn't gotten",
                "he didn't", "she didn't", "they didn't"]) and
            any_in(["sent", "send", "transfer", "পাঠিয়েছি", "পাঠাই"])):
        s.flags.add("wrong_transfer")
    return s


# ---------------------------------------------------------------------------
# Case detection (strict priority order)
# ---------------------------------------------------------------------------
def _detect_case_type(s: Signals) -> str:
    if "phishing" in s.flags:
        return "phishing_or_social_engineering"
    if "duplicate" in s.flags:
        return "duplicate_payment"
    if "agent_cash_in" in s.flags:
        return "agent_cash_in_issue"
    if "settlement" in s.flags:
        # Only classify as merchant_settlement_delay when there's actual settlement context
        # (not just the word "merchant" in a customer's complaint about a payment they made).
        settlement_ctx = tu.contains_any(s.clean, ["settlement", "payout", "sales", "batch",
                                                    "disburse", "disbursement", "সেটেলমেন্ট"])
        if settlement_ctx or "refund" not in s.flags:
            return "merchant_settlement_delay"
    if "payment_failed" in s.flags and "wrong_transfer" not in s.flags:
        return "payment_failed"
    if "wrong_transfer" in s.flags:
        return "wrong_transfer"
    if "refund" in s.flags:
        return "refund_request"
    return "other"


# ---------------------------------------------------------------------------
# Scored transaction matching
# ---------------------------------------------------------------------------
def _type_matches(case_type: str, txn: Transaction) -> bool:
    want = _CASE_TYPE_TXN.get(case_type)
    return bool(want and txn.type and txn.type.lower() == want)


def _status_matches(case_type: str, txn: Transaction) -> bool:
    st = (txn.status or "").lower()
    if case_type == "payment_failed":
        return st in ("failed", "pending")
    if case_type in ("merchant_settlement_delay", "agent_cash_in_issue"):
        return st == "pending"
    if case_type in ("wrong_transfer", "refund_request", "duplicate_payment"):
        return st == "completed"
    return False


def _score(txn: Transaction, s: Signals, case_type: str) -> float:
    raw = 0
    if s.amount is not None and txn.amount is not None and abs(txn.amount - s.amount) < 0.5:
        raw += 4
    if _type_matches(case_type, txn):
        raw += 3
    if s.phone and tu.normalize_phone(txn.counterparty) == s.phone:
        raw += 4
    if _status_matches(case_type, txn):
        raw += 2
    if s.hour is not None:
        th = tu.extract_hour(txn.timestamp or "")
        if th is not None and abs(th - s.hour) <= 1:
            raw += 2
    return min(raw / 10.0, 1.0)


def _select_transaction(history: list[Transaction], s: Signals, case_type: str):
    """Return (txn or None, ambiguous: bool).

    A complaint-mentioned counterparty (phone) is DECISIVE: it identifies WHO, even
    when amounts tie. Multiple txns to that same counterparty are disambiguated by
    amount (established-recipient pattern, not genuine ambiguity).
    Only when no counterparty is named does the 0.60/0.15 score-margin rule apply,
    and a tie is ambiguous only between DISTINCT counterparties.
    """
    candidates = [t for t in history if t.transaction_id]
    if not candidates:
        return None, False

    # Decisive counterparty path.
    if s.phone:
        matches = [t for t in candidates if tu.normalize_phone(t.counterparty) == s.phone]
        if len(matches) == 1:
            return matches[0], False
        if len(matches) > 1:
            amt = [t for t in matches if s.amount is not None and t.amount is not None
                   and abs(t.amount - s.amount) < 0.5]
            if len(amt) == 1:
                return amt[0], False
            # Same counterparty, no unique amount -> pick best score (not ambiguous).
            best = max(matches, key=lambda t: _score(t, s, case_type))
            return best, False

    # Score-margin path.
    scored = sorted(((t, _score(t, s, case_type)) for t in candidates),
                    key=lambda p: p[1], reverse=True)
    if scored[0][1] < SELECT_THRESHOLD:
        # Single-candidate exception: one transaction, type+status minimum (5/10 = 0.5).
        # No ambiguity is possible so the normal margin check is skipped.
        if len(candidates) == 1 and scored[0][1] >= 0.45:
            return scored[0][0], False
        return None, False
    if len(scored) > 1 and (scored[0][1] - scored[1][1]) < AMBIGUOUS_MARGIN:
        cp0 = tu.normalize_counterparty(scored[0][0].counterparty)
        cp1 = tu.normalize_counterparty(scored[1][0].counterparty)
        if cp0 != cp1:                   # distinct plausible recipients -> ambiguous
            return None, True
    return scored[0][0], False


# ---------------------------------------------------------------------------
# Behavioral engines
# ---------------------------------------------------------------------------
def _established_recipient(history: list[Transaction], txn: Transaction) -> bool:
    """Counterparty appears in 2+ completed transfers -> not a stranger."""
    cp = tu.normalize_counterparty(txn.counterparty)
    if not cp:
        return False
    n = sum(
        1 for t in history
        if (t.type or "").lower() == "transfer" and (t.status or "").lower() == "completed"
        and tu.normalize_counterparty(t.counterparty) == cp
    )
    return n >= 2


def _find_duplicate(history: list[Transaction], s: Signals):
    """Same amount + same counterparty + BOTH completed -> SECOND is suspected duplicate.
    Covers both payment and transfer types (double-click on either flow).
    If either leg is failed/reversed, it is NOT a duplicate charge (returns None)."""
    payments = [t for t in history
                if (t.type or "").lower() in ("payment", "transfer") and t.amount is not None]
    for i in range(len(payments)):
        for j in range(i + 1, len(payments)):
            a, b = payments[i], payments[j]
            if abs((a.amount or 0) - (b.amount or 0)) >= 0.5:
                continue
            if tu.normalize_counterparty(a.counterparty) != tu.normalize_counterparty(b.counterparty):
                continue
            if (a.status or "").lower() != "completed" or (b.status or "").lower() != "completed":
                return None   # one leg failed/reversed -> not a duplicate charge
            return b          # second is the suspected duplicate
    return None


def _find_reversal_chain(history: list[Transaction], s: Signals):
    """A matching failed/pending payment + a reversed/refund record -> already resolved."""
    failed = next((t for t in history
                   if (t.type or "").lower() == "payment"
                   and (t.status or "").lower() in ("failed", "pending")), None)
    reversal = next((t for t in history
                     if (t.status or "").lower() == "reversed"
                     or (t.type or "").lower() == "refund"), None)
    if failed and reversal:
        return failed, reversal
    return None


# ---------------------------------------------------------------------------
# Text templates (safe by construction; sanitizer is the backstop)
# ---------------------------------------------------------------------------
_FLOW = {
    "wrong_transfer": "transfer-reversal flow",
    "payment_failed": "payment auto-reversal flow",
    "refund_request": "merchant refund flow",
    "duplicate_payment": "duplicate-charge reversal flow",
    "merchant_settlement_delay": "settlement reconciliation flow",
    "agent_cash_in_issue": "agent cash-in reconciliation flow",
}


def _customer_reply(case_type: str, is_bangla: bool, channel: Optional[str]) -> str:
    merchant_portal = (channel or "").lower() == "merchant_portal"
    if is_bangla:
        base = {
            "agent_cash_in_issue": (
                "আপনার ক্যাশ-ইন এর বিষয়টি আমরা যাচাই করছি এবং সংশ্লিষ্ট টিম দেখছে।"
            ),
            "wrong_transfer": (
                "আপনার অভিযোগটি আমরা যাচাই করছি এবং ডিসপিউট টিম বিষয়টি দেখছে।"
            ),
            "phishing_or_social_engineering": (
                "এটি একটি প্রতারণার চেষ্টা মনে হচ্ছে। কোনো কোড বা তথ্য শেয়ার করবেন না।"
            ),
        }.get(case_type, "আপনার অনুরোধটি আমরা পেয়েছি এবং আমাদের সহায়তা টিম এটি পর্যালোচনা করছে।")
        return base + " আমরা কখনো আপনার পিন, ওটিপি বা পাসওয়ার্ড চাইব না — কারো সাথে শেয়ার করবেন না।"

    warning = " We will never ask for your PIN, OTP, or password — please do not share them with anyone."
    body = {
        "phishing_or_social_engineering": (
            "This looks like a scam attempt. Do not share any code or credentials. "
            "Our fraud team has been alerted and will follow up through official support channels."
        ),
        "wrong_transfer": (
            "Thank you for reporting this. Our dispute team is reviewing the transfer; "
            "any eligible amount will be returned through official channels after verification."
        ),
        "payment_failed": (
            "We are reviewing your failed payment. If the amount was deducted, any eligible "
            "amount will be returned through official channels after verification."
        ),
        "refund_request": (
            "Thank you for reaching out. Your refund request will be reviewed per the merchant's "
            "policy through official support channels."
        ),
        "duplicate_payment": (
            "Thank you for flagging the duplicate charge. Our payments team is reviewing it; "
            "any eligible amount will be returned through official channels after verification."
        ),
        "merchant_settlement_delay": (
            "Your settlement is being reconciled by our merchant operations team and will be "
            "updated through official channels."
        ),
        "agent_cash_in_issue": (
            "We are verifying your agent cash-in with our agent operations team and will update you "
            "through official channels."
        ),
        "other": (
            "Thank you for reaching out. Our support team is reviewing your request and may ask for "
            "a clarifying detail."
        ),
    }.get(case_type, "Thank you for reaching out. Our support team is reviewing your request.")

    if case_type == "phishing_or_social_engineering":
        return body   # already contains a protective warning
    if merchant_portal:
        return body   # business-formal; warning omitted per spec for merchant_portal
    return body + warning


def _agent_summary(case_type: str, txn: Optional[Transaction], verdict: str) -> str:
    if txn is None:
        return f"{case_type} claim with no single matching transaction; evidence {verdict}."
    amt = ("" if txn.amount is None
           else f" for {int(txn.amount) if float(txn.amount).is_integer() else txn.amount}")
    return f"{txn.transaction_id}{amt}: {case_type} claim, evidence {verdict}."


def _next_action(case_type: str, txn: Optional[Transaction]) -> str:
    flow = _FLOW.get(case_type)
    if txn is None or not flow:
        return ("Request a disambiguating detail (amount, recipient, or time) from the customer "
                "before routing.")
    return f"Verify {txn.transaction_id}; if confirmed, initiate the {flow} per policy."


# ---------------------------------------------------------------------------
# Main entry point
# ---------------------------------------------------------------------------
def analyze_ticket_rule_based(ticket: TicketRequest) -> AnalysisResponse:
    s = _extract_signals(ticket.complaint or "")
    history = ticket.transaction_history or []
    case_type = _detect_case_type(s)

    reasons: list[str] = [f"case_type:{case_type}"]

    # --- phishing dominates everything ---
    if case_type == "phishing_or_social_engineering":
        reasons.append("phishing_signal")
        return _finalize(ticket, s, None, "insufficient_data",
                         "phishing_or_social_engineering", "critical", "fraud_risk", True, reasons)

    # --- other / vague ---
    if case_type == "other":
        return _finalize(ticket, s, None, "insufficient_data", "other", "low",
                         "customer_support", False, reasons + ["vague_low_information"])

    # --- duplicate ---
    if case_type == "duplicate_payment":
        dup = _find_duplicate(history, s)
        if dup is not None:
            reasons += ["duplicate_pattern", "second_completed_selected"]
            return _finalize(ticket, s, dup, "consistent", "duplicate_payment", "high",
                             "payments_ops", True, reasons)
        # One completed + one failed pair: customer sees double deduction but one leg
        # actually failed → reclassify as payment_failed (inconsistent verdict —
        # ledger contradicts the duplicate claim).
        eligible = [t for t in history
                    if (t.type or "").lower() in ("payment", "transfer")
                    and t.amount is not None]
        for a in eligible:
            for b in eligible:
                if a is b:
                    continue
                if abs((a.amount or 0) - (b.amount or 0)) >= 0.5:
                    continue
                if tu.normalize_counterparty(a.counterparty) != tu.normalize_counterparty(b.counterparty):
                    continue
                if ((a.status or "").lower() == "completed"
                        and (b.status or "").lower() in ("failed", "pending")):
                    reasons += ["no_clean_duplicate_pair", "one_leg_failed_reclassified"]
                    return _finalize(ticket, s, b, "inconsistent", "payment_failed", "high",
                                     "payments_ops", False, reasons)
        reasons.append("no_clean_duplicate_pair")
        return _finalize(ticket, s, None, "insufficient_data", "duplicate_payment", "medium",
                         "payments_ops", False, reasons)

    # --- payment_failed: check reversal chain first ---
    if case_type == "payment_failed":
        chain = _find_reversal_chain(history, s)
        if chain is not None:
            failed, _rev = chain
            v = "inconsistent" if "unresolved" in s.flags else "consistent"
            reasons += ["reversal_found", "already_resolved"]
            return _finalize(ticket, s, failed, v, "payment_failed", "low",
                             "payments_ops", False, reasons)
        txn, ambig = _select_transaction(history, s, case_type)
        if txn is None:
            reasons.append("ambiguous_match" if ambig else "no_strong_match")
            return _finalize(ticket, s, None, "insufficient_data", "payment_failed", "medium",
                             "payments_ops", False, reasons)
        reasons.append("failed_payment_matched")
        return _finalize(ticket, s, txn, "consistent", "payment_failed", "high",
                         "payments_ops", False, reasons)

    # --- everything else that needs a scored match ---
    txn, ambig = _select_transaction(history, s, case_type)

    if case_type == "wrong_transfer":
        if txn is None:
            reasons.append("ambiguous_match" if ambig else "no_strong_match")
            return _finalize(ticket, s, None, "insufficient_data", "wrong_transfer", "medium",
                             "dispute_resolution", False, reasons)
        if _established_recipient(history, txn):
            reasons += ["matched_transaction", "established_recipient_pattern"]
            return _finalize(ticket, s, txn, "inconsistent", "wrong_transfer", "medium",
                             "dispute_resolution", True, reasons)
        reasons += ["matched_transaction", "amount_or_counterparty_match"]
        return _finalize(ticket, s, txn, "consistent", "wrong_transfer", "high",
                         "dispute_resolution", True, reasons)

    if case_type == "merchant_settlement_delay":
        if txn is None:
            return _finalize(ticket, s, None, "insufficient_data", "merchant_settlement_delay",
                             "medium", "merchant_operations", False, reasons + ["no_strong_match"])
        reasons += ["matched_transaction", "settlement_pending"]
        return _finalize(ticket, s, txn, "consistent", "merchant_settlement_delay", "medium",
                         "merchant_operations", False, reasons)

    if case_type == "agent_cash_in_issue":
        if txn is None:
            return _finalize(ticket, s, None, "insufficient_data", "agent_cash_in_issue",
                             "medium", "agent_operations", False, reasons + ["no_strong_match"])
        reasons += ["matched_transaction", "cash_in_pending"]
        return _finalize(ticket, s, txn, "consistent", "agent_cash_in_issue", "high",
                         "agent_operations", True, reasons)

    if case_type == "refund_request":
        if txn is None:
            return _finalize(ticket, s, None, "insufficient_data", "refund_request", "low",
                             "customer_support", False, reasons + ["no_strong_match"])
        reasons += ["matched_transaction", "completed_merchant_payment"]
        return _finalize(ticket, s, txn, "consistent", "refund_request", "low",
                         "customer_support", False, reasons)

    # Safety net (unreachable in normal flow).
    return _finalize(ticket, s, None, "insufficient_data", "other", "low",
                     "customer_support", False, reasons + ["fallthrough"])


def _confidence(verdict: str, txn: Optional[Transaction]) -> float:
    if verdict == "consistent" and txn is not None:
        return 0.9
    if verdict == "inconsistent":
        return 0.7
    if verdict == "insufficient_data":
        return 0.55
    return 0.6


def _finalize(ticket: TicketRequest, s: Signals, txn: Optional[Transaction], verdict: str,
              case_type: str, severity: str, department: str, review: bool,
              reasons: list[str]) -> AnalysisResponse:
    """Build text fields, sanitize (gate steps 4–5), validate into AnalysisResponse."""
    txn_id = txn.transaction_id if txn is not None else None
    # Hard guard: id must be an exact id from THIS history, else null.
    valid_ids = {t.transaction_id for t in (ticket.transaction_history or []) if t.transaction_id}
    if txn_id not in valid_ids:
        txn_id = None

    customer_reply = sanitize_text(_customer_reply(case_type, s.is_bangla, ticket.channel))
    next_action = sanitize_text(_next_action(case_type, txn))
    agent_summary = _agent_summary(case_type, txn, verdict)

    # Safety re-check LAST on sanitized text (output-gate step 5).
    if not is_safe(customer_reply):
        customer_reply = ("Thank you for reaching out. Our support team is reviewing your request "
                          "through official channels. We will never ask for your PIN, OTP, or password.")
    if not is_safe(next_action):
        next_action = "Escalate to the appropriate internal team for verification per policy."

    return AnalysisResponse(
        ticket_id=ticket.ticket_id,
        relevant_transaction_id=txn_id,
        evidence_verdict=verdict,
        case_type=case_type,
        severity=severity,
        department=department,
        agent_summary=agent_summary,
        recommended_next_action=next_action,
        customer_reply=customer_reply,
        human_review_required=review,
        confidence=_confidence(verdict, txn),
        reason_codes=reasons,
    )

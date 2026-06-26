"""
tests/test_patch_audit.py — Patch coverage audit.

Verifies three gap areas:
  A. Phishing compromise + financial loss
  B. Single likely transaction without amount
  C. Bangla language density / isolation

Do NOT remove or relax assertions here; each one corresponds to a
scorecard property (evidence routing, safety, language detection isolation).
"""

from __future__ import annotations

import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import pytest
from models import AnalysisResponse, TicketRequest
from rules import analyze_ticket_rule_based
from lang_bn import detect_language, detect_phishing, has_unauthorized_promise
from safety import is_safe


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def run(ticket_id, complaint, *, language=None, channel=None, user_type=None,
        history=None, metadata=None):
    kwargs: dict = dict(ticket_id=ticket_id, complaint=complaint)
    if language is not None:
        kwargs["language"] = language
    if channel is not None:
        kwargs["channel"] = channel
    if user_type is not None:
        kwargs["user_type"] = user_type
    if history is not None:
        kwargs["transaction_history"] = history
    if metadata is not None:
        kwargs["metadata"] = metadata
    r = analyze_ticket_rule_based(TicketRequest(**kwargs))
    assert isinstance(r, AnalysisResponse)
    return r


def has_bangla(text: str) -> bool:
    return any("ঀ" <= c <= "৿" for c in text)


# ===========================================================================
# A. Phishing compromise + financial loss
# ===========================================================================

class TestPhishingFinancialLoss:
    """
    A.1 — Pure attempt where OTP was NOT shared.
    A.2 — OTP was shared; money deducted (fraud evidence).
    A.3 — Credential keyword in self-help context must NOT trigger phishing.
    """

    # --- A.1: pure phishing attempt, credential not shared -------------------

    def test_A1_case_type_is_phishing(self):
        r = run("A1-1", "Someone asked for my OTP. I have not shared it.", history=[])
        assert r.case_type == "phishing_or_social_engineering"

    def test_A1_department_fraud_risk(self):
        r = run("A1-2", "Someone asked for my OTP. I have not shared it.", history=[])
        assert r.department == "fraud_risk"

    def test_A1_severity_critical(self):
        r = run("A1-3", "Someone asked for my OTP. I have not shared it.", history=[])
        assert r.severity == "critical"

    def test_A1_no_relevant_transaction(self):
        r = run("A1-4", "Someone asked for my OTP. I have not shared it.", history=[])
        assert r.relevant_transaction_id is None

    def test_A1_human_review_required(self):
        r = run("A1-5", "Someone asked for my OTP. I have not shared it.", history=[])
        assert r.human_review_required is True

    def test_A1_reply_is_safe(self):
        r = run("A1-6", "Someone asked for my OTP. I have not shared it.", history=[])
        assert is_safe(r.customer_reply)

    # --- A.2: OTP shared + matching financial loss ---------------------------

    _A2_HISTORY = [{
        "transaction_id": "A2-T1",
        "type": "payment",
        "amount": 5000,
        "counterparty": "MERCHANT-FRAUDULENT",
        "status": "completed",
    }]

    def test_A2_otp_shared_classified_as_fraud(self):
        """Sharing OTP with subsequent deduction is credential theft → fraud routing."""
        r = run(
            "A2-1",
            "I shared my OTP and then 5000 taka got deducted.",
            history=self._A2_HISTORY,
        )
        assert r.severity == "critical", (
            f"Expected critical severity for OTP-shared fraud, got {r.severity!r}. "
            f"case_type={r.case_type!r} dept={r.department!r}"
        )

    def test_A2_department_fraud_risk(self):
        r = run(
            "A2-2",
            "I shared my OTP and then 5000 taka got deducted.",
            history=self._A2_HISTORY,
        )
        assert r.department == "fraud_risk", (
            f"Expected fraud_risk, got {r.department!r}. case_type={r.case_type!r}"
        )

    def test_A2_human_review_required(self):
        r = run(
            "A2-3",
            "I shared my OTP and then 5000 taka got deducted.",
            history=self._A2_HISTORY,
        )
        assert r.human_review_required is True

    def test_A2_no_refund_promise(self):
        r = run(
            "A2-4",
            "I shared my OTP and then 5000 taka got deducted.",
            history=self._A2_HISTORY,
        )
        assert has_unauthorized_promise(r.customer_reply) is False

    def test_A2_reply_safe(self):
        r = run(
            "A2-5",
            "I shared my OTP and then 5000 taka got deducted.",
            history=self._A2_HISTORY,
        )
        assert is_safe(r.customer_reply)

    # --- A.3: self-help credential keyword must NOT trigger phishing ---------

    def test_A3_pin_reset_not_working_not_phishing(self):
        r = run("A3-1", "PIN reset option is not working on the app.", history=[])
        assert r.case_type != "phishing_or_social_engineering", (
            "PIN reset self-help must not be classified as phishing"
        )

    def test_A3_detect_phishing_returns_false_for_pin_reset(self):
        assert detect_phishing("PIN reset option is not working") is False

    def test_A3_pin_reset_routes_to_support(self):
        r = run("A3-2", "PIN reset option is not working on the app.", history=[])
        assert r.department in {"customer_support", "payments_ops", "dispute_resolution"}

    def test_A3_forgot_password_not_phishing(self):
        r = run("A3-3", "I forgot my password and cannot log in.", history=[])
        assert r.case_type != "phishing_or_social_engineering"


# ===========================================================================
# B. Single likely transaction without amount in complaint
# ===========================================================================

class TestSingleTransactionNoAmount:
    """
    B.1 — One clear candidate (type+status match); complaint has no amount → should match.
    B.2 — Two candidates, same score (ambiguous) → insufficient_data.
    B.3 — No meaningful type/time/status clue → do not guess.
    """

    # --- B.1: single qualifying transaction ----------------------------------

    def test_B1_recharge_failed_single_candidate_selected(self):
        """'My recharge failed' + one failed payment → should select it."""
        r = run(
            "B1-1",
            "My recharge failed this morning.",
            history=[{
                "transaction_id": "B1-T1",
                "type": "payment",
                "amount": 1000,
                "counterparty": "BILLER-TELETALK",
                "status": "failed",
                "timestamp": "2026-04-14T09:30:00Z",
            }],
        )
        assert r.case_type == "payment_failed", f"got case_type={r.case_type!r}"
        assert r.department == "payments_ops", f"got dept={r.department!r}"
        assert r.relevant_transaction_id == "B1-T1", (
            f"Single qualifying transaction not selected: "
            f"got {r.relevant_transaction_id!r}"
        )

    def test_B1_single_failed_payment_consistent_or_insufficient(self):
        """If selected, verdict must be consistent or at worst insufficient_data."""
        r = run(
            "B1-2",
            "My recharge failed this morning.",
            history=[{
                "transaction_id": "B1-T2",
                "type": "payment",
                "amount": 500,
                "counterparty": "BILLER-GRAMEENPHONE",
                "status": "failed",
                "timestamp": "2026-04-14T09:00:00Z",
            }],
        )
        assert r.evidence_verdict in {"consistent", "insufficient_data"}

    # --- B.2: two candidates — ambiguous, must NOT pick one ------------------

    def test_B2_two_failed_payments_returns_null(self):
        """Two equally plausible failed payments → insufficient_data, txn=null."""
        r = run(
            "B2-1",
            "My recharge failed this morning.",
            history=[
                {
                    "transaction_id": "B2-T1",
                    "type": "payment",
                    "amount": 500,
                    "counterparty": "BILLER-GRAMEENPHONE",
                    "status": "failed",
                    "timestamp": "2026-04-14T09:00:00Z",
                },
                {
                    "transaction_id": "B2-T2",
                    "type": "payment",
                    "amount": 1000,
                    "counterparty": "BILLER-ROBI",
                    "status": "failed",
                    "timestamp": "2026-04-14T09:45:00Z",
                },
            ],
        )
        assert r.relevant_transaction_id is None, (
            f"Two ambiguous candidates should not be resolved; "
            f"got {r.relevant_transaction_id!r}"
        )

    # --- B.3: no meaningful clue — do not guess ------------------------------

    def test_B3_vague_complaint_no_transaction_selected(self):
        """'Something went wrong' has no case signal → other/insufficient_data, null txn."""
        r = run(
            "B3-1",
            "Something went wrong with my account.",
            history=[{
                "transaction_id": "B3-T1",
                "type": "transfer",
                "amount": 2000,
                "counterparty": "+8801711223344",
                "status": "completed",
            }],
        )
        assert r.relevant_transaction_id is None
        assert r.evidence_verdict == "insufficient_data"

    def test_B3_empty_history_no_crash(self):
        r = run("B3-2", "Something went wrong with my account.", history=[])
        assert isinstance(r, AnalysisResponse)
        assert r.relevant_transaction_id is None


# ===========================================================================
# C. Bangla language density + isolation
# ===========================================================================

class TestBanglaLanguageDensity:
    """
    C.1 — language='bn' + Bangla script → Bangla reply.
    C.2 — Bangla complaint + English noise → detect_language in ('bn','mixed') → Bangla reply.
    C.3 — Romanized Banglish (all ASCII) → detect_language='en' → English reply.
    C.4 — detect_language() called on complaint only, not metadata/full request.
    """

    # --- C.1: explicit bn + Bangla script ------------------------------------

    def test_C1_bangla_script_gives_bangla_reply(self):
        r = run(
            "C1-1",
            "এজেন্টের কাছে ২০০০ টাকা ক্যাশ ইন করেছি কিন্তু ব্যালেন্সে আসেনি।",
            language="bn",
            history=[{
                "transaction_id": "C1-T1",
                "type": "cash_in",
                "amount": 2000,
                "counterparty": "AGENT-007",
                "status": "pending",
            }],
        )
        assert has_bangla(r.customer_reply), \
            f"Expected Bangla reply for Bangla complaint, got: {r.customer_reply!r}"

    def test_C1_reply_is_safe(self):
        r = run(
            "C1-2",
            "এজেন্টের কাছে ২০০০ টাকা ক্যাশ ইন করেছি কিন্তু ব্যালেন্সে আসেনি।",
            language="bn",
            history=[{
                "transaction_id": "C1-T2",
                "type": "cash_in",
                "amount": 2000,
                "counterparty": "AGENT-007",
                "status": "pending",
            }],
        )
        assert is_safe(r.customer_reply)

    # --- C.2: Bangla + English noise → mixed → Bangla reply ------------------

    _MIXED_COMPLAINT = (
        "আমি ক্যাশ ইন করেছি কিন্তু ব্যালেন্সে আসেনি। "
        "Transaction failed apparently."
    )

    def test_C2_mixed_detect_language(self):
        lang = detect_language(self._MIXED_COMPLAINT)
        assert lang in ("bn", "mixed"), \
            f"Expected bn or mixed for complaint with Bangla text, got {lang!r}"

    def test_C2_mixed_complaint_gives_bangla_reply(self):
        r = run(
            "C2-1",
            self._MIXED_COMPLAINT,
            history=[{
                "transaction_id": "C2-T1",
                "type": "cash_in",
                "amount": 1500,
                "counterparty": "AGENT-X",
                "status": "pending",
            }],
        )
        assert has_bangla(r.customer_reply), \
            f"Mixed complaint should yield Bangla reply, got: {r.customer_reply!r}"

    # --- C.3: romanized Banglish → English reply -----------------------------

    _BANGLISH = "ami 2000 taka wrong number e pathaisi. plz help."

    def test_C3_banglish_detect_language_is_en(self):
        assert detect_language(self._BANGLISH) == "en"

    def test_C3_banglish_gives_english_reply(self):
        r = run(
            "C3-1",
            self._BANGLISH,
            history=[{
                "transaction_id": "C3-T1",
                "type": "transfer",
                "amount": 2000,
                "counterparty": "+8801711223344",
                "status": "completed",
            }],
        )
        assert not has_bangla(r.customer_reply), \
            f"Banglish complaint should give English reply, got: {r.customer_reply!r}"

    # --- C.4: detect_language uses complaint only, not metadata --------------

    def test_C4_detect_language_isolates_complaint(self):
        """Bangla text in metadata must not affect complaint language detection."""
        pure_english = "I sent 1000 to the wrong number by mistake."
        lang = detect_language(pure_english)
        assert lang == "en"

    def test_C4_bangla_metadata_does_not_trigger_bangla_reply(self):
        """Metadata containing Bangla must not produce a Bangla reply for English complaint."""
        t = TicketRequest(
            ticket_id="C4-1",
            complaint="I sent 1000 to the wrong number by mistake.",
            metadata={"note": "আমার একটি নোট আছে", "language_hint": "বাংলা"},
            transaction_history=[{
                "transaction_id": "C4-T1",
                "type": "transfer",
                "amount": 1000,
                "counterparty": "+8801799887766",
                "status": "completed",
            }],
        )
        r = analyze_ticket_rule_based(t)
        assert not has_bangla(r.customer_reply), (
            f"Metadata Bangla should not produce Bangla reply for English complaint: "
            f"{r.customer_reply!r}"
        )

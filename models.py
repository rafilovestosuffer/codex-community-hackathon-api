"""
models.py — Pydantic v2 I/O contracts for QueueStorm Investigator.

LENIENT INPUT  : TicketRequest tolerates missing optional fields, unknown enum
                 values, partial/empty transaction history, hostile metadata.
                 Only ticket_id and complaint are mandatory.
STRICT OUTPUT  : AnalysisResponse uses strict Literal enums and all 10 required
                 fields. Enforced by the output gate before any 200 leaves.

NOTE (Block 0+1): no reasoning here — schema + types only.
"""

from __future__ import annotations

from typing import Any, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field

# ---------------------------------------------------------------------------
# Strict output enums (exact spelling/case — any variant is a schema violation)
# ---------------------------------------------------------------------------
EvidenceVerdict = Literal["consistent", "inconsistent", "insufficient_data"]

CaseType = Literal[
    "wrong_transfer",
    "payment_failed",
    "refund_request",
    "duplicate_payment",
    "merchant_settlement_delay",
    "agent_cash_in_issue",
    "phishing_or_social_engineering",
    "other",
]

Severity = Literal["low", "medium", "high", "critical"]

Department = Literal[
    "customer_support",
    "dispute_resolution",
    "payments_ops",
    "merchant_operations",
    "agent_operations",
    "fraud_risk",
]


# ---------------------------------------------------------------------------
# LENIENT INPUT
# ---------------------------------------------------------------------------
class Transaction(BaseModel):
    """One transaction-history entry. Every subfield optional — tolerate gaps,
    never crash. Unknown keys are ignored."""

    model_config = ConfigDict(extra="ignore")

    transaction_id: Optional[str] = None
    timestamp: Optional[str] = None
    type: Optional[str] = None
    amount: Optional[float] = None
    counterparty: Optional[str] = None
    status: Optional[str] = None


class TicketRequest(BaseModel):
    """Inbound support ticket. ticket_id + complaint required (missing -> 400 via
    the RequestValidationError override). Optional enum-ish fields accept any
    string and are normalized internally later."""

    model_config = ConfigDict(extra="ignore")

    ticket_id: str
    complaint: str
    language: Optional[str] = None
    channel: Optional[str] = None
    user_type: Optional[str] = None
    campaign_context: Optional[str] = None
    transaction_history: list[Transaction] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)


# ---------------------------------------------------------------------------
# STRICT OUTPUT
# ---------------------------------------------------------------------------
class AnalysisResponse(BaseModel):
    """The only object ever serialized to a 200. All 10 core fields required;
    confidence + reason_codes always included. extra='forbid' so a stray key is
    caught by the output gate rather than shipped."""

    model_config = ConfigDict(extra="forbid")

    ticket_id: str
    relevant_transaction_id: Optional[str]
    evidence_verdict: EvidenceVerdict
    case_type: CaseType
    severity: Severity
    department: Department
    agent_summary: str
    recommended_next_action: str
    customer_reply: str
    human_review_required: bool
    confidence: float = Field(ge=0.0, le=1.0)
    reason_codes: list[str] = Field(default_factory=list)

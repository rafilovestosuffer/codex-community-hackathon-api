"""
main.py — QueueStorm Investigator entrypoint (FastAPI `app`).

  - GET  /health          -> 200 {"status":"ok"}  (zero deps, no import-time work)
  - POST /analyze-ticket  -> 200 schema-exact AnalysisResponse via full output gate
  - HTTP-code overrides    : 400 (invalid JSON / missing required), 422 (empty complaint)
  - never-500 doctrine     : a valid request always yields a valid, safe 200

OUTPUT GATE order (CLAUDE.md):
  1. Build candidate from rule engine.
  2. (LLM merge — skipped when USE_LLM=false.)
  3. STRUCTURE/ENUM validate candidate against AnalysisResponse.
  4. SANITIZE customer_reply + recommended_next_action.
  5. SAFETY RE-CHECK LAST on sanitized text.
  6. Return model_dump().
  Failure at any step -> fallback ladder a-e.

Nothing crosses the network and nothing reads secrets at import.
"""

from __future__ import annotations

import os
from typing import Optional

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from models import AnalysisResponse, TicketRequest
from rules import analyze_ticket_rule_based
from safety import is_safe, sanitize_text

app = FastAPI(title="QueueStorm Investigator", version="0.1.0")

# ---------------------------------------------------------------------------
# Safe-fallback text constants (known-safe by construction; never altered)
# ---------------------------------------------------------------------------
_SAFE_REPLY = (
    "Thank you for reaching out. Our support team is reviewing your request "
    "through official channels. We will never ask for your PIN, OTP, or password "
    "— please do not share them with anyone."
)
_SAFE_ACTION = "Escalate to the appropriate internal team for verification per policy."


# ---------------------------------------------------------------------------
# Safe-escalation builder — the floor of the fallback ladder
# ---------------------------------------------------------------------------
def safe_escalation(ticket_id: str) -> AnalysisResponse:
    """A schema-valid, safe, conservative verdict that escalates for human review.
    Used as the universal fallback when the rule engine fails."""
    return AnalysisResponse(
        ticket_id=ticket_id,
        relevant_transaction_id=None,
        evidence_verdict="insufficient_data",
        case_type="other",
        severity="low",
        department="customer_support",
        agent_summary="Ticket received; awaiting deterministic analysis.",
        recommended_next_action=_SAFE_ACTION,
        customer_reply=_SAFE_REPLY,
        human_review_required=True,
        confidence=0.3,
        reason_codes=["safe_escalation_fallback"],
    )


# ---------------------------------------------------------------------------
# Output gate (steps 3-6 + fallback ladder a-e)
# ---------------------------------------------------------------------------
def _output_gate(ticket: TicketRequest, candidate: Optional[AnalysisResponse]) -> AnalysisResponse:
    """
    Steps 3-6 of the output gate. Operates on the candidate returned by the rule
    engine. Falls back to safe_escalation on any structural or safety failure.
    """
    valid_ids = {t.transaction_id for t in (ticket.transaction_history or []) if t.transaction_id}

    if candidate is not None:
        try:
            data = candidate.model_dump()

            # Hard guards — apply before enum/structure validation.
            data["ticket_id"] = ticket.ticket_id          # always echo from live request
            txn_id = data.get("relevant_transaction_id")
            if txn_id is not None and txn_id not in valid_ids:
                data["relevant_transaction_id"] = None    # hallucinated ID -> null

            # Clamp confidence before Pydantic sees it.
            conf = data.get("confidence", 0.3)
            try:
                data["confidence"] = max(0.0, min(1.0, float(conf)))
            except (TypeError, ValueError):
                data["confidence"] = 0.3

            # Step 4: sanitize customer-facing text.
            data["customer_reply"] = sanitize_text(data.get("customer_reply") or "")
            data["recommended_next_action"] = sanitize_text(data.get("recommended_next_action") or "")

            # Step 5: safety re-check LAST on sanitized text.
            if not is_safe(data["customer_reply"]):
                data["customer_reply"] = _SAFE_REPLY
            if not is_safe(data["recommended_next_action"]):
                data["recommended_next_action"] = _SAFE_ACTION

            # Step 6: structure/enum validate (Pydantic Literal guards + extra="forbid").
            return AnalysisResponse.model_validate(data)

        except Exception:
            pass  # fall through to safe_escalation rebuild (ladder step b)

    # Ladder step b-d: rebuild from deterministic safe fallback.
    try:
        fallback = safe_escalation(ticket.ticket_id)
        return AnalysisResponse.model_validate(fallback.model_dump())
    except Exception:
        pass

    # Ladder step e: hardcoded minimal known-valid response.
    return AnalysisResponse(
        ticket_id=ticket.ticket_id,
        relevant_transaction_id=None,
        evidence_verdict="insufficient_data",
        case_type="other",
        severity="low",
        department="customer_support",
        agent_summary="Critical fallback — ticket escalated for review.",
        recommended_next_action=_SAFE_ACTION,
        customer_reply=_SAFE_REPLY,
        human_review_required=True,
        confidence=0.3,
        reason_codes=["critical_fallback"],
    )


# ---------------------------------------------------------------------------
# HTTP-code override: FastAPI returns 422 for invalid JSON / missing required
# fields by default. Spec demands 400 for both.
# ---------------------------------------------------------------------------
@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError):
    return JSONResponse(
        status_code=400,
        content={"error": "invalid_request", "detail": "Invalid JSON or missing required field."},
    )


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------
@app.get("/")
async def root():
    return {
        "service": "QueueStorm Investigator",
        "health": "/health",
        "analyze": "/analyze-ticket",
    }


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/analyze-ticket")
async def analyze_ticket(ticket: TicketRequest):
    # 422: schema-valid but semantically invalid (empty/whitespace complaint).
    if not ticket.complaint or not ticket.complaint.strip():
        return JSONResponse(
            status_code=422,
            content={"error": "unprocessable_entity", "detail": "complaint must not be empty."},
        )

    # Step 1: Run rule engine. Capture exception as None candidate so the output
    # gate's fallback ladder can handle it without exposing a 5xx.
    candidate: Optional[AnalysisResponse] = None
    try:
        candidate = analyze_ticket_rule_based(ticket)
    except Exception:
        pass  # candidate stays None -> gate falls back to safe_escalation

    # Steps 3-6 + fallback ladder.
    result = _output_gate(ticket, candidate)
    return JSONResponse(status_code=200, content=result.model_dump())

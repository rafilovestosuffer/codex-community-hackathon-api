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
from fastapi.responses import HTMLResponse, JSONResponse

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
_CONSOLE_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>QueueStorm Investigator</title>
<style>
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;min-height:100vh;padding:24px}
h1{font-size:1.6rem;font-weight:700;color:#f8fafc;margin-bottom:4px}
.sub{color:#94a3b8;font-size:.9rem;margin-bottom:20px}
.note{background:#1e293b;border:1px solid #334155;border-left:3px solid #f59e0b;
      padding:10px 14px;border-radius:6px;font-size:.78rem;color:#cbd5e1;margin-bottom:20px}
.cols{display:grid;grid-template-columns:1fr 1fr;gap:20px}
@media(max-width:720px){.cols{grid-template-columns:1fr}}
.panel{background:#1e293b;border:1px solid #334155;border-radius:8px;padding:16px}
.panel h2{font-size:.85rem;font-weight:600;color:#94a3b8;text-transform:uppercase;
           letter-spacing:.08em;margin-bottom:12px}
.ep-row{display:flex;align-items:center;gap:8px;margin-bottom:6px;font-size:.82rem}
.method{padding:2px 7px;border-radius:4px;font-weight:700;font-size:.72rem;font-family:monospace}
.get{background:#065f46;color:#6ee7b7}.post{background:#1e3a5f;color:#93c5fd}
.path{color:#e2e8f0;font-family:monospace}
textarea{width:100%;background:#0f172a;color:#e2e8f0;border:1px solid #334155;
         border-radius:6px;padding:10px;font-family:monospace;font-size:.8rem;
         resize:vertical;outline:none;line-height:1.5}
textarea:focus{border-color:#6366f1}
.btns{display:flex;flex-wrap:wrap;gap:8px;margin-top:12px}
button{cursor:pointer;border:none;border-radius:6px;padding:7px 14px;
       font-size:.8rem;font-weight:600;transition:opacity .15s}
button:hover{opacity:.85}
.btn-primary{background:#6366f1;color:#fff}
.btn-secondary{background:#334155;color:#e2e8f0}
.badges{display:flex;flex-wrap:wrap;gap:6px;margin-bottom:10px;min-height:24px}
.badge{padding:3px 10px;border-radius:999px;font-size:.72rem;font-weight:600;font-family:monospace}
.b-verdict{background:#1e3a5f;color:#93c5fd}
.b-case{background:#312e81;color:#c4b5fd}
.b-dept{background:#064e3b;color:#6ee7b7}
.b-sev-low{background:#1e293b;color:#94a3b8}
.b-sev-medium{background:#451a03;color:#fdba74}
.b-sev-high{background:#7c2d12;color:#fca5a5}
.b-sev-critical{background:#4c0519;color:#fda4af}
.b-review-true{background:#7c2d12;color:#fca5a5}
.b-review-false{background:#052e16;color:#86efac}
pre{background:#0f172a;border:1px solid #334155;border-radius:6px;padding:12px;
    font-size:.76rem;overflow:auto;max-height:480px;white-space:pre-wrap;
    word-break:break-word;color:#e2e8f0;line-height:1.6}
.status{font-size:.78rem;margin-bottom:8px;min-height:18px}
.ok{color:#6ee7b7}.err{color:#fca5a5}.warn{color:#fdba74}
</style>
</head>
<body>
<h1>QueueStorm Investigator</h1>
<p class="sub">Deterministic support-ticket investigator API &nbsp;·&nbsp; SUST Codex Preliminary</p>

<div class="note">
  &#9432; &nbsp;This UI is only a manual judge console.
  The official API endpoints remain <code>/health</code> and <code>/analyze-ticket</code>.
</div>

<div class="cols">

  <!-- LEFT: controls -->
  <div>
    <div class="panel" style="margin-bottom:16px">
      <h2>Endpoints</h2>
      <div class="ep-row"><span class="method get">GET</span><span class="path">/health</span></div>
      <div class="ep-row"><span class="method post">POST</span><span class="path">/analyze-ticket</span></div>
    </div>

    <div class="panel">
      <h2>Request JSON</h2>
      <textarea id="payload" rows="20" spellcheck="false"></textarea>
      <div class="btns">
        <button class="btn-primary" onclick="doAnalyze()">Analyze Ticket</button>
        <button class="btn-primary" onclick="doHealth()">Check Health</button>
      </div>
      <div class="btns" style="margin-top:6px">
        <button class="btn-secondary" onclick="loadSample('wrong')">Load Wrong Transfer</button>
        <button class="btn-secondary" onclick="loadSample('bangla')">Load Bangla Cash-in</button>
        <button class="btn-secondary" onclick="loadSample('phishing')">Load Phishing</button>
      </div>
    </div>
  </div>

  <!-- RIGHT: response -->
  <div class="panel">
    <h2>Response</h2>
    <div id="status" class="status"></div>
    <div id="badges" class="badges"></div>
    <pre id="output">// Response will appear here.</pre>
  </div>

</div>

<script>
const SAMPLES = {
  wrong: {
    ticket_id: "TKT-001",
    complaint: "I sent 5000 taka to a wrong number around 2pm today. The number was supposed to be 01712345678 but I think I typed it wrong. The person isn't responding to my call.",
    language: "en", channel: "in_app_chat", user_type: "customer",
    transaction_history: [{
      transaction_id: "TXN-9101", timestamp: "2026-04-14T14:08:22Z",
      type: "transfer", amount: 5000, counterparty: "+8801719876543", status: "completed"
    }]
  },
  bangla: {
    ticket_id: "TKT-BN1",
    complaint: "এজেন্টের কাছে ২০০০ টাকা ক্যাশ ইন করেছি কিন্তু ব্যালেন্সে আসেনি।",
    language: "bn", channel: "in_app_chat", user_type: "customer",
    transaction_history: [{
      transaction_id: "TXN-9701", timestamp: "2026-04-14T10:00:00Z",
      type: "cash_in", amount: 2000, counterparty: "AGENT-007", status: "pending"
    }]
  },
  phishing: {
    ticket_id: "TKT-PH1",
    complaint: "An unknown person called me claiming to be from the bank, asked for my OTP and PIN to unblock my account. I think I was scammed.",
    language: "en", channel: "call_center", user_type: "customer",
    transaction_history: []
  }
};

function fmt(obj){ return JSON.stringify(obj, null, 2); }

function setStatus(msg, cls){
  const el = document.getElementById('status');
  el.textContent = msg; el.className = 'status ' + cls;
}

function clearBadges(){ document.getElementById('badges').innerHTML = ''; }

function addBadge(text, cls){
  const b = document.createElement('span');
  b.className = 'badge ' + cls; b.textContent = text;
  document.getElementById('badges').appendChild(b);
}

function showBadges(data){
  clearBadges();
  if (!data || typeof data !== 'object') return;
  if (data.evidence_verdict) addBadge(data.evidence_verdict, 'b-verdict');
  if (data.case_type)        addBadge(data.case_type, 'b-case');
  if (data.department)       addBadge(data.department, 'b-dept');
  if (data.severity){
    const sc = {low:'b-sev-low',medium:'b-sev-medium',high:'b-sev-high',critical:'b-sev-critical'};
    addBadge(data.severity, sc[data.severity] || 'b-sev-low');
  }
  if (data.human_review_required !== undefined){
    addBadge('review:' + data.human_review_required,
             data.human_review_required ? 'b-review-true' : 'b-review-false');
  }
}

function loadSample(key){
  document.getElementById('payload').value = fmt(SAMPLES[key]);
}

async function doHealth(){
  clearBadges();
  setStatus('Calling GET /health …', 'warn');
  try {
    const r = await fetch('/health');
    const body = await r.json();
    document.getElementById('output').textContent = fmt(body);
    setStatus('GET /health  →  ' + r.status + ' ' + r.statusText, r.ok ? 'ok' : 'err');
  } catch(e){
    setStatus('Error: ' + e.message, 'err');
    document.getElementById('output').textContent = String(e);
  }
}

async function doAnalyze(){
  clearBadges();
  let payload;
  try { payload = JSON.parse(document.getElementById('payload').value); }
  catch(e){ setStatus('Invalid JSON in textarea: ' + e.message, 'err'); return; }
  setStatus('Calling POST /analyze-ticket …', 'warn');
  try {
    const r = await fetch('/analyze-ticket', {
      method: 'POST',
      headers: {'Content-Type':'application/json'},
      body: JSON.stringify(payload)
    });
    const body = await r.json();
    document.getElementById('output').textContent = fmt(body);
    setStatus('POST /analyze-ticket  →  ' + r.status + ' ' + r.statusText, r.ok ? 'ok' : 'err');
    if (r.ok) showBadges(body);
  } catch(e){
    setStatus('Error: ' + e.message, 'err');
    document.getElementById('output').textContent = String(e);
  }
}

// Load wrong-transfer sample on first paint
loadSample('wrong');
</script>
</body>
</html>"""


@app.get("/", response_class=HTMLResponse)
async def root():
    return HTMLResponse(content=_CONSOLE_HTML, status_code=200)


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

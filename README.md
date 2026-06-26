# QueueStorm Investigator

Support copilot API for a digital-finance platform under campaign surge. Reads one customer complaint and a short transaction-history snippet, and returns one structured JSON verdict: classify, route, and explain — with a Bangla-aware customer reply.

Built for the **SUST CSE Carnival 2026 · Codex Community Hackathon · Online Preliminary**.

---

## Live endpoint

```
https://codex-community-hackathon-api-production.up.railway.app
```

---

## Endpoints

| Method | Path | Description |
|--------|------|-------------|
| GET | `/health` | Liveness probe — `{"status":"ok"}` |
| POST | `/analyze-ticket` | Analyze a support ticket |

---

## Local setup

```bash
pip install -r requirements.txt
uvicorn main:app --reload
```

Server starts at `http://localhost:8000`.

---

## Railway start command

```
uvicorn main:app --host 0.0.0.0 --port $PORT
```

---

## Request schema

```json
{
  "ticket_id": "TKT-001",
  "complaint": "I sent 5000 taka to a wrong number around 2pm today.",
  "language": "en",
  "channel": "in_app_chat",
  "user_type": "customer",
  "transaction_history": [
    {
      "transaction_id": "TXN-9101",
      "timestamp": "2026-04-14T14:08:22Z",
      "type": "transfer",
      "amount": 5000,
      "counterparty": "+8801719876543",
      "status": "completed"
    }
  ]
}
```

Required: `ticket_id`, `complaint`. All other fields are optional.

## Response schema

```json
{
  "ticket_id": "TKT-001",
  "relevant_transaction_id": "TXN-9101",
  "evidence_verdict": "consistent",
  "case_type": "wrong_transfer",
  "severity": "high",
  "department": "dispute_resolution",
  "agent_summary": "...",
  "recommended_next_action": "...",
  "customer_reply": "...",
  "human_review_required": true,
  "confidence": 0.9,
  "reason_codes": ["case_type:wrong_transfer", "matched_transaction"]
}
```

See `sample_output.json` for a complete worked example.

---

## Sample curl commands

**Health check:**
```bash
curl https://codex-community-hackathon-api-production.up.railway.app/health
```

**Analyze a ticket:**
```bash
curl -s -X POST \
  https://codex-community-hackathon-api-production.up.railway.app/analyze-ticket \
  -H "Content-Type: application/json" \
  -d '{
    "ticket_id": "TKT-001",
    "complaint": "I sent 5000 taka to a wrong number around 2pm today.",
    "transaction_history": [{
      "transaction_id": "TXN-9101",
      "type": "transfer",
      "amount": 5000,
      "counterparty": "+8801719876543",
      "status": "completed"
    }]
  }'
```

---

## Architecture

### Rule-primary, deterministic

```
Request
  └── TicketRequest (Pydantic, lenient input)
        └── Rule Engine (rules.py)  ← FINAL AUTHORITY
              └── Output Gate (main.py)
                    ├── Hard guards: ticket_id echo, ID hallucination strip, confidence clamp
                    ├── Sanitize: customer_reply + recommended_next_action
                    ├── Safety re-check LAST
                    ├── Pydantic strict validate
                    └── Fallback ladder → safe_escalation → hardcoded minimal
```

The rule engine is always the final authority for every evidence/routing/safety/schema field. It is self-sufficient with `USE_LLM=false`.

### AI / Model usage

- `USE_LLM=false` (default, used in production)
- No external LLM calls required
- No GPU, no local model weights
- Optional Gemini Flash / Groq JSON-mode assist is implemented but disabled by default

### Evidence reasoning

The rule engine reasons over transaction data (amount, type, counterparty, status, timestamp), not just keywords:

- **Scored transaction matching** — amount +4, type +3, counterparty +4, status +2, time +2; threshold 0.60
- **Established recipient pattern** — same counterparty in 2+ completed transfers → flags inconsistency
- **Duplicate detection** — both legs completed → duplicate; one failed → not duplicate
- **Reversal chain** — failed payment + reversal record → low severity, no human review
- **Contradiction engine** — claim vs. transaction data mismatch → `inconsistent` verdict
- **Ambiguity handling** — when evidence is unclear → `insufficient_data`, never guesses
- **Bangla / Banglish support** — Bangla script → Bangla reply; Banglish (romanized) → English reply

### Case types

`wrong_transfer` · `payment_failed` · `refund_request` · `duplicate_payment` · `merchant_settlement_delay` · `agent_cash_in_issue` · `phishing_or_social_engineering` · `other`

---

## Safety

The sanitizer runs **last** on all customer-facing text, as a final backstop:

1. **No credential requests** — never asks for PIN, OTP, password, CVV, or card number. Protective warnings ("do not share your OTP") are always kept.
2. **No unauthorized promises** — never promises a refund, reversal, or unblock. Uses "any eligible amount will be returned through official channels."
3. **Official channels only** — never directs customers to WhatsApp, Telegram, IMO, or unofficial phone numbers.
4. **No sensitive data** — no full card numbers, stack traces, or secrets in any response.

**Prompt injection** — adversarial instructions embedded in the complaint are ignored. The rule engine classifies the underlying complaint; injection text does not alter the JSON schema or safety properties.

---

## HTTP codes

| Code | Meaning |
|------|---------|
| 200 | Valid analysis response |
| 400 | Invalid JSON or missing required field (`ticket_id`/`complaint`) |
| 422 | Empty/whitespace `complaint` |
| 500 | Genuine internal error only (no stack trace) |

---

## Acceptance gate

```bash
python submit_check.py https://codex-community-hackathon-api-production.up.railway.app
```

---

## Known limitations

- Reasoning is rule-based; unusual phrasing that doesn't match known signal patterns falls back to `insufficient_data` / `other`.
- Bangla reply is generated from templates, not free-form generation.
- Transaction matching is scored heuristically; edge cases with ambiguous amounts or missing counterparty data escalate to human review.

---

## Security notes

- No real customer data is used or stored.
- `.env` is gitignored; `.env.example` contains key names only — no real secrets.
- No secrets, tokens, or API keys are committed to the repository.

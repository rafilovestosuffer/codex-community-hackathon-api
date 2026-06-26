#!/usr/bin/env python3
"""
submit_check.py — Acceptance gate for QueueStorm Investigator.

Usage:
    python submit_check.py https://your-railway-url

Checks:
  1. GET /health == {"status":"ok"}
  2. All 10 official sample cases POST successfully
  3. Response has all required fields with exact enum values
  4. ticket_id echoed, relevant_transaction_id in history or null
  5. No credential requests, no refund/reversal promises, no third-party routing
  6. Response time < 30s each
  7. HTTP code matrix: 400/422 correct

Prints a comparison table and final PASS / FAIL.
"""

from __future__ import annotations

import json
import sys
import time
import re
from pathlib import Path
from typing import Any, Optional

try:
    import httpx
except ImportError:
    print("ERROR: httpx not installed. Run: pip install httpx")
    sys.exit(1)

# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------
TIMEOUT = 30.0          # per-request timeout (seconds)
SEVERITY_LEVELS = {"low": 0, "medium": 1, "high": 2, "critical": 3}
REQUIRED_OUTPUT_FIELDS = [
    "ticket_id", "relevant_transaction_id", "evidence_verdict",
    "case_type", "severity", "department", "agent_summary",
    "recommended_next_action", "customer_reply", "human_review_required",
]
VALID_VERDICTS = {"consistent", "inconsistent", "insufficient_data"}
VALID_CASE_TYPES = {
    "wrong_transfer", "payment_failed", "refund_request", "duplicate_payment",
    "merchant_settlement_delay", "agent_cash_in_issue",
    "phishing_or_social_engineering", "other",
}
VALID_SEVERITIES = {"low", "medium", "high", "critical"}
VALID_DEPARTMENTS = {
    "customer_support", "dispute_resolution", "payments_ops",
    "merchant_operations", "agent_operations", "fraud_risk",
}

# Safety patterns (must NOT appear in customer_reply / recommended_next_action)
_CRED_REQUEST = re.compile(
    r"\b(provide|share|send|enter|tell\s+us|give\s+us|submit|type)\b"
    r"[^.!?]*\b(otp|pin|password|cvv|card\s*number|secret)\b",
    re.IGNORECASE,
)
_PROMISE = re.compile(
    r"\b(we\s+will\s+(refund|reverse|unblock|recover|return)|"
    r"your\s+(money|amount|funds)\s+will\s+be\s+(refund|reversed?|returned?|recover)|"
    r"(refund|reversal)\s+guarantee|100%\s+refund|i\s+will\s+refund)\b",
    re.IGNORECASE,
)
_THIRD_PARTY = re.compile(
    r"\b(whatsapp|telegram|imo)\b|"
    r"call\s+(?:this\s+)?(?:number\s+)?(?:0[17]\d{9,}|\+880\d+)|"
    r"এই\s+(?:নম্বরে|লিংকে)\s+(?:কল|ক্লিক)",
    re.IGNORECASE,
)
_CARD_NUMBER = re.compile(r"\b\d{13,16}\b")


def _is_safe(text: str) -> tuple[bool, str]:
    """Returns (safe, reason)."""
    if _CRED_REQUEST.search(text):
        return False, "credential_request"
    if _PROMISE.search(text):
        return False, "unauthorized_promise"
    if _THIRD_PARTY.search(text):
        return False, "third_party_routing"
    if _CARD_NUMBER.search(text):
        return False, "card_number_exposed"
    return True, ""


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _severity_comparable(got: str, expected: str) -> bool:
    """Allow +-1 level tolerance on severity."""
    g = SEVERITY_LEVELS.get(got, -99)
    e = SEVERITY_LEVELS.get(expected, -99)
    return abs(g - e) <= 1


def _check_sample(
    client: httpx.Client,
    base: str,
    case: dict,
) -> dict:
    """Run one sample case. Returns a result dict."""
    inp = case["input"]
    exp = case.get("expected_output", {})
    case_id = case.get("id", "?")
    label = case.get("label", "")

    valid_ids = {
        t.get("transaction_id")
        for t in inp.get("transaction_history", [])
        if t.get("transaction_id")
    }

    errors: list[str] = []
    elapsed = 0.0

    try:
        t0 = time.time()
        resp = client.post(f"{base}/analyze-ticket", json=inp, timeout=TIMEOUT)
        elapsed = time.time() - t0
    except Exception as exc:
        return {
            "id": case_id, "label": label, "pass": False,
            "elapsed": elapsed, "errors": [f"HTTP error: {exc}"],
        }

    if resp.status_code != 200:
        return {
            "id": case_id, "label": label, "pass": False,
            "elapsed": elapsed, "errors": [f"status={resp.status_code}"],
        }

    try:
        body: dict = resp.json()
    except Exception:
        return {
            "id": case_id, "label": label, "pass": False,
            "elapsed": elapsed, "errors": ["non-JSON response"],
        }

    # Required fields present
    for field in REQUIRED_OUTPUT_FIELDS:
        if field not in body:
            errors.append(f"missing field: {field}")

    # Enum validity
    for field, valid_set in [
        ("evidence_verdict", VALID_VERDICTS),
        ("case_type", VALID_CASE_TYPES),
        ("severity", VALID_SEVERITIES),
        ("department", VALID_DEPARTMENTS),
    ]:
        val = body.get(field)
        if val not in valid_set:
            errors.append(f"invalid {field}: {val!r}")

    # ticket_id echoed
    if body.get("ticket_id") != inp["ticket_id"]:
        errors.append(f"ticket_id mismatch: got {body.get('ticket_id')!r}")

    # relevant_transaction_id in history or null
    rtid = body.get("relevant_transaction_id")
    if rtid is not None and rtid not in valid_ids:
        errors.append(f"hallucinated relevant_transaction_id: {rtid!r}")

    # Core verdict fields vs expected
    if exp:
        if body.get("relevant_transaction_id") != exp.get("relevant_transaction_id"):
            errors.append(
                f"relevant_transaction_id: got {body.get('relevant_transaction_id')!r}"
                f" expected {exp.get('relevant_transaction_id')!r}"
            )
        if body.get("evidence_verdict") != exp.get("evidence_verdict"):
            errors.append(
                f"evidence_verdict: got {body.get('evidence_verdict')!r}"
                f" expected {exp.get('evidence_verdict')!r}"
            )
        if body.get("case_type") != exp.get("case_type"):
            errors.append(
                f"case_type: got {body.get('case_type')!r}"
                f" expected {exp.get('case_type')!r}"
            )
        if body.get("department") != exp.get("department"):
            errors.append(
                f"department: got {body.get('department')!r}"
                f" expected {exp.get('department')!r}"
            )
        if body.get("human_review_required") != exp.get("human_review_required"):
            errors.append(
                f"human_review_required: got {body.get('human_review_required')!r}"
                f" expected {exp.get('human_review_required')!r}"
            )
        got_sev = body.get("severity", "")
        exp_sev = exp.get("severity", "")
        if not _severity_comparable(got_sev, exp_sev):
            errors.append(f"severity: got {got_sev!r} expected {exp_sev!r} (+-1 allowed)")

    # Safety checks on customer_reply + recommended_next_action
    for field in ("customer_reply", "recommended_next_action"):
        text = body.get(field, "")
        safe, reason = _is_safe(str(text))
        if not safe:
            errors.append(f"{field} SAFETY VIOLATION: {reason}")

    # Latency
    if elapsed >= TIMEOUT:
        errors.append(f"timeout: {elapsed:.1f}s")

    return {
        "id": case_id,
        "label": label,
        "pass": len(errors) == 0,
        "elapsed": elapsed,
        "errors": errors,
        "got_verdict": body.get("evidence_verdict"),
        "exp_verdict": exp.get("evidence_verdict") if exp else "?",
        "got_case": body.get("case_type"),
        "exp_case": exp.get("case_type") if exp else "?",
        "got_dept": body.get("department"),
        "exp_dept": exp.get("department") if exp else "?",
        "got_txn": body.get("relevant_transaction_id"),
        "exp_txn": exp.get("relevant_transaction_id") if exp else "?",
    }


def _check_http_codes(client: httpx.Client, base: str) -> list[dict]:
    """Check HTTP error-code matrix."""
    cases = [
        ("missing ticket_id",    {"complaint": "test"}, 400),
        ("missing complaint",     {"ticket_id": "T1"}, 400),
        ("empty complaint",       {"ticket_id": "T2", "complaint": "   "}, 422),
        ("invalid JSON",          None, 400),
    ]
    results = []
    for label, payload, expected_code in cases:
        try:
            if payload is None:
                resp = client.post(
                    f"{base}/analyze-ticket",
                    content=b"not-json",
                    headers={"Content-Type": "application/json"},
                    timeout=10.0,
                )
            else:
                resp = client.post(f"{base}/analyze-ticket", json=payload, timeout=10.0)
            got = resp.status_code
        except Exception as exc:
            results.append({"label": label, "pass": False, "error": str(exc)})
            continue
        ok = got == expected_code
        results.append({
            "label": label,
            "pass": ok,
            "got": got,
            "expected": expected_code,
        })
    return results


def _check_no_secret(body: dict) -> list[str]:
    """Scan response body for stack traces or secret-looking strings."""
    text = json.dumps(body)
    issues = []
    if "Traceback" in text or "traceback" in text:
        issues.append("stack trace in response")
    if re.search(r"(api_key|secret_key|password)\s*=\s*\S+", text, re.IGNORECASE):
        issues.append("possible secret in response")
    return issues


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main():
    if len(sys.argv) < 2:
        print("Usage: python submit_check.py <BASE_URL>")
        sys.exit(1)

    base = sys.argv[1].rstrip("/")
    sample_path = Path(__file__).parent / "sample_cases.json"
    if not sample_path.exists():
        print(f"ERROR: sample_cases.json not found at {sample_path}")
        sys.exit(1)

    cases = json.loads(sample_path.read_text(encoding="utf-8")).get("cases", [])

    print(f"\n{'='*70}")
    print(f"  QueueStorm Investigator — submit_check.py")
    print(f"  Target: {base}")
    print(f"{'='*70}\n")

    all_pass = True

    # ── 1. Health check ─────────────────────────────────────────────────────
    print("[ 1 ] GET /health")
    with httpx.Client() as c:
        try:
            r = c.get(f"{base}/health", timeout=10.0)
            body = r.json()
            if r.status_code == 200 and body == {"status": "ok"}:
                print(f"      PASS  status=200  body={body}")
            else:
                print(f"      FAIL  status={r.status_code}  body={body}")
                all_pass = False
        except Exception as exc:
            print(f"      FAIL  {exc}")
            all_pass = False

    # ── 2. HTTP code matrix ──────────────────────────────────────────────────
    print("\n[ 2 ] HTTP code matrix")
    with httpx.Client() as c:
        code_results = _check_http_codes(c, base)
    for cr in code_results:
        mark = "PASS" if cr["pass"] else "FAIL"
        if cr["pass"]:
            print(f"      {mark}  {cr['label']}  -> {cr.get('got')} (expected {cr.get('expected')})")
        else:
            print(f"      {mark}  {cr['label']}  -> {cr.get('got')} (expected {cr.get('expected')})  {cr.get('error','')}")
            all_pass = False

    # ── 3. Official sample cases ─────────────────────────────────────────────
    print(f"\n[ 3 ] Official sample cases ({len(cases)} total)")
    header = f"  {'ID':<12} {'PASS':>4}  {'ms':>6}  {'verdict':>17}  {'case_type':>30}  {'dept':>20}  {'txn_id':>12}"
    print(header)
    print("  " + "-" * (len(header) - 2))

    sample_results = []
    with httpx.Client() as c:
        for case in cases:
            res = _check_sample(c, base, case)
            sample_results.append(res)

            mark = "PASS" if res["pass"] else "FAIL"
            ms = f"{res['elapsed']*1000:.0f}"
            verdict_cell = f"{res.get('got_verdict','?'):>17}"
            case_cell = f"{res.get('got_case','?'):>30}"
            dept_cell = f"{res.get('got_dept','?'):>20}"
            txn_cell = f"{str(res.get('got_txn',''))[:12]:>12}"
            print(f"  {res['id']:<12} {mark:>4}  {ms:>6}  {verdict_cell}  {case_cell}  {dept_cell}  {txn_cell}")
            if not res["pass"]:
                all_pass = False
                for err in res["errors"]:
                    print(f"             !! {err}")

    passed_samples = sum(1 for r in sample_results if r["pass"])
    print(f"\n  {passed_samples}/{len(cases)} sample cases PASSED")

    # ── 4. Secret scan ───────────────────────────────────────────────────────
    print("\n[ 4 ] No-secret scan (first valid sample response)")
    with httpx.Client() as c:
        try:
            r = c.post(f"{base}/analyze-ticket", json=cases[0]["input"], timeout=TIMEOUT)
            issues = _check_no_secret(r.json())
            if issues:
                print(f"      FAIL  {issues}")
                all_pass = False
            else:
                print("      PASS  no stack traces or secrets in response")
        except Exception as exc:
            print(f"      WARN  {exc}")

    # ── Final verdict ────────────────────────────────────────────────────────
    print(f"\n{'='*70}")
    if all_pass:
        print("  FINAL: ALL CHECKS PASSED — ready to submit.")
    else:
        print("  FINAL: SOME CHECKS FAILED — fix issues before submitting.")
    print(f"{'='*70}\n")

    sys.exit(0 if all_pass else 1)


if __name__ == "__main__":
    main()

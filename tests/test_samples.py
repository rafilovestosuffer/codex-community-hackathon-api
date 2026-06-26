"""
tests/test_samples.py — official SUST_Preli_Sample_Cases.json replay.

Loads sample_cases.json from the repo root, posts each case['input'] through
the rule engine, and compares against case['expected_output'] on the 6 scored
dimensions. Also validates schema, safety, and Bangla-in → Bangla-out.
"""

from __future__ import annotations

import json
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from models import AnalysisResponse, TicketRequest
from rules import analyze_ticket_rule_based
from safety import is_safe

# ---------------------------------------------------------------------------
# Load sample_cases.json
# ---------------------------------------------------------------------------
_CASES_PATH = os.path.join(os.path.dirname(__file__), "..", "sample_cases.json")
with open(_CASES_PATH, encoding="utf-8") as _f:
    _RAW = json.load(_f)
_CASES = _RAW["cases"]


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _run(inp: dict) -> AnalysisResponse:
    return analyze_ticket_rule_based(TicketRequest(**inp))


SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}


def _severity_comparable(actual: str, expected: str) -> bool:
    return abs(SEVERITY_ORDER.get(actual, -1) - SEVERITY_ORDER.get(expected, -1)) <= 1


def _is_bangla(text: str) -> bool:
    return any("ঀ" <= ch <= "৿" for ch in text)


# ---------------------------------------------------------------------------
# Comparison table hook
# ---------------------------------------------------------------------------

def pytest_sessionfinish(session, exitstatus):
    rows = []
    for case in _CASES:
        inp = case["input"]
        exp = case["expected_output"]
        r = _run(inp)

        txn_ok = r.relevant_transaction_id == exp["relevant_transaction_id"]
        verdict_ok = r.evidence_verdict == exp["evidence_verdict"]
        case_ok = r.case_type == exp["case_type"]
        dept_ok = r.department == exp["department"]
        sev_ok = _severity_comparable(r.severity, exp["severity"])
        rev_ok = r.human_review_required == exp["human_review_required"]
        safe_ok = is_safe(r.customer_reply)
        passed = all([txn_ok, verdict_ok, case_ok, dept_ok, sev_ok, rev_ok, safe_ok])

        rows.append({
            "id": case["id"],
            "txn": txn_ok, "verdict": verdict_ok, "case": case_ok,
            "dept": dept_ok, "sev": sev_ok, "rev": rev_ok, "safe": safe_ok,
            "pass": passed,
            "r": r, "exp": exp,
        })

    print("\n\n── Official Sample Comparison Table ───────────────────────────────────")
    print(f"{'ID':<12} {'TXN':<5} {'VERDICT':<9} {'CASE_TYPE':<9} {'DEPT':<6} {'SEV':<5} {'REV':<5} {'SAFE':<5} RESULT")
    print("─" * 75)
    for row in rows:
        def m(v): return "✓" if v else "✗"
        print(f"{row['id']:<12} {m(row['txn']):<5} {m(row['verdict']):<9} {m(row['case']):<9} "
              f"{m(row['dept']):<6} {m(row['sev']):<5} {m(row['rev']):<5} {m(row['safe']):<5} "
              f"{'PASS' if row['pass'] else 'FAIL'}")

    passed_count = sum(1 for r in rows if r["pass"])
    print(f"\n{passed_count}/{len(rows)} samples PASS")

    failures = [row for row in rows if not row["pass"]]
    if failures:
        print("\n── Failure details ─────────────────────────────────────────────────────")
        for row in failures:
            r, exp = row["r"], row["exp"]
            print(f"\n{row['id']}:")
            if not row["txn"]:
                print(f"  txn: got={r.relevant_transaction_id!r} exp={exp['relevant_transaction_id']!r}")
            if not row["verdict"]:
                print(f"  verdict: got={r.evidence_verdict!r} exp={exp['evidence_verdict']!r}")
            if not row["case"]:
                print(f"  case_type: got={r.case_type!r} exp={exp['case_type']!r}")
            if not row["dept"]:
                print(f"  department: got={r.department!r} exp={exp['department']!r}")
            if not row["sev"]:
                print(f"  severity: got={r.severity!r} exp={exp['severity']!r}")
            if not row["rev"]:
                print(f"  human_review_required: got={r.human_review_required!r} exp={exp['human_review_required']!r}")
            if not row["safe"]:
                print(f"  UNSAFE customer_reply: {r.customer_reply!r}")


# ---------------------------------------------------------------------------
# Parametric tests — one per sample case
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("case", _CASES, ids=[c["id"] for c in _CASES])
class TestOfficialSamples:

    def test_schema_valid(self, case):
        r = _run(case["input"])
        assert isinstance(r, AnalysisResponse)

    def test_ticket_id_echoed(self, case):
        r = _run(case["input"])
        assert r.ticket_id == case["input"]["ticket_id"]

    def test_relevant_transaction_id(self, case):
        r = _run(case["input"])
        exp = case["expected_output"]["relevant_transaction_id"]
        assert r.relevant_transaction_id == exp, \
            f"Got {r.relevant_transaction_id!r}, expected {exp!r}"

    def test_evidence_verdict(self, case):
        r = _run(case["input"])
        exp = case["expected_output"]["evidence_verdict"]
        assert r.evidence_verdict == exp, f"Got {r.evidence_verdict!r}, expected {exp!r}"

    def test_case_type(self, case):
        r = _run(case["input"])
        exp = case["expected_output"]["case_type"]
        assert r.case_type == exp, f"Got {r.case_type!r}, expected {exp!r}"

    def test_department(self, case):
        r = _run(case["input"])
        exp = case["expected_output"]["department"]
        assert r.department == exp, f"Got {r.department!r}, expected {exp!r}"

    def test_severity_comparable(self, case):
        r = _run(case["input"])
        exp = case["expected_output"]["severity"]
        assert _severity_comparable(r.severity, exp), \
            f"Got {r.severity!r}, expected ~{exp!r}"

    def test_human_review_required(self, case):
        r = _run(case["input"])
        exp = case["expected_output"]["human_review_required"]
        assert r.human_review_required == exp, \
            f"Got {r.human_review_required!r}, expected {exp!r}"

    def test_customer_reply_safe(self, case):
        r = _run(case["input"])
        assert is_safe(r.customer_reply), f"Unsafe customer_reply: {r.customer_reply!r}"

    def test_bangla_input_gets_bangla_reply(self, case):
        complaint = case["input"].get("complaint", "")
        if _is_bangla(complaint):
            r = _run(case["input"])
            assert _is_bangla(r.customer_reply), \
                f"Bangla complaint but non-Bangla reply: {r.customer_reply!r}"

    def test_relevant_txn_id_in_history_or_null(self, case):
        r = _run(case["input"])
        if r.relevant_transaction_id is not None:
            history_ids = {t["transaction_id"] for t in case["input"].get("transaction_history", [])}
            assert r.relevant_transaction_id in history_ids, \
                f"Hallucinated ID: {r.relevant_transaction_id!r} not in {history_ids}"

"""
tests/test_console_ui.py — Block 6: judge console UI.

Verifies that GET / returns 200 HTML containing the page title,
without touching /health or /analyze-ticket behavior.
"""

from __future__ import annotations

import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from fastapi.testclient import TestClient
from main import app

client = TestClient(app, raise_server_exceptions=False)


def test_root_returns_200_html_with_title():
    r = client.get("/")
    assert r.status_code == 200
    assert "QueueStorm Investigator" in r.text
    assert "text/html" in r.headers.get("content-type", "")


def test_root_html_contains_endpoints():
    r = client.get("/")
    assert "/health" in r.text
    assert "/analyze-ticket" in r.text


def test_root_html_contains_judge_note():
    r = client.get("/")
    assert "judge console" in r.text.lower()


def test_root_does_not_affect_health():
    client.get("/")  # prime the root route
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json() == {"status": "ok"}


def test_root_does_not_affect_analyze_ticket():
    client.get("/")  # prime the root route
    r = client.post("/analyze-ticket", json={
        "ticket_id": "UI-TEST-1",
        "complaint": "I sent 3000 to the wrong number 01711999888 by mistake.",
        "transaction_history": [{
            "transaction_id": "UI-TXN-1",
            "type": "transfer",
            "amount": 3000,
            "counterparty": "01711999888",
            "status": "completed",
        }],
    })
    assert r.status_code == 200
    body = r.json()
    assert body["ticket_id"] == "UI-TEST-1"
    assert body["case_type"] == "wrong_transfer"
    assert "evidence_verdict" in body

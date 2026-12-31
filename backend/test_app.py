"""Automated tests. They use a throwaway SQLite file, never Supabase, n8n or Gemini."""
import os
import tempfile
from pathlib import Path

# Set these BEFORE importing the app: real environment variables beat backend/.env.
_db = Path(tempfile.mkdtemp()) / "test.db"
os.environ.update(DATABASE_URL=f"sqlite:///{_db.as_posix()}",
                  ADMIN_PASSWORD="test-password-1234567", AUTH_SECRET="t" * 64,
                  GEMINI_API_KEY="", N8N_WEBHOOK_URL="", N8N_WEBHOOK_SECRET="")

import pytest
from fastapi.testclient import TestClient

import db
import explainer
import main
import rules

assert db.IS_SQLITE and "test.db" in str(db.engine.url), "refusing to test on a real database"

client = TestClient(main.app)


@pytest.fixture(scope="module")
def auth():
    res = client.post("/api/login", json={"password": "test-password-1234567"})
    assert res.status_code == 200
    return {"Authorization": f"Bearer {res.json()['token']}"}


@pytest.fixture(scope="module")
def loaded(auth):
    return client.post("/api/logins/replay", headers=auth).json()


@pytest.mark.parametrize("path", ["/api/replay", "/api/logins/replay", "/api/alerts/1/explain",
                                  "/api/approvals/1/decide", "/api/approvals/1/rollback"])
def test_changes_need_login(path):
    assert client.post(path).status_code == 401


def test_bad_password_and_forged_token():
    assert client.post("/api/login", json={"password": "wrong"}).status_code == 401
    forged = {"Authorization": "Bearer 9999999999.abc"}
    assert client.post("/api/logins/replay", headers=forged).status_code == 401


def test_login_alerts_load_once(loaded, auth):
    assert (loaded["alerts_created"], loaded["pending_approvals"]) == (12, 10)
    again = client.post("/api/logins/replay", headers=auth).json()
    assert again["alerts_created"] == 0


def test_routing_falls_back_without_n8n(loaded):
    entries = client.get("/api/audit?limit=500").json()["entries"]
    routed = [e for e in entries if e["event"] == "alert_routed"]
    assert routed and {e["actor"] for e in routed} == {"fallback"}


def test_approve_then_rollback_once(loaded, auth):
    ap = client.get("/api/approvals?decision=pending").json()["approvals"][0]
    url = f"/api/approvals/{ap['id']}"
    body = {"decision": "approved", "decided_by": "someone else"}
    done = client.post(f"{url}/decide", json=body, headers=auth).json()
    assert done["decided_by"] == "admin"  # the caller cannot choose the name
    assert done["action_result"].startswith("SIMULATED")
    assert client.post(f"{url}/decide", json=body, headers=auth).status_code == 409
    assert client.post(f"{url}/rollback", headers=auth).status_code == 200
    assert client.post(f"{url}/rollback", headers=auth).status_code == 409


def test_network_replay_and_template_explanation(auth):
    res = client.post("/api/replay?n=200&seed=1", headers=auth).json()
    assert res["alerts_created"] > 0
    alerts = client.get("/api/alerts?limit=200").json()["alerts"]
    ml = next(a for a in alerts if a["source"] == "ml")
    out = client.post(f"/api/alerts/{ml['id']}/explain", headers=auth).json()
    assert out["explanation_source"] == "template"
    assert "not proof of an attack" in out["explanation"]


@pytest.mark.parametrize("text", ["This is a confirmed attack.", "It was 500 times higher.",
                                  "See features_total."])
def test_unsafe_llm_text_is_rejected(text):
    reply = {"summary": text, "cited_features": [], "next_checks": []}
    with pytest.raises(ValueError):
        explainer.validate(reply, {"evidence": []})


def test_rules_never_read_ground_truth():
    rows = [{"timestamp": f"2027-01-05T00:00:0{i}Z", "username": "u", "src_ip": "203.0.113.1",
             "result": "failure"} for i in range(5)]  # no 'scenario' column at all
    assert [a["rule"] for a in rules.detect(rows)] == ["brute_force"]
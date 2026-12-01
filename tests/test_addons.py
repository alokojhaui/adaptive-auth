import json
import os
import runpy
import sqlite3
import tempfile
import time
from types import SimpleNamespace as NS

import numpy as np
import pytest

_tmp = tempfile.mkdtemp()
os.environ.update(LOGIN_DB=os.path.join(_tmp, "t.db"), AUTH_DB=os.path.join(_tmp, "none.db"), DEMO_MODE="1",
                  RATE_LIMIT="0", EXTRAS_WORKER="0", ADMIN_PASSWORD="adminpw", AGENT_ENABLED="0")

from fastapi.testclient import TestClient
from login_app import agent, extras, main

PW = "Str0ngPass!"
codes, feedback = {}, []
c = TestClient(main.app)


@pytest.fixture(autouse=True)
def patched(monkeypatch):   # per-test, auto-restored, so it can't clash with other test files
    monkeypatch.setattr(main, "call_risk", lambda ev: {"action": "allow", "decision_id": "d1", "risk_score": 0.01, "reasons": []})
    monkeypatch.setattr(main, "send_code", lambda email, purpose, code: codes.__setitem__((email, purpose), code) or True)
    monkeypatch.setattr(main, "send_feedback", lambda did, outcome: feedback.append((did, outcome)))


def user(email):
    cl = TestClient(main.app)
    cl.post("/api/signup", json=dict(email=email, password=PW, accepted_privacy=True))
    cl.post("/api/verify-email", json=dict(email=email, code=codes[(email, "verify")]))
    return cl, main.user_by_email(email)["id"]


# ---------- agent ----------
def test_rule_triage_and_cleaning():
    r = agent.triage({"result": "blocked", "reasons": ["impossible travel", "IP has bad reputation"]}, {})
    assert r["recommendation"] == "likely_fraud" and r["source"] == "rules"
    bad = agent._finish("DROP TABLE", "x" * 5000, "", 7)
    assert bad["recommendation"] == "escalate" and bad["confidence"] == 1.0 and len(bad["summary"]) <= 600


class FakeGemini:
    """Pretends to be google-genai's Client: first asks for a tool, then submits the final answer."""
    def __init__(self):
        self.calls, self.seen, self.models = 0, [], self

    def generate_content(self, model, contents, config):
        from google.genai import types
        self.calls += 1
        self.seen.append(list(contents))
        if self.calls == 1:
            part = types.Part.from_function_call(name="get_recent_logins", args={})
            return NS(function_calls=[NS(name="get_recent_logins", args={})],
                      candidates=[NS(content=types.Content(role="model", parts=[part]))])
        return NS(function_calls=[NS(name="submit_triage", args={
            "recommendation": "likely_fraud", "summary": "Foreign IP, new device.", "confidence": 0.9})],
            candidates=[NS(content=types.Content(role="model", parts=[]))])


def test_llm_loop_uses_tools_then_submits():
    pytest.importorskip("google.genai")
    called = []
    tools = {"get_recent_logins": lambda: called.append(1) or [{"country": "IN"}], "get_profile_summary": lambda: {}}
    fake = FakeGemini()
    r = agent.triage({"result": "blocked"}, tools, use_llm=True, client=fake, model="m")
    assert r["source"] == "llm" and r["recommendation"] == "likely_fraud" and called == [1]
    sent_back = fake.seen[1][-1].parts[0].function_response          # tool result went back to the model
    assert sent_back.name == "get_recent_logins" and sent_back.response["result"][0]["country"] == "IN"


def test_llm_failure_falls_back_to_rules():
    pytest.importorskip("google.genai")

    class Boom:
        def __init__(self):
            self.models = self

        def generate_content(self, **kw):
            raise RuntimeError("api down")
    r = agent.triage({"result": "blocked", "reasons": []}, {}, use_llm=True, client=Boom())
    assert r["source"] == "rules"


def test_model_name_ignores_stale_claude_setting(monkeypatch):
    monkeypatch.setenv("AGENT_MODEL", "claude-haiku-5-5")
    assert agent.model_name() == agent.DEFAULT_MODEL
    monkeypatch.setenv("AGENT_MODEL", "gemini-2.5-flash")
    assert agent.model_name() == "gemini-2.5-flash"


def test_llm_needs_gemini_key(monkeypatch):
    monkeypatch.setenv("AGENT_ENABLED", "1")
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    assert extras.llm_allowed() is False
    monkeypatch.setenv("GEMINI_API_KEY", "x")
    assert extras.llm_allowed() is True


# ---------- queue + admin ----------
def test_queue_and_admin_verdict(monkeypatch):
    _, uid = user("q@b.com")
    old = time.time() - 400
    main.db.x("INSERT INTO history(user_id,ts,ip,country,device,action,risk,reasons,result) VALUES(?,?,?,?,?,?,?,?,?)",
              (uid, old, "185.1.2.3", "RU", "devX", "block", 0.99, json.dumps(["impossible travel", "IP has bad reputation"]), "blocked"))
    main.db.x("INSERT INTO history(user_id,ts,ip,country,device,action,risk,reasons,result) VALUES(?,?,?,?,?,?,?,?,?)",
              (uid, old, "1.2.3.4", "IN", "devY", "step_up", 0.4, "[]", "verified"))      # answered: no case
    main.db.x("INSERT INTO history(user_id,ts,ip,country,device,action,risk,reasons,result) VALUES(?,?,?,?,?,?,?,?,?)",
              (uid, old, "1.2.3.5", "IN", "devZ", "step_up", 0.4, "[]", "challenged"))   # unanswered: case
    assert extras.process_pending() == 2
    assert extras.process_pending() == 0                                              # idempotent

    assert c.get("/api/admin/cases").status_code == 401
    assert c.post("/api/admin/login", json=dict(password="nope")).status_code == 401
    assert c.post("/api/admin/login", json=dict(password="adminpw")).status_code == 200
    cases = c.get("/api/admin/cases").json()["cases"]
    assert len(cases) == 2 and {x["result"] for x in cases} == {"blocked", "challenged"}
    blocked = next(x for x in cases if x["result"] == "blocked")
    monkeypatch.setattr(extras, "find_decision_id", lambda user_id, ts: "dec-77")
    assert c.post("/api/admin/verdict", json=dict(case_id=blocked["id"], verdict="maybe")).status_code == 400
    r = c.post("/api/admin/verdict", json=dict(case_id=blocked["id"], verdict="fraud")).json()
    assert r["label_sent"] and ("dec-77", "fraud_confirmed") in feedback
    assert c.post("/api/admin/verdict", json=dict(case_id=blocked["id"], verdict="fraud")).status_code == 404


def test_deleted_users_cases_are_purged():
    cl, uid = user("gone@b.com")
    main.db.x("INSERT INTO history(user_id,ts,ip,country,device,action,risk,reasons,result) VALUES(?,?,?,?,?,?,?,?,?)",
              (uid, time.time() - 10, "9.9.9.9", "RU", "d", "block", .9, "[]", "blocked"))
    extras.process_pending()
    cl.post("/api/login", json=dict(email="gone@b.com", password=PW, device_id="d"))
    assert cl.post("/api/delete-account", json=dict(password=PW)).status_code == 200
    extras.process_pending()
    assert main.db.q("SELECT COUNT(*) n FROM review_cases WHERE user_id=?", (uid,), one=True)["n"] == 0


# ---------- this wasn't me ----------
def test_not_me_reports_and_logs_out(monkeypatch):
    feedback.clear()
    monkeypatch.setattr(extras, "find_decision_id", lambda user_id, ts: "dec-9")
    cl, uid = user("n@b.com")
    assert cl.post("/api/login", json=dict(email="n@b.com", password=PW, device_id="dev")).json()["status"] == "ok"
    row = cl.get("/api/activity").json()[0]
    assert cl.post("/api/not-me", json=dict(ts=0.5)).status_code == 400
    r = cl.post("/api/not-me", json=dict(ts=row["ts"]))
    assert r.status_code == 200 and ("dec-9", "fraud_confirmed") in feedback
    assert cl.get("/api/me").status_code == 401
    case = main.db.q("SELECT * FROM review_cases WHERE user_id=?", (uid,), one=True)
    assert case["verdict"] == "fraud" and case["status"] == "resolved"


def test_page_gets_extras_script():
    page = c.get("/")
    assert '/extras.js' in page.text and "</html>" in page.text
    assert "This wasn't me" in c.get("/extras.js").text
    assert "Review queue" in c.get("/admin").text


# ---------- training ----------
def _seed_auth_db(path, n=900):
    from app.features import FEATURES
    from app.store import Store
    from scripts.generate_data import make_sample
    Store(path)
    con = sqlite3.connect(path)
    rng = np.random.default_rng(1)
    for i in range(n):
        fraud = rng.random() < 0.15
        f = dict(zip(FEATURES, make_sample(rng, fraud)))
        con.execute("INSERT INTO decisions VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                    (f"id{i}", 1_700_000_000 + i * 600, "u1", "1.1.1.1", "{}", json.dumps(f), 0.5, 0.5, 0.5,
                     "block" if fraud else "allow", "[]", "fraud_confirmed" if fraud else None))
    con.commit()
    con.close()


def test_train_real_end_to_end(tmp_path):
    import joblib
    from scripts import train_real
    auth, arc, out = str(tmp_path / "auth.db"), str(tmp_path / "arc.db"), str(tmp_path / "m.joblib")
    _seed_auth_db(auth)
    assert train_real.main(["--auth-db", auth, "--archive", arc, "--out", out]) is True
    assert joblib.load(out)["meta"]["data"] == "real"
    cols = [r[1] for r in sqlite3.connect(arc).execute("PRAGMA table_info(samples)")]
    assert "user_id" not in cols and "ip" not in cols                              # archive is anonymous
    assert train_real.main(["--auth-db", auth, "--archive", arc, "--out", out]) in (True, False)   # no crash
    assert train_real.main(["--auth-db", auth, "--archive", str(tmp_path / "x.db"), "--min-total", "5000", "--out", out]) is False


def test_train_from_csv(tmp_path, monkeypatch):
    import joblib
    from scripts import train_from_csv
    monkeypatch.chdir(tmp_path)
    runpy.run_module("scripts.make_sample_csv", run_name="__main__")
    out = str(tmp_path / "m.joblib")
    assert train_from_csv.main([str(tmp_path / "sample_logins.csv"), "--name", "test set", "--out", out]) is True
    assert joblib.load(out)["meta"]["data"] == "test set"

import os
import tempfile

os.environ["LOGIN_DB"] = os.path.join(tempfile.mkdtemp(), "t.db")
os.environ["DEMO_MODE"] = "1"
os.environ["RATE_LIMIT"] = "0"

from fastapi.testclient import TestClient
from login_app import main

main.call_risk = lambda ev: {"action": "block" if ev["country"] == "RU" else
                             ("step_up" if ev["country"] == "DE" else "allow"),
                             "decision_id": "d" + ev["country"], "risk_score": 0.5, "reasons": ["test"]}
codes = {}
main.send_code = lambda email, purpose, code: codes.__setitem__((email, purpose), code) or True
main.model_data_source = lambda: "synthetic"
PW = "Str0ngPass!"


def client():
    return TestClient(main.app)


def register(c, email, verify=True):
    r = c.post("/api/signup", json=dict(email=email, password=PW, accepted_privacy=True))
    assert r.json()["status"] == "verify_required"
    if verify:
        assert c.post("/api/verify-email", json=dict(email=email, code=codes[(email, "verify")])).json()["status"] == "verified"


def test_signup_rules():
    c = client()
    assert c.post("/api/signup", json=dict(email="bad", password=PW, accepted_privacy=True)).status_code == 400
    assert c.post("/api/signup", json=dict(email="a@b.com", password="short", accepted_privacy=True)).status_code == 400
    assert c.post("/api/signup", json=dict(email="a@b.com", password=PW)).status_code == 400       # no consent
    register(c, "a@b.com", verify=False)
    assert c.post("/api/signup", json=dict(email="a@b.com", password=PW, accepted_privacy=True)).status_code == 409


def test_unverified_cannot_login_then_verifies():
    c = client()
    register(c, "v@b.com", verify=False)
    login = dict(email="v@b.com", password=PW, device_id="d1", scenario="real")
    assert c.post("/api/login", json=login).json()["status"] == "unverified"
    assert c.post("/api/verify-email", json=dict(email="v@b.com", code="000000")).status_code == 400
    assert c.post("/api/verify-email", json=dict(email="v@b.com", code=codes[("v@b.com", "verify")])).status_code == 200
    assert c.post("/api/login", json=login).json()["status"] == "ok"


def test_login_flows():
    c = client()
    register(c, "l@b.com")
    cred = dict(email="l@b.com", password=PW, device_id="dev1")
    assert c.post("/api/login", json=dict(cred, password="wrongwrong")).status_code == 401
    assert c.post("/api/login", json=dict(cred, scenario="real")).json()["status"] == "ok"
    assert c.get("/api/me").json()["email"] == "l@b.com"
    assert c.post("/api/login", json=dict(cred, scenario="attacker")).status_code == 403
    r = c.post("/api/login", json=dict(cred, scenario="new_country")).json()
    assert r["status"] == "otp_required"
    assert c.post("/api/verify-otp", json=dict(challenge_id=r["challenge_id"], code="000000")).status_code == 400
    assert c.post("/api/verify-otp", json=dict(challenge_id=r["challenge_id"], code=codes[("l@b.com", "login")])).json()["status"] == "ok"
    res = {a["result"] for a in c.get("/api/activity").json()}
    assert {"allowed", "blocked", "verified", "bad_password"} <= res


def test_password_reset():
    c = client()
    register(c, "r@b.com")
    cred = dict(email="r@b.com", password=PW, device_id="d", scenario="real")
    assert c.post("/api/login", json=cred).json()["status"] == "ok"
    assert c.get("/api/me").status_code == 200
    # unknown email gives the same answer and sends nothing
    assert c.post("/api/forgot", json=dict(email="nobody@b.com")).json()["status"] == "ok"
    assert ("nobody@b.com", "reset") not in codes
    c.post("/api/forgot", json=dict(email="r@b.com"))
    assert c.post("/api/reset", json=dict(email="r@b.com", code="000000", new_password="NewPass123")).status_code == 400
    assert c.post("/api/reset", json=dict(email="r@b.com", code=codes[("r@b.com", "reset")], new_password="short")).status_code == 400
    ok = c.post("/api/reset", json=dict(email="r@b.com", code=codes[("r@b.com", "reset")], new_password="NewPass123"))
    assert ok.json()["status"] == "ok"
    assert c.get("/api/me").status_code == 401                      # old sessions were revoked
    assert c.post("/api/login", json=cred).status_code == 401       # old password dead
    assert c.post("/api/login", json=dict(cred, password="NewPass123")).json()["status"] == "ok"


def test_reset_code_locks_after_too_many_tries():
    c = client()
    register(c, "k@b.com")
    c.post("/api/forgot", json=dict(email="k@b.com"))
    for _ in range(5):
        c.post("/api/reset", json=dict(email="k@b.com", code="000000", new_password="NewPass123"))
    real = codes[("k@b.com", "reset")]
    assert c.post("/api/reset", json=dict(email="k@b.com", code=real, new_password="NewPass123")).status_code == 400


def test_privacy_export_delete():
    c = client()
    assert "Privacy notice" in c.get("/privacy").text
    assert c.get("/api/config").json()["model_data"] == "synthetic"
    register(c, "d@b.com")
    c.post("/api/login", json=dict(email="d@b.com", password=PW, device_id="d", scenario="real"))
    ex = c.get("/api/export").json()
    assert ex["email"] == "d@b.com" and ex["privacy_version"] and len(ex["login_history"]) == 1
    assert c.post("/api/delete-account", json=dict(password="wrong")).status_code == 401
    assert c.post("/api/delete-account", json=dict(password=PW)).json()["status"] == "deleted"
    assert c.post("/api/login", json=dict(email="d@b.com", password=PW, device_id="d")).status_code == 401
    assert c.get("/api/me").status_code == 401

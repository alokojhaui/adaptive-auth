import os
import pytest
from fastapi.testclient import TestClient
from app.main import create_app

MODEL = os.path.join(os.path.dirname(os.path.dirname(__file__)), "models", "risk_model.joblib")
HOME = dict(user_id="u1", ip="1.1.1.1", device_id="phone", country="IN", lat=25.87, lon=86.6)


@pytest.fixture()
def client(tmp_path):
    return TestClient(create_app(str(tmp_path / "t.db"), MODEL))


def test_model_loaded(client):
    assert client.get("/health").json()["ml_model_loaded"] is True


def test_normal_login_allowed_and_attack_blocked(client):
    assert client.post("/v1/assess", json=HOME).json()["action"] == "allow"       # enroll
    assert client.post("/v1/assess", json=HOME).json()["action"] == "allow"
    attack = dict(HOME, ip="9.9.9.9", device_id="x", country="RU", lat=55.7, lon=37.6,
                  is_proxy=True, failed_attempts_10m=6, ip_reputation=0.9)
    r = client.post("/v1/assess", json=attack).json()
    assert r["action"] in ("step_up", "block") and r["risk_score"] > 0.5


def test_blocklisted_ip_hard_block(client):
    client.post("/v1/assess", json=HOME)
    assert client.post("/v1/assess", json=dict(HOME, ip_reputation=0.99)).json()["action"] == "block"


def test_step_up_feedback_trusts_device(client):
    client.post("/v1/assess", json=HOME)
    new = dict(HOME, device_id="laptop", is_proxy=True, country="DE", lat=52.5, lon=13.4, ip_reputation=0.4)
    r = client.post("/v1/assess", json=new).json()
    assert r["action"] != "allow"
    assert client.post("/v1/feedback", json={"decision_id": r["decision_id"], "outcome": "challenge_passed"}).json()["ok"]


def test_works_without_model(tmp_path):
    c = TestClient(create_app(str(tmp_path / "n.db"), "/nonexistent.joblib"))
    r = c.post("/v1/assess", json=HOME).json()
    assert r["ml_score"] is None and r["action"] == "allow"   # rules-only fail-safe


def test_delete_user_erases_profile(client):
    client.post("/v1/assess", json=HOME)
    assert client.delete("/v1/users/u1").json()["ok"]
    assert client.post("/v1/assess", json=HOME).json()["first_login"] is True   # profile is gone

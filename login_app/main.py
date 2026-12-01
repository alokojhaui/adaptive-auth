"""Adaptive login site: accounts, email verification, password reset, risk-based step-up,
privacy controls (consent, export, erasure, retention)."""
import hmac
import html
import json
import os
import random
import re
import smtplib
import sqlite3
import time
from collections import defaultdict, deque
from email.message import EmailMessage
from ipaddress import ip_address

import httpx
from dotenv import load_dotenv

load_dotenv()

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel

from .db import DB
from .legal import PRIVACY
from .page import PAGE
from .security import DUMMY_HASH, hash_password, sha, token, verify_password

RISK_URL = os.getenv("RISK_URL", "http://127.0.0.1:8000")
ABUSEIPDB_KEY = os.getenv("ABUSEIPDB_KEY")
GEOLITE_DB = os.getenv("GEOLITE_DB", "GeoLite2-City.mmdb")
DEMO = os.getenv("DEMO_MODE", "0") == "1"               # simulator + risk details. OFF in production
COOKIE_SECURE = os.getenv("COOKIE_SECURE", "0") == "1"  # 1 when served over HTTPS
RATE_LIMIT = os.getenv("RATE_LIMIT", "1") == "1"
SMTP_HOST, SMTP_PORT = os.getenv("SMTP_HOST"), int(os.getenv("SMTP_PORT") or 587)
SMTP_USER, SMTP_PASS = os.getenv("SMTP_USER"), os.getenv("SMTP_PASS")
OPERATOR = os.getenv("OPERATOR_NAME") or "The site operator"
CONTACT = os.getenv("CONTACT_EMAIL") or "privacy@example.com"
RETENTION_DAYS = int(os.getenv("RETENTION_DAYS") or 90)
PRIVACY_VERSION = "2026-10"
DEFAULT_GEO = ("IN", 28.61, 77.21)                      # used when the IP can't be located (localhost)
CODE_MINUTES = {"verify": 30, "reset": 15, "login": 5}

db = DB(os.getenv("LOGIN_DB", "data/login.db"))
app = FastAPI(title="Adaptive Login Demo")
_HITS = defaultdict(deque)
_last_purge = 0.0
_model_cache = (0.0, "unknown")


# ---------------- helpers ----------------
def client_ip(request: Request) -> str:
    fwd = request.headers.get("x-forwarded-for")  # only trust behind YOUR proxy/host
    return fwd.split(",")[0].strip() if fwd else (request.client.host if request.client else "0.0.0.0")


def limit(request, name, max_n, window=60):
    if not RATE_LIMIT:
        return
    dq, now = _HITS[(name, client_ip(request))], time.time()
    while dq and now - dq[0] > window:
        dq.popleft()
    if len(dq) >= max_n:
        raise HTTPException(429, "Too many attempts. Please wait a minute and try again.")
    dq.append(now)


def purge_old():
    """Data minimisation: drop old history and expired sessions/codes."""
    global _last_purge
    now = time.time()
    _last_purge = now
    db.x("DELETE FROM history WHERE ts<?", (now - RETENTION_DAYS * 86400,))
    for t, col in (("sessions", "expires"), ("email_codes", "exp"), ("otps", "exp")):
        db.x(f"DELETE FROM {t} WHERE {col}<?", (now,))


purge_old()


def geo_lookup(ip):
    try:
        import geoip2.database
        with geoip2.database.Reader(GEOLITE_DB) as r:
            c = r.city(ip)
            return c.country.iso_code or "ZZ", c.location.latitude or 0.0, c.location.longitude or 0.0
    except Exception:
        return DEFAULT_GEO


def reputation(ip):
    try:
        a = ip_address(ip)
        if not ABUSEIPDB_KEY or a.is_private or a.is_loopback:
            return 0.0, False
        r = httpx.get("https://api.abuseipdb.com/api/v2/check", timeout=2.0,
                      params={"ipAddress": ip, "maxAgeInDays": 90},
                      headers={"Key": ABUSEIPDB_KEY, "Accept": "application/json"})
        d = r.json()["data"]
        return d["abuseConfidenceScore"] / 100.0, bool(d.get("isTor"))
    except Exception:
        return 0.0, False


SCENARIOS = {  # demo-only overrides so you can "attack" yourself from localhost
    "attacker": dict(ip="185.220.101.5", country="RU", lat=55.75, lon=37.62, is_proxy=True, ip_reputation=0.9),
    "new_country": dict(ip="85.214.1.1", country="DE", lat=52.52, lon=13.40, is_proxy=False, ip_reputation=0.1),
}


def call_risk(ev):
    try:
        r = httpx.post(f"{RISK_URL}/v1/assess", json=ev, timeout=3.0)
        r.raise_for_status()
        return r.json()
    except Exception:  # fail-safe: if the risk service is down, challenge instead of silently allowing
        return {"action": "step_up", "decision_id": None, "risk_score": None,
                "reasons": ["risk service unavailable"]}


def send_feedback(decision_id, outcome):
    if decision_id:
        try:
            httpx.post(f"{RISK_URL}/v1/feedback", json={"decision_id": decision_id, "outcome": outcome}, timeout=3.0)
        except Exception:
            pass


def model_data_source():
    global _model_cache
    if time.time() - _model_cache[0] > 60:
        try:
            src = httpx.get(f"{RISK_URL}/health", timeout=2.0).json().get("model_meta", {}).get("data", "unknown")
        except Exception:
            src = "unknown"
        _model_cache = (time.time(), src)
    return _model_cache[1]


SUBJECTS = {"verify": "Verify your email", "reset": "Your password reset code", "login": "Your login verification code"}


def send_code(email, purpose, code):
    body = (f"Your code is {code}. It expires in {CODE_MINUTES[purpose]} minutes.\n"
            "If you didn't request this, you can ignore this email.")
    if purpose == "login":
        body += "\nIf you didn't just try to log in, consider changing your password."
    if not SMTP_HOST:
        print(f"\n===== {purpose.upper()} CODE for {email}: {code}  (SMTP not set, so it is printed here) =====\n", flush=True)
        return True
    try:
        msg = EmailMessage()
        msg["From"], msg["To"], msg["Subject"] = SMTP_USER, email, SUBJECTS[purpose]
        msg.set_content(body)
        with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=10) as s:
            s.starttls()
            s.login(SMTP_USER, SMTP_PASS)
            s.send_message(msg)
        return True
    except Exception as e:
        print("SMTP error:", e, flush=True)
        return False


def new_code():
    return f"{random.SystemRandom().randrange(10 ** 6):06d}"


def issue_code(uid, email, purpose):
    """Create + send a verify/reset code. Re-sends are throttled to once per 30 s."""
    now = time.time()
    r = db.q("SELECT created, exp FROM email_codes WHERE user_id=? AND purpose=?", (uid, purpose), one=True)
    if r and now - r["created"] < 30 and now < r["exp"]:
        return True
    code = new_code()
    db.x("DELETE FROM email_codes WHERE user_id=? AND purpose=?", (uid, purpose))
    db.x("INSERT INTO email_codes(user_id,purpose,code_hash,exp,tries,created) VALUES(?,?,?,?,0,?)",
         (uid, purpose, sha(code), now + CODE_MINUTES[purpose] * 60, now))
    return send_code(email, purpose, code)


def check_code(uid, purpose, code, max_tries=5):
    r = db.q("SELECT * FROM email_codes WHERE user_id=? AND purpose=?", (uid, purpose), one=True)
    if not r or time.time() > r["exp"]:
        return "expired"
    if hmac.compare_digest(sha(code.strip()), r["code_hash"]):
        db.x("DELETE FROM email_codes WHERE id=?", (r["id"],))
        return "ok"
    if r["tries"] + 1 >= max_tries:
        db.x("DELETE FROM email_codes WHERE id=?", (r["id"],))
        return "locked"
    db.x("UPDATE email_codes SET tries=? WHERE id=?", (r["tries"] + 1, r["id"]))
    return "wrong"


CODE_MSG = {"expired": "That code has expired or is invalid. Request a new one.",
            "locked": "Too many wrong codes. Request a new one.", "wrong": "Wrong code. Try again."}


def open_session(user_id, extra=None):
    sid = token()
    db.x("INSERT INTO sessions VALUES(?,?,?)", (sha(sid), user_id, time.time() + 7 * 86400))
    resp = JSONResponse({"status": "ok", **(extra or {})})
    resp.set_cookie("sid", sid, httponly=True, samesite="lax", secure=COOKIE_SECURE, max_age=7 * 86400)
    return resp


def current_user(request):
    sid = request.cookies.get("sid")
    if not sid:
        return None
    return db.q("SELECT u.id, u.email FROM sessions s JOIN users u ON u.id=s.user_id "
                "WHERE s.sid_hash=? AND s.expires>?", (sha(sid), time.time()), one=True)


def log_history(uid, ip, country, device, action, risk, reasons, result):
    return db.x("INSERT INTO history(user_id,ts,ip,country,device,action,risk,reasons,result) VALUES(?,?,?,?,?,?,?,?,?)",
                (uid, time.time(), ip, country, (device or "")[:8], action, risk, json.dumps(reasons or []), result))


def user_by_email(email):
    return db.q("SELECT * FROM users WHERE email=?", (email.strip().lower(),), one=True)


def check_password_rules(pw):
    return None if len(pw) >= 8 else "Password must be at least 8 characters."


# ---------------- request models ----------------
class SignupIn(BaseModel):
    email: str
    password: str
    accepted_privacy: bool = False


class LoginIn(BaseModel):
    email: str
    password: str
    device_id: str
    scenario: str = "real"


class OtpIn(BaseModel):
    challenge_id: str
    code: str


class EmailCodeIn(BaseModel):
    email: str
    code: str


class EmailOnly(BaseModel):
    email: str


class ResetIn(BaseModel):
    email: str
    code: str
    new_password: str


class PasswordIn(BaseModel):
    password: str


# ---------------- pages ----------------
@app.get("/", response_class=HTMLResponse)
def home():
    return PAGE


@app.get("/privacy", response_class=HTMLResponse)
def privacy():
    return (PRIVACY.replace("__VERSION__", PRIVACY_VERSION).replace("__OPERATOR__", html.escape(OPERATOR))
            .replace("__CONTACT__", html.escape(CONTACT)).replace("__RETENTION__", str(RETENTION_DAYS)))


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/api/config")
def config():
    return {"demo": DEMO, "model_data": model_data_source(), "retention_days": RETENTION_DAYS}


# ---------------- sign-up + email verification ----------------
@app.post("/api/signup")
def signup(body: SignupIn, request: Request):
    limit(request, "signup", 5)
    email = body.email.strip().lower()
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        return JSONResponse({"message": "Enter a valid email address."}, 400)
    if (m := check_password_rules(body.password)):
        return JSONResponse({"message": m}, 400)
    if not body.accepted_privacy:
        return JSONResponse({"message": "Please accept the privacy notice to create an account."}, 400)
    try:
        uid = db.x("INSERT INTO users(email,pw_hash,created_at,email_verified,consent_at,consent_version) VALUES(?,?,?,0,?,?)",
                   (email, hash_password(body.password), time.time(), time.time(), PRIVACY_VERSION))
    except sqlite3.IntegrityError:
        return JSONResponse({"message": "That email is already registered. Try logging in."}, 409)
    issue_code(uid, email, "verify")
    return {"status": "verify_required"}


@app.post("/api/verify-email")
def verify_email(body: EmailCodeIn, request: Request):
    limit(request, "verify", 10)
    u = user_by_email(body.email)
    if not u:
        return JSONResponse({"message": CODE_MSG["expired"]}, 400)
    res = check_code(u["id"], "verify", body.code)
    if res != "ok":
        return JSONResponse({"message": CODE_MSG[res]}, 400)
    db.x("UPDATE users SET email_verified=1 WHERE id=?", (u["id"],))
    return {"status": "verified"}


@app.post("/api/resend-code")
def resend_code(body: EmailOnly, request: Request):
    limit(request, "resend", 3)
    u = user_by_email(body.email)
    if u and not u["email_verified"]:
        issue_code(u["id"], u["email"], "verify")
    return {"status": "ok", "message": "If that account needs verification, a new code was sent."}


# ---------------- password reset ----------------
@app.post("/api/forgot")
def forgot(body: EmailOnly, request: Request):
    limit(request, "forgot", 3)
    u = user_by_email(body.email)
    if u:
        issue_code(u["id"], u["email"], "reset")
    # same answer whether or not the account exists (prevents email enumeration)
    return {"status": "ok", "message": "If that email is registered, we've sent a reset code."}


@app.post("/api/reset")
def reset(body: ResetIn, request: Request):
    limit(request, "reset", 5)
    if (m := check_password_rules(body.new_password)):
        return JSONResponse({"message": m}, 400)
    u = user_by_email(body.email)
    if not u:
        return JSONResponse({"message": CODE_MSG["expired"]}, 400)
    res = check_code(u["id"], "reset", body.code)
    if res != "ok":
        return JSONResponse({"message": CODE_MSG[res]}, 400)
    db.x("UPDATE users SET pw_hash=?, email_verified=1 WHERE id=?", (hash_password(body.new_password), u["id"]))
    db.x("DELETE FROM sessions WHERE user_id=?", (u["id"],))     # log out every device
    log_history(u["id"], client_ip(request), "", "", "-", None, [], "password_reset")
    return {"status": "ok", "message": "Password updated. Please log in with your new password."}


# ---------------- login + risk-based step-up ----------------
@app.post("/api/login")
def login(body: LoginIn, request: Request):
    limit(request, "login", 10)
    if time.time() - _last_purge > 6 * 3600:
        purge_old()
    email, now, ip = body.email.strip().lower(), time.time(), client_ip(request)
    u = user_by_email(email)
    ok = verify_password(body.password, u["pw_hash"] if u else DUMMY_HASH) and u is not None
    if not ok:
        if u:
            log_history(u["id"], ip, "", body.device_id, "-", None, [], "bad_password")
        return JSONResponse({"status": "invalid", "message": "Wrong email or password."}, 401)
    if not u["email_verified"]:
        issue_code(u["id"], u["email"], "verify")
        return JSONResponse({"status": "unverified",
                             "message": "Please verify your email first. We've sent you a code."}, 403)

    fails = db.q("SELECT COUNT(*) n FROM history WHERE user_id=? AND result='bad_password' AND ts>?",
                 (u["id"], now - 600), one=True)["n"]
    country, lat, lon = geo_lookup(ip)
    rep, proxy = reputation(ip)
    ev = dict(user_id=f"u{u['id']}", ip=ip, device_id=body.device_id, country=country, lat=lat, lon=lon,
              ip_reputation=rep, is_proxy=proxy, failed_attempts_10m=fails)
    if DEMO and body.scenario in SCENARIOS:
        ev.update(SCENARIOS[body.scenario])
        if body.scenario == "attacker":
            ev["failed_attempts_10m"] = 6

    risk = call_risk(ev)
    debug = {k: risk.get(k) for k in ("action", "risk_score", "ml_score", "rule_score", "reasons")} if DEMO else None
    result = {"allow": "allowed", "step_up": "challenged", "block": "blocked"}[risk["action"]]
    hid = log_history(u["id"], ev["ip"], ev["country"], body.device_id, risk["action"],
                      risk.get("risk_score"), risk.get("reasons"), result)

    if risk["action"] == "allow":
        return open_session(u["id"], {"risk": debug})
    if risk["action"] == "block":
        return JSONResponse({"status": "blocked", "risk": debug,
                             "message": "This login looks risky and was blocked. Try again from a device you normally use, "
                                        f"or contact {CONTACT} for a manual review."}, 403)
    code = new_code()
    cid = risk.get("decision_id") or token()
    db.x("INSERT OR REPLACE INTO otps VALUES(?,?,?,?,0,?)", (cid, u["id"], sha(code), now + 300, hid))
    if not send_code(u["email"], "login", code):
        return JSONResponse({"status": "error", "message": "Couldn't send the verification email. Try again later."}, 503)
    return {"status": "otp_required", "challenge_id": cid, "risk": debug}


@app.post("/api/verify-otp")
def verify_otp(body: OtpIn, request: Request):
    limit(request, "otp", 10)
    ch = db.q("SELECT * FROM otps WHERE challenge_id=?", (body.challenge_id,), one=True)
    if not ch or time.time() > ch["exp"]:
        return JSONResponse({"status": "expired", "message": "Code expired. Please log in again."}, 400)
    if hmac.compare_digest(sha(body.code.strip()), ch["code_hash"]):
        db.x("DELETE FROM otps WHERE challenge_id=?", (body.challenge_id,))
        db.x("UPDATE history SET result='verified' WHERE id=?", (ch["history_id"],))
        send_feedback(body.challenge_id, "challenge_passed")   # trusts device + labels data
        return open_session(ch["user_id"])
    tries = ch["tries"] + 1
    if tries >= 3:
        db.x("DELETE FROM otps WHERE challenge_id=?", (body.challenge_id,))
        db.x("UPDATE history SET result='failed_check' WHERE id=?", (ch["history_id"],))
        send_feedback(body.challenge_id, "challenge_failed")
        return JSONResponse({"status": "blocked", "message": "Too many wrong codes. Please log in again."}, 403)
    db.x("UPDATE otps SET tries=? WHERE challenge_id=?", (tries, body.challenge_id))
    return JSONResponse({"status": "wrong", "message": f"Wrong code ({3 - tries} tries left)."}, 400)


# ---------------- account area ----------------
@app.get("/api/me")
def me(request: Request):
    u = current_user(request)
    return {"email": u["email"]} if u else JSONResponse({"email": None}, 401)


@app.get("/api/activity")
def activity(request: Request):
    u = current_user(request)
    if not u:
        return JSONResponse({"message": "Not logged in"}, 401)
    rows = db.q("SELECT ts,ip,country,device,action,risk,reasons,result FROM history "
                "WHERE user_id=? ORDER BY ts DESC LIMIT 20", (u["id"],))
    return [dict(r, reasons=json.loads(r["reasons"] or "[]")) for r in rows]


@app.get("/api/export")
def export(request: Request):
    u = current_user(request)
    if not u:
        return JSONResponse({"message": "Not logged in"}, 401)
    row = user_by_email(u["email"])
    rows = db.q("SELECT ts,ip,country,device,action,risk,reasons,result FROM history WHERE user_id=? ORDER BY ts", (u["id"],))
    return {"email": row["email"], "created_at": row["created_at"], "privacy_consent_at": row["consent_at"],
            "privacy_version": row["consent_version"], "email_verified": bool(row["email_verified"]),
            "login_history": [dict(r, reasons=json.loads(r["reasons"] or "[]")) for r in rows]}


@app.post("/api/delete-account")
def delete_account(body: PasswordIn, request: Request):
    limit(request, "delete", 5)
    u = current_user(request)
    if not u:
        return JSONResponse({"message": "Not logged in"}, 401)
    row = user_by_email(u["email"])
    if not verify_password(body.password, row["pw_hash"]):
        return JSONResponse({"message": "Wrong password."}, 401)
    uid = u["id"]
    for t in ("sessions", "otps", "email_codes", "history"):
        db.x(f"DELETE FROM {t} WHERE user_id=?", (uid,))
    db.x("DELETE FROM users WHERE id=?", (uid,))
    try:  # also erase the risk profile and decision records
        httpx.delete(f"{RISK_URL}/v1/users/u{uid}", timeout=3.0)
    except Exception:
        pass
    resp = JSONResponse({"status": "deleted"})
    resp.delete_cookie("sid")
    return resp


@app.post("/api/logout")
def logout(request: Request):
    sid = request.cookies.get("sid")
    if sid:
        db.x("DELETE FROM sessions WHERE sid_hash=?", (sha(sid),))
    resp = JSONResponse({"status": "ok"})
    resp.delete_cookie("sid")
    return resp


# --- add-ons: agent triage, admin review page, "this wasn't me" button ---
from . import extras  # noqa: E402
extras.install(app)

"""Add-ons: agent triage queue, admin review page, "This wasn't me" button.

Installed by `extras.install(app)` (one line at the end of login_app/main.py).
It never touches the login decision: it reads history, writes review cases, and sends
human verdicts to the risk service as training labels.
"""
import hmac
import html
import json
import os
import secrets
import sqlite3
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from fastapi import HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response
from pydantic import BaseModel

from . import agent

m = None  # login_app.main, set in install()

SCHEMA = """
CREATE TABLE IF NOT EXISTS review_cases(
  id INTEGER PRIMARY KEY AUTOINCREMENT, history_id INTEGER UNIQUE, user_id INTEGER NOT NULL,
  created REAL NOT NULL, summary TEXT, user_message TEXT, recommendation TEXT, confidence REAL,
  source TEXT, status TEXT NOT NULL DEFAULT 'open', verdict TEXT, decision_id TEXT, resolved REAL);
"""
ADMIN_TOKENS: dict[str, float] = {}


# ---------------- helpers ----------------
def mask_ip(ip):
    p = (ip or "").split(".")
    return ".".join(p[:2] + ["x", "x"]) if len(p) == 4 else "masked"


def find_decision_id(user_id, ts):
    """Look up the risk service's decision for this login (read-only) so we can send it a label."""
    path = os.getenv("AUTH_DB", "data/auth.db")
    if not os.path.exists(path):
        return None
    try:
        con = sqlite3.connect(Path(path).resolve().as_uri() + "?mode=ro", uri=True)
        row = con.execute("SELECT id FROM decisions WHERE user_id=? AND ABS(ts-?)<60 ORDER BY ABS(ts-?) LIMIT 1",
                          (f"u{user_id}", ts, ts)).fetchone()
        con.close()
        return row[0] if row else None
    except Exception:
        return None


def build_context(h):
    return {"result": h["result"], "action": h["action"], "risk_score": h["risk"],
            "reasons": json.loads(h["reasons"] or "[]"), "country": h["country"],
            "ip_masked": mask_ip(h["ip"]), "device": h["device"],
            "hour_utc": datetime.fromtimestamp(h["ts"], timezone.utc).hour}


def make_tools(h):
    uid, hid = h["user_id"], h["id"]

    def get_recent_logins():
        rows = m.db.q("SELECT ts,country,device,result,reasons FROM history WHERE user_id=? AND id<>? "
                      "ORDER BY ts DESC LIMIT 10", (uid, hid))
        return [{"time": datetime.fromtimestamp(r["ts"], timezone.utc).strftime("%Y-%m-%d %H:%M"),
                 "country": r["country"], "device": r["device"], "outcome": r["result"],
                 "reasons": json.loads(r["reasons"] or "[]")} for r in rows]

    def get_profile_summary():
        u = m.db.q("SELECT created_at FROM users WHERE id=?", (uid,), one=True)
        n = m.db.q("SELECT COUNT(*) n FROM history WHERE user_id=?", (uid,), one=True)["n"]
        cs = [r["country"] for r in m.db.q("SELECT DISTINCT country FROM history WHERE user_id=? AND country<>''", (uid,))]
        return {"account_age_days": round((time.time() - u["created_at"]) / 86400, 1) if u else None,
                "total_logins": n, "countries_seen": cs}
    return {"get_recent_logins": get_recent_logins, "get_profile_summary": get_profile_summary}


def llm_allowed():
    if os.getenv("AGENT_ENABLED", "0") != "1" or not agent.llm_configured():
        return False
    cap = int(os.getenv("AGENT_DAILY_CAP") or 100)
    start = time.time() - time.time() % 86400
    used = m.db.q("SELECT COUNT(*) n FROM review_cases WHERE source='llm' AND created>?", (start,), one=True)["n"]
    return used < cap


def process_pending(limit=20):
    """Create + triage cases for flagged logins. Safe to call repeatedly."""
    now = time.time()
    rows = m.db.q("""SELECT h.* FROM history h LEFT JOIN review_cases c ON c.history_id=h.id
                     WHERE c.id IS NULL AND h.ts>? AND (h.result IN ('blocked','failed_check')
                        OR (h.result='challenged' AND h.ts<?)) ORDER BY h.ts LIMIT ?""",
                  (now - 3 * 86400, now - 300, limit))   # unanswered challenges become cases after 5 min
    for h in rows:
        out = agent.triage(build_context(h), make_tools(h), use_llm=llm_allowed())
        try:
            m.db.x("INSERT INTO review_cases(history_id,user_id,created,summary,user_message,recommendation,"
                   "confidence,source,status) VALUES(?,?,?,?,?,?,?,?,'open')",
                   (h["id"], h["user_id"], now, out["summary"], out["user_message"], out["recommendation"],
                    out["confidence"], out["source"]))
        except sqlite3.IntegrityError:
            pass
    # data minimisation: honour retention and account deletion
    m.db.x("DELETE FROM review_cases WHERE created<?", (now - m.RETENTION_DAYS * 86400,))
    m.db.x("DELETE FROM review_cases WHERE user_id NOT IN (SELECT id FROM users)")
    return len(rows)


def worker():
    while True:
        try:
            process_pending()
        except Exception as e:
            print("extras worker error:", e, flush=True)
        time.sleep(15)


def require_admin(request: Request):
    if not os.getenv("ADMIN_PASSWORD"):
        raise HTTPException(503, "Admin page is disabled. Set ADMIN_PASSWORD in .env and restart.")
    exp = ADMIN_TOKENS.get(request.cookies.get("adm", ""))
    if not exp or exp < time.time():
        raise HTTPException(401, "Admin login required")


class AdminLogin(BaseModel):
    password: str


class Verdict(BaseModel):
    case_id: int
    verdict: str


class NotMe(BaseModel):
    ts: float


ADMIN_HTML = r"""<!doctype html><html><head><meta charset="utf-8"><title>Review queue</title>
<style>body{font-family:system-ui,Segoe UI,Arial;margin:24px auto;max-width:900px;padding:0 14px;color:#1d2433}
.c{border:1px solid #d5dbe6;border-radius:10px;padding:14px;margin:12px 0;background:#fff}
button{padding:8px 14px;border:0;border-radius:6px;color:#fff;cursor:pointer;margin-right:6px}
.f{background:#b3261e}.l{background:#2e7d32}.g{background:#1f3a5f}.tag{padding:2px 8px;border-radius:10px;background:#eef;font-size:12px}
input{padding:9px;font-size:15px}small{color:#667}body{background:#f3f5f9}</style></head><body>
<h2>Review queue</h2><div id="login" style="display:none"><input id="pw" type="password" placeholder="Admin password">
<button class="g" onclick="doLogin()">Enter</button><div id="err"></div></div>
<div id="main" style="display:none"><p><small>Your verdicts are sent to the risk service as training labels. The agent only advises.</small></p>
<label><input type="checkbox" id="all" onchange="load()"> show resolved</label><div id="list"></div></div>
<script>
const $=id=>document.getElementById(id);const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
async function api(u,b){const r=await fetch(u,b?{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(b)}:{});let d={};try{d=await r.json()}catch(e){}d._c=r.status;return d;}
async function doLogin(){const d=await api('/api/admin/login',{password:$('pw').value});if(d._c===200)load();else $('err').textContent=d.detail||'Wrong password';}
async function load(){const d=await api('/api/admin/cases?resolved='+($('all').checked?1:0));
 if(d._c!==200){$('login').style.display='block';$('main').style.display='none';if(d._c===503)$('err').textContent=d.detail;return;}
 $('login').style.display='none';$('main').style.display='block';
 $('list').innerHTML=d.cases.length?d.cases.map(c=>'<div class="c"><b>Case #'+c.id+'</b> <span class="tag">'+esc(c.result)+'</span> <span class="tag">agent: '+esc(c.recommendation)+' ('+Math.round((c.confidence||0)*100)+'%, '+esc(c.source)+')</span>'+
 '<p>'+esc(c.summary)+'</p><small>User #'+c.user_id+' | '+esc(c.country)+' | IP '+esc(c.ip)+' | device '+esc(c.device)+' | risk '+esc(c.risk)+' | '+esc(c.when)+'</small><br><small>Signals: '+esc((c.reasons||[]).join(', ')||'none')+'</small>'+
 (c.status==='open'?'<p><button class="f" onclick="v('+c.id+',\'fraud\')">Fraud</button><button class="l" onclick="v('+c.id+',\'legit\')">Legit</button></p>':'<p>Verdict: <b>'+esc(c.verdict)+'</b></p>')+'</div>').join(''):'<p>No cases.</p>';}
async function v(id,verdict){const d=await api('/api/admin/verdict',{case_id:id,verdict});if(d._c!==200)alert(d.detail||'Failed');load();}
load();setInterval(load,20000);
</script></body></html>"""

EXTRAS_JS = r"""(function(){
 var rows=document.getElementById('rows');if(!rows)return;
 async function decorate(){
  var data;try{data=await (await fetch('/api/activity')).json();}catch(e){return;}
  if(!Array.isArray(data))return;
  var head=document.querySelector('#dash thead tr');if(head&&!head.dataset.nm){head.dataset.nm=1;head.appendChild(document.createElement('th'));}
  Array.prototype.forEach.call(rows.querySelectorAll('tr'),function(tr,i){
   var r=data[i];if(tr.dataset.nm)return;tr.dataset.nm=1;var td=document.createElement('td');
   if(r&&r.action!=='-'){var b=document.createElement('button');b.textContent="This wasn't me";b.className='link';
    b.onclick=async function(){if(!confirm("Report this login as not you? We'll log out all devices and you should reset your password."))return;
     var res=await fetch('/api/not-me',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({ts:r.ts})});
     var d={};try{d=await res.json();}catch(e){}alert(d.message||'Reported');location.reload();};td.appendChild(b);}
   tr.appendChild(td);});}
 new MutationObserver(decorate).observe(rows,{childList:true});decorate();})();"""


def install(app):
    global m
    from . import main as main_module
    m = main_module
    with m.db.lock:
        m.db.c.executescript(SCHEMA)
        m.db.c.commit()

    @app.middleware("http")
    async def inject_script(request: Request, call_next):
        resp = await call_next(request)
        if request.url.path == "/" and resp.headers.get("content-type", "").startswith("text/html"):
            body = b"".join([c async for c in resp.body_iterator])
            body = body.replace(b"</body>", b'<script src="/extras.js"></script></body>')
            headers = {k: v for k, v in resp.headers.items() if k.lower() not in ("content-length", "content-type")}
            return Response(body, status_code=resp.status_code, headers=headers, media_type="text/html")
        return resp

    @app.get("/extras.js")
    def extras_js():
        return Response(EXTRAS_JS, media_type="application/javascript")

    @app.get("/admin", response_class=HTMLResponse)
    def admin_page():
        return ADMIN_HTML

    @app.post("/api/admin/login")
    def admin_login(body: AdminLogin, request: Request):
        m.limit(request, "adminlogin", 5)
        pw = os.getenv("ADMIN_PASSWORD")
        if not pw:
            raise HTTPException(503, "Admin page is disabled. Set ADMIN_PASSWORD in .env and restart.")
        if not hmac.compare_digest(body.password.encode(), pw.encode()):
            raise HTTPException(401, "Wrong password")
        tok = secrets.token_urlsafe(32)
        ADMIN_TOKENS[tok] = time.time() + 8 * 3600
        resp = JSONResponse({"status": "ok"})
        resp.set_cookie("adm", tok, httponly=True, samesite="strict", secure=m.COOKIE_SECURE, max_age=8 * 3600)
        return resp

    @app.get("/api/admin/cases")
    def admin_cases(request: Request, resolved: int = 0):
        require_admin(request)
        q = ("SELECT c.*, h.ts, h.ip, h.country, h.device, h.risk, h.reasons, h.result FROM review_cases c "
             "JOIN history h ON h.id=c.history_id " + ("" if resolved else "WHERE c.status='open' ") +
             "ORDER BY c.created DESC LIMIT 100")
        out = []
        for r in m.db.q(q):
            out.append({"id": r["id"], "user_id": r["user_id"], "result": r["result"], "summary": r["summary"],
                        "recommendation": r["recommendation"], "confidence": r["confidence"], "source": r["source"],
                        "status": r["status"], "verdict": r["verdict"], "country": r["country"], "ip": r["ip"],
                        "device": r["device"], "risk": r["risk"], "reasons": json.loads(r["reasons"] or "[]"),
                        "when": datetime.fromtimestamp(r["ts"]).strftime("%Y-%m-%d %H:%M")})
        return {"cases": out}

    @app.post("/api/admin/verdict")
    def admin_verdict(body: Verdict, request: Request):
        require_admin(request)
        if body.verdict not in ("fraud", "legit"):
            raise HTTPException(400, "verdict must be 'fraud' or 'legit'")
        c = m.db.q("SELECT c.id, c.user_id, h.ts FROM review_cases c JOIN history h ON h.id=c.history_id "
                   "WHERE c.id=? AND c.status='open'", (body.case_id,), one=True)
        if not c:
            raise HTTPException(404, "Case not found or already resolved")
        dec = find_decision_id(c["user_id"], c["ts"])
        sent = False
        if dec:
            m.send_feedback(dec, "fraud_confirmed" if body.verdict == "fraud" else "legit_confirmed")
            sent = True
        m.db.x("UPDATE review_cases SET status='resolved', verdict=?, decision_id=?, resolved=? WHERE id=?",
               (body.verdict, dec, time.time(), body.case_id))
        return {"status": "ok", "label_sent": sent}

    @app.post("/api/not-me")
    def not_me(body: NotMe, request: Request):
        m.limit(request, "notme", 5)
        u = m.current_user(request)
        if not u:
            return JSONResponse({"message": "Please log in first."}, 401)
        h = m.db.q("SELECT * FROM history WHERE user_id=? AND ABS(ts-?)<0.001 AND action<>'-'", (u["id"], body.ts), one=True)
        if not h:
            return JSONResponse({"message": "That login can't be reported."}, 400)
        now = time.time()
        dec = find_decision_id(u["id"], h["ts"])
        c = m.db.q("SELECT id FROM review_cases WHERE history_id=?", (h["id"],), one=True)
        if c:
            m.db.x("UPDATE review_cases SET status='resolved', verdict='fraud', decision_id=?, resolved=? WHERE id=?",
                   (dec, now, c["id"]))
        else:
            m.db.x("INSERT INTO review_cases(history_id,user_id,created,summary,user_message,recommendation,confidence,"
                   "source,status,verdict,decision_id,resolved) VALUES(?,?,?,?,?,?,?,?,'resolved','fraud',?,?)",
                   (h["id"], u["id"], now, "Reported by the account owner as not them.", "", "likely_fraud", 1.0,
                    "user", dec, now))
        if dec:
            m.send_feedback(dec, "fraud_confirmed")
        m.db.x("DELETE FROM sessions WHERE user_id=?", (u["id"],))   # assume the account may be compromised
        resp = JSONResponse({"status": "ok", "message": "Thanks. We logged out all devices. Please reset your password "
                                                        "now using 'Forgot password?'."})
        resp.delete_cookie("sid")
        return resp

    if os.getenv("EXTRAS_WORKER", "1") == "1":
        threading.Thread(target=worker, daemon=True).start()

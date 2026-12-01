"""One command to run everything:  python run_all.py   -> http://127.0.0.1:9000"""
import os
import subprocess
import sys
import time

from dotenv import load_dotenv

ROOT = os.path.dirname(os.path.abspath(__file__))
os.chdir(ROOT)
load_dotenv()
os.makedirs("data", exist_ok=True)

if not os.path.exists(os.path.join("models", "risk_model.joblib")):
    print("Training the ML model (first run only)...", flush=True)
    subprocess.check_call([sys.executable, "-m", "scripts.train"])

port = os.getenv("PORT", "9000")
host = os.getenv("HOST", "127.0.0.1")
env = dict(os.environ, RISK_URL="http://127.0.0.1:8000")
env.setdefault("AUTH_DB", os.path.join("data", "auth.db"))
env.setdefault("LOGIN_DB", os.path.join("data", "login.db"))

risk = subprocess.Popen([sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", "8000"], env=env)
time.sleep(2)
login = subprocess.Popen([sys.executable, "-m", "uvicorn", "login_app.main:app", "--host", host, "--port", port], env=env)
print(f"\n>>> Open http://127.0.0.1:{port}   (Ctrl+C to stop)\n", flush=True)
try:
    while risk.poll() is None and login.poll() is None:
        time.sleep(1)
except KeyboardInterrupt:
    pass
finally:
    for p in (risk, login):
        if p.poll() is None:
            p.terminate()

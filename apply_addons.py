"""Run ONCE from the project folder after copying the add-on files:   python apply_addons.py
It adds 2 lines to login_app/main.py and missing keys to your .env. It never overwrites anything."""
import os
import sys

MAIN, EXTRAS = os.path.join("login_app", "main.py"), os.path.join("login_app", "extras.py")
if not os.path.exists(MAIN) or not os.path.exists(EXTRAS):
    sys.exit("Run this from the project folder, after copying login_app/extras.py and login_app/agent.py into it.")

src = open(MAIN, encoding="utf-8").read()
if "extras.install(app)" in src:
    print("main.py: add-ons already installed")
else:
    with open(MAIN, "a", encoding="utf-8") as f:
        f.write("\n\n# --- add-ons: agent triage, admin review page, \"this wasn't me\" button ---\n"
                "from . import extras  # noqa: E402\nextras.install(app)\n")
    print("main.py: added the add-on hook (2 lines at the end)")

KEYS = [("ADMIN_PASSWORD", ""), ("AGENT_ENABLED", "0"), ("GEMINI_API_KEY", ""),
        ("AGENT_MODEL", "gemini-flash-latest"), ("AGENT_DAILY_CAP", "100")]
if os.path.exists(".env"):
    lines = open(".env", encoding="utf-8").read().splitlines()
    fixed = [("AGENT_MODEL=gemini-flash-latest" if ln.strip().lower().startswith("agent_model=claude") else ln) for ln in lines]
    if fixed != lines:
        open(".env", "w", encoding="utf-8").write("\n".join(fixed) + "\n")
        print(".env: replaced the old Claude AGENT_MODEL with gemini-flash-latest")
    have = {ln.split("=")[0].strip() for ln in open(".env", encoding="utf-8") if "=" in ln and not ln.startswith("#")}
    new = [(k, v) for k, v in KEYS if k not in have]
    if new:
        with open(".env", "a", encoding="utf-8") as f:
            f.write("\n# add-ons\n" + "".join(f"{k}={v}\n" for k, v in new))
        print(".env: added", ", ".join(k for k, _ in new))
    else:
        print(".env: nothing to add")
else:
    print(".env not found: copy .env.example to .env, then run this again")
print("Done. Set ADMIN_PASSWORD in .env, then restart:  python run_all.py")

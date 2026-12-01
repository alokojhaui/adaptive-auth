# Adaptive Login: risk-based authentication with ML

Every login gets a live risk score. Safe users pass silently, unusual logins get an email
code, and likely fraud is blocked. Users can see exactly why on their "My security activity" page.

## Run it (any computer with Python 3.10+)
```bash
python -m venv .venv
.venv\Scripts\activate          # Mac/Linux: source .venv/bin/activate
pip install -r requirements.txt
copy .env.example .env          # Mac/Linux: cp .env.example .env   (then edit OPERATOR_NAME / CONTACT_EMAIL)
python run_all.py               # trains the model on first run, then starts everything
```
Open http://127.0.0.1:9000. Without SMTP settings, email codes are printed in the terminal.

## Run with Docker
```bash
docker compose up --build       # then open http://localhost:9000
```

## Features
- Sign-up with **email verification** (6-digit code) before the first login
- **Password reset** by emailed code; a reset logs the user out everywhere
- **Risk-based step-up:** allow / email code / block, with plain-language reasons
- **Privacy built in:** consent checkbox + versioned notice (`/privacy`), "Download my data",
  "Delete my account" (also erases the risk profile), automatic retention purge (`RETENTION_DAYS`)
- Rate limiting, hashed passwords (scrypt), hashed sessions and codes, HTTP-only cookies
- Demo mode (`DEMO_MODE=1`) with an attack simulator; turn it **off** in production

## Architecture
```
Browser -> login_app (port 9000: accounts, sessions, codes, activity page)
              | after the password check
              v
           app (port 8000: features + rules + ML model -> allow / step_up / block)
```
| Path | Purpose |
|---|---|
| `run_all.py` | Starts both services with one command |
| `login_app/` | Sign-up, verification, login, reset, privacy pages and APIs |
| `app/` | Risk service: features, rules, ML model, policy, decision log |
| `scripts/` | `train` (synthetic data), `retrain_from_db` (real outcomes) |
| `tests/` | `python -m pytest -q` (12 tests) |

## Configuration (`.env`)
| Variable | Meaning |
|---|---|
| `DEMO_MODE` | `1` shows simulator + risk numbers. **Use `0` in production.** |
| `COOKIE_SECURE` | `1` when served over HTTPS |
| `OPERATOR_NAME`, `CONTACT_EMAIL` | Printed in the privacy notice: **change before real users** |
| `RETENTION_DAYS` | Auto-delete login history and risk records after N days (default 90) |
| `ABUSEIPDB_KEY`, `GEOLITE_DB` | Real IP reputation and IP-to-location |
| `SMTP_*` | Real email delivery. Without it, codes print in the terminal |

## Honest limitations
- **The ML model is trained on synthetic data.** Any metrics printed by `scripts.train` describe
  simulated data, not real-world fraud detection. The app says so in its footer and privacy notice, and
  switches that wording automatically once you retrain on real outcomes (`scripts.retrain_from_db`).
  Note that retention deletes old risk records, which also limits how much history is available for retraining.
- The privacy notice is a template, **not legal advice**. Have it reviewed for your jurisdiction
  (India DPDP Act, GDPR) before inviting real users.
- Sessions and data are in SQLite; use Postgres/Redis for real scale. The risk service has no
  authentication of its own and must stay on a private network (run_all binds it to 127.0.0.1).
- No bot/CAPTCHA protection, no 2FA enrolment (TOTP/passkeys), no admin review page yet.

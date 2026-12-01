# Add-ons: agent triage, admin review queue, "This wasn't me", real-data training

## Install (5 minutes, nothing existing is overwritten)
1. Unzip this folder **into your project root** (the folder that contains `run_all.py`). Say yes if asked to merge.
   New files: `login_app/agent.py`, `login_app/extras.py`, `scripts/train_common.py`, `scripts/train_real.py`,
   `scripts/train_from_csv.py`, `scripts/make_sample_csv.py`, `apply_addons.py`, `tests/test_addons.py`.
2. In the project terminal (venv active), run once:
   ```
   python apply_addons.py
   ```
   It adds 2 lines at the end of `login_app/main.py` and the new keys to your `.env`.
3. Open `.env` and set an admin password (this is what protects the review page):
   ```
   ADMIN_PASSWORD=choose-a-long-password
   ```
4. Restart: Ctrl+C, then `python run_all.py`.

## What you get
| Feature | Where |
|---|---|
| Review queue for blocked / failed-check / unanswered-challenge logins, each with an advisory summary | http://127.0.0.1:9000/admin |
| Fraud / Legit buttons: your verdict is sent to the risk service as a training label | `/admin` |
| "This wasn't me" button on every row of "My security activity" (logs out all devices, labels it fraud) | user dashboard |
| Real-data training with a time-based split, "only replace if better", and a rollback copy | `scripts/train_real.py` |
| Train from a login dataset in CSV form | `scripts/train_from_csv.py` |

## The agent
- **Advisory only.** It can never allow, block or change a login. It writes a summary and a recommendation
  (`likely_fraud`, `likely_legit`, `escalate`) for a human.
- **Default = free rule-based triage.** No LLM, no cost, no data leaves your machine.
- **Optional LLM triage (Google Gemini):** `pip install google-genai`, then in `.env`:
  ```
  AGENT_ENABLED=1
  GEMINI_API_KEY=your-key-from-aistudio.google.com
  AGENT_MODEL=gemini-flash-latest     # alias for the newest Flash model; pin e.g. gemini-2.5-flash if you prefer
  AGENT_DAILY_CAP=100                 # max LLM cases per day (cost / rate-limit control)
  ```
  Check the current model names at ai.google.dev/gemini-api/docs/models, because they change often.
  The agent uses read-only tools locked to the one user being reviewed, and falls back to the rules if the API fails.
  **Privacy:** Google receives the country, masked IP (first two parts), short device id, risk reasons and that
  user's recent login outcomes. Never email or password data. Read Google's current Gemini API terms: on free/unpaid
  usage, submitted content may be used to improve Google's products, so consider a paid (billing-enabled) key before
  sending real users' login data. Add Google to "Who else receives data" in your privacy notice (`login_app/legal.py`).

## Training the ML model on real data
The app records outcomes automatically: email code passed/failed, your Fraud/Legit verdicts, "This wasn't me".
```
python -m scripts.train_real --archive-only    # copy labelled data into data/training.db (any time, e.g. daily)
python -m scripts.train_real                   # train when enough data exists, replace model only if better
```
Then restart the app. The footer switches to "trained on this service's own login outcomes" automatically.
- Needs >= 500 labelled rows and >= 30 of each class by default; otherwise it tells you to keep collecting.
- Allowed logins with no outcome count as weak "legit" labels (weight 0.3). Undecided blocks are skipped.
- The archive holds only numeric features + label + time (no email, IP or user id), so it survives the
  `RETENTION_DAYS` purge. Mention this longer retention in your privacy notice.
- Roll back: copy `models/risk_model.prev.joblib` over `models/risk_model.joblib`.

### Using a public/other dataset first
```
python -m scripts.make_sample_csv                                  # writes sample_logins.csv (SYNTHETIC, shows the format)
python -m scripts.train_from_csv your_logins.csv --name "your dataset name"
```
Required columns are listed at the top of `scripts/train_from_csv.py`. `--name` is shown in the app footer, so
it always says honestly what the model learned from. Check the dataset's licence and fields first; you will need
to rename its columns (and look up country/lat/lon from IPs with GeoLite2) to match.

## Honest limits
- The Gemini path was tested against the real SDK's types with a mock client, not a live API call. Run a few cases and read the summaries before trusting it.
- Labels are biased: blocked logins never reveal the truth. Review a small random sample of *allowed* logins
  by hand now and then, and give weak labels less weight (already done).
- The admin page is one shared password, fine for a demo. For a real team, add per-person accounts and 2FA.
- A model trained on a few hundred cases is fragile. Compare before replacing (the script does) and watch the
  challenge/block rates after each retrain.

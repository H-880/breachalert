# BreachAlert

Student project: a data breach monitoring service built with FastAPI, SQLite and React.

## Run locally
```
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python -m unittest discover -s tests -v
python -m uvicorn app:app --reload
```
Open http://127.0.0.1:8000. Test addresses ending in `.test` use fictional data; read their links with `python show_mail.py`.

## Live mode
Set `BREACHALERT_LIVE=1` to look up real addresses with XposedOrNot (free tier: low volume).
Verification and alert mail needs either `BREVO_API_KEY` and `MAIL_FROM`, or `SMTP_USER` and `SMTP_PASSWORD` (Gmail app password). Never commit these.

## Deploy on Render
Build: `pip install -r requirements.txt`
Start: `uvicorn app:app --host 0.0.0.0 --port $PORT`

On the free plan the database is erased on each restart, and SMTP is blocked, so use Brevo.

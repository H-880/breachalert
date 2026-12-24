"""Live mode: real breach lookups (XposedOrNot) and real email (Gmail).

Off unless BREACHALERT_LIVE=1. Made-up *.test addresses always stay local.
"""
import json
import logging
import os
import smtplib
import time
import urllib.error
import urllib.parse
import urllib.request
from email.message import EmailMessage

API = "https://api.xposedornot.com/v1/breach-analytics?email="
log = logging.getLogger("breachalert")
_sent = {}  # address -> times of recent mails
DAILY_LIMIT = 50  # all addresses together, so a public site cannot be used to spam

def enabled():
    return os.environ.get("BREACHALERT_LIVE") == "1"

def is_real(email):
    return enabled() and not email.lower().endswith(".test")

def parse(data):
    """Turn the provider's JSON into our record. An unknown shape is a failure, never 'clean'."""
    if data.get("Error") == "Not found":
        return {"http_status": 404, "breaches": []}
    if "ExposedBreaches" not in data:
        return {"http_status": 503}
    details = (data["ExposedBreaches"] or {}).get("breaches_details") or []
    return {"http_status": 200, "breaches": [{
        "Name": item.get("breach"),
        "BreachDate": str(item.get("xposed_date") or "") or None,
        "AddedDate": item.get("added"),
        "DataClasses": [c.strip() for c in (item.get("xposed_data") or "").split(";") if c.strip()],
    } for item in details]}

def lookup(email):
    request = urllib.request.Request(API + urllib.parse.quote(email), headers={"User-Agent": "BreachAlert-student"})
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            return parse(json.load(response))
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return {"http_status": 404, "breaches": []}
        if error.code == 429:
            wait = error.headers.get("Retry-After", "")
            return {"http_status": 429, "retry_after_seconds": int(wait) if wait.isdigit() else 3600}
        log.warning("provider error %s", error.code)
    except (OSError, ValueError) as error:
        log.warning("provider unreachable: %s", type(error).__name__)
    return {"http_status": 503}

class Provider:
    def __init__(self, mock):
        self.mock = mock

    def lookup(self, email):
        return lookup(email) if is_real(email) else self.mock.lookup(email)

def send_mail(to, subject, text):
    """Send through Brevo (HTTPS) if BREVO_API_KEY is set, else Gmail. Limited per address and per day."""
    if sum(time.time() - t < 86400 for times in _sent.values() for t in times) >= DAILY_LIMIT:
        log.warning("daily mail limit reached")
        return False
    recent = [t for t in _sent.get(to, []) if time.time() - t < 86400]
    if sum(time.time() - t < 3600 for t in recent) >= 5:
        log.warning("mail limit reached for one address")
        return False
    key = os.environ.get("BREVO_API_KEY")
    sent = _brevo(key, to, subject, text) if key else _gmail(to, subject, text)
    if sent:
        _sent[to] = recent + [time.time()]
    return sent

def _brevo(key, to, subject, text):
    body = {"sender": {"name": "BreachAlert", "email": os.environ.get("MAIL_FROM", "")},
            "to": [{"email": to}], "subject": subject, "textContent": text}
    request = urllib.request.Request("https://api.brevo.com/v3/smtp/email", data=json.dumps(body).encode(),
                                     headers={"api-key": key, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=20):
            return True
    except urllib.error.HTTPError as error:
        log.warning("mail failed: Brevo returned %s", error.code)
    except OSError as error:
        log.warning("mail failed: %s", type(error).__name__)
    return False

def _gmail(to, subject, text):
    user, password = os.environ.get("SMTP_USER"), os.environ.get("SMTP_PASSWORD")
    if not user or not password:
        log.warning("mail not sent: set BREVO_API_KEY, or SMTP_USER and SMTP_PASSWORD")
        return False
    message = EmailMessage()
    message["From"], message["To"], message["Subject"] = user, to, subject
    message.set_content(text)
    try:
        with smtplib.SMTP_SSL("smtp.gmail.com", 465, timeout=20) as server:
            server.login(user, password.replace(" ", ""))
            server.send_message(message)
    except (OSError, smtplib.SMTPException) as error:
        log.warning("mail failed: %s", type(error).__name__)
        return False
    return True

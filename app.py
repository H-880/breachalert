import os
import secrets
from contextlib import asynccontextmanager
from html import escape
from pathlib import Path
from typing import List, Optional

from fastapi import Cookie, Depends, FastAPI, HTTPException, Response
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

import httpx
from starter import auth, db, hibp, live, plans, scanner as scans, verify
from starter.core import BreachMonitorEngine, load_fixture

DB_PATH = Path(os.environ.get("BREACHALERT_DB") or Path(__file__).parent / "breachalert.db")
BASE_URL = (os.environ.get("BREACHALERT_URL") or os.environ.get("RENDER_EXTERNAL_URL")
            or "http://127.0.0.1:8000")
engine = BreachMonitorEngine()
seed = load_fixture('fixtures/watched_emails.json') or []
db.load(DB_PATH, engine, seed)
provider = scans.MockProvider(seed, load_fixture('fixtures/provider_responses.json') or [])
scanner = scans.Scanner(engine, DB_PATH, live.Provider(provider))

@asynccontextmanager
async def lifespan(app):
    scanner.start()  # queue worker and nightly job
    yield
    scanner.stop.set()

app = FastAPI(title="BreachAlert API", version="1.0.0", lifespan=lifespan)

class Login(BaseModel):
    username: str
    password: str

class SignUp(BaseModel):
    username: str = Field(pattern=r"^[a-z0-9_]{3,20}$")
    password: str = Field(min_length=8, max_length=128)

class NewWatch(BaseModel):
    email: str = Field(max_length=254, pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

class ScanRequest(BaseModel):
    email_id: str
    http_status: int = 200
    breaches: Optional[List[dict]] = []
    retry_after_seconds: int = Field(60, ge=0, le=86400)

def current_user(session: str = Cookie("")):
    user_id = auth.user_for(session)
    if not user_id:
        raise HTTPException(status_code=401, detail="Please log in")
    return user_id

def own_watch(watch_id, user_id):
    watch = engine.get_watch(watch_id)
    if not watch or watch["user_id"] != user_id:
        raise HTTPException(status_code=404, detail="Watch not found")
    return watch

@app.get("/", response_class=HTMLResponse)
def read_root():
    return (Path(__file__).parent / "templates" / "index.html").read_text(encoding="utf-8")

@app.post("/api/login")
def log_in(body: Login, response: Response):
    token = auth.login(DB_PATH, body.username, body.password)
    if not token:
        raise HTTPException(status_code=401, detail="Login failed")
    response.set_cookie("session", token, httponly=True, samesite="strict",
                        secure=BASE_URL.startswith("https://"), max_age=auth.SESSION_SECONDS)
    return {"user_id": body.username}

@app.post("/api/signup")
def sign_up(body: SignUp):
    # A name that already owns watches (such as the demo user u1) cannot be claimed here
    taken = any(w["user_id"] == body.username for w in engine.watched_emails)
    if taken or not auth.create_user(DB_PATH, body.username, body.password):
        raise HTTPException(status_code=400, detail="Username is taken")
    return {"user_id": body.username}

@app.post("/api/logout")
def log_out(response: Response, session: str = Cookie("")):
    auth.logout(session)
    response.delete_cookie("session")
    return {"status": "logged_out"}

@app.get("/api/me")
def me(user_id: str = Depends(current_user)):
    return {"user_id": user_id, "live": live.enabled()}

@app.get("/api/watches")
def get_watches(user_id: str = Depends(current_user)):
    return [w for w in engine.watched_emails if w["user_id"] == user_id]

@app.post("/api/watches")
def add_watch(body: NewWatch, user_id: str = Depends(current_user)):
    email = body.email.lower()
    if any(w["email"] == email for w in get_watches(user_id)):
        raise HTTPException(status_code=400, detail="You already watch this address")
    info = plans.get(DB_PATH, user_id)
    if len(get_watches(user_id)) >= info["limit"]:
        raise HTTPException(status_code=400, detail=f"Your {info['plan']} plan allows {info['limit']} email(s)")
    # The server picks the ID and owner. It stays unverified until the link is used.
    watch = {"id": secrets.token_urlsafe(12), "user_id": user_id, "email": email, "verified": False}
    engine.watched_emails.append(watch)
    db.save(DB_PATH, engine)
    verify.send_link(DB_PATH, watch["id"], email, BASE_URL)
    return watch

@app.post("/api/watches/{watch_id}/resend")
def resend_link(watch_id: str, user_id: str = Depends(current_user)):
    watch = own_watch(watch_id, user_id)
    if watch["verified"]:
        raise HTTPException(status_code=400, detail="Already verified")
    return {"status": verify.send_link(DB_PATH, watch_id, watch["email"], BASE_URL)}

BAD_LINK = HTMLResponse("<p>This link is invalid, used or expired.</p>", status_code=400)

@app.get("/verify", response_class=HTMLResponse)
def confirm_page(token: str):
    # Only shows a button: mail scanners that open links must not verify anything
    watch = engine.get_watch(verify.find(DB_PATH, token))
    if not watch:
        return BAD_LINK
    return (f"<h2>Confirm your subscription</h2><p>Account <b>{escape(watch['user_id'])}</b> wants to "
            f"monitor <b>{escape(watch['email'])}</b>. If you did not ask for this, close this page.</p>"
            f"<form method='post' action='/verify?token={escape(token)}'><button>Confirm</button></form>")

@app.post("/verify", response_class=HTMLResponse)
def confirm(token: str):
    watch = engine.get_watch(verify.consume(DB_PATH, token))
    if not watch:
        return BAD_LINK
    watch["verified"] = True
    db.save(DB_PATH, engine)
    scanner.enqueue(watch["id"])  # first scan right after verification
    return "<p>Verified. <a href='/'>Return to BreachAlert</a></p>"

@app.delete("/api/watches/{watch_id}")
def delete_watch(watch_id: str, user_id: str = Depends(current_user)):
    own_watch(watch_id, user_id)
    engine.watched_emails = [w for w in engine.watched_emails if w["id"] != watch_id]
    engine.exposures = [e for e in engine.exposures if e["watch_id"] != watch_id]
    engine.notifications = [n for n in engine.notifications if n[0] != watch_id]
    db.save(DB_PATH, engine)
    verify.forget(DB_PATH, watch_id)
    scans.forget(DB_PATH, watch_id)
    return {"status": "deleted", "watch_id": watch_id}

@app.post("/api/scan")
def trigger_scan(scan: ScanRequest, user_id: str = Depends(current_user)):
    own_watch(scan.email_id, user_id)
    if live.enabled():
        raise HTTPException(status_code=403, detail="The simulator is off in live mode. Use Check now.")
    record = scan.model_dump()
    record["breaches"] = record["breaches"] or []
    result = engine.scan(scan.email_id, lambda: record)
    db.save(DB_PATH, engine)
    return result

@app.post("/api/watches/{watch_id}/check")
def check_now(watch_id: str, user_id: str = Depends(current_user)):
    if not own_watch(watch_id, user_id)["verified"]:
        raise HTTPException(status_code=400, detail="Verify this address first")
    scanner.enqueue(watch_id)
    return {"status": "queued"}

@app.get("/api/watches/{watch_id}/check")
def check_status(watch_id: str, user_id: str = Depends(current_user)):
    own_watch(watch_id, user_id)
    return {"status": scanner.last.get(watch_id, "pending")}

class Phone(BaseModel):
    phone: str = Field(pattern=r"^\+[1-9]\d{7,14}$")

class Code(BaseModel):
    code: str = Field(pattern=r"^\d{6}$")

@app.get("/api/plan")
def my_plan(user_id: str = Depends(current_user)):
    return plans.get(DB_PATH, user_id)

@app.post("/api/upgrade")
def upgrade(user_id: str = Depends(current_user)):
    try:
        return {"url": plans.upgrade(DB_PATH, user_id, BASE_URL)}
    except (ValueError, httpx.HTTPError):
        raise HTTPException(status_code=502, detail="Payment is not set up or Stripe is unavailable")

@app.post("/api/upgrade/confirm")
def confirm_upgrade(session_id: str, user_id: str = Depends(current_user)):
    try:
        paid = plans.confirm(DB_PATH, user_id, session_id)
    except (ValueError, httpx.HTTPError):
        paid = False
    if not paid:
        raise HTTPException(status_code=400, detail="Payment not confirmed")
    return plans.get(DB_PATH, user_id)

@app.post("/api/phone")
def add_phone(body: Phone, user_id: str = Depends(current_user)):
    if not plans.send_code(DB_PATH, user_id, body.phone):
        raise HTTPException(status_code=400, detail="Could not send a code (Family plan only, one per minute)")
    return {"status": "sent"}

@app.post("/api/phone/confirm")
def confirm_phone(body: Code, user_id: str = Depends(current_user)):
    if not plans.check_code(DB_PATH, user_id, body.code):
        raise HTTPException(status_code=400, detail="Wrong or expired code")
    return plans.get(DB_PATH, user_id)

@app.get("/api/breaches")
def known_breaches(q: str = "", user_id: str = Depends(current_user)):
    try:
        found = hibp.breaches()
    except (OSError, ValueError):
        raise HTTPException(status_code=502, detail="Breach list unavailable. Try again later.")
    return [b for b in found if q.lower() in (b["Title"] or "").lower()][:10]

@app.get("/api/exposures")
def get_exposures(user_id: str = Depends(current_user)):
    ids = {w["id"] for w in get_watches(user_id)}
    return [e for e in engine.exposures if e["watch_id"] in ids]

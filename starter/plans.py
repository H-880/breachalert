"""Free/Family plans, Stripe test checkout and SMS alerts."""
import hashlib, logging, os, re, secrets, sqlite3, time
from contextlib import closing
import httpx

LIMITS = {"free": 1, "family": 5}
log = logging.getLogger("breachalert")
_codes = {}  # user -> (phone, code hash, expiry, tries, sent at)

def _db(path):
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE IF NOT EXISTS plans (user_id TEXT PRIMARY KEY, plan TEXT, phone TEXT)")
    return con

def get(path, user):
    with closing(_db(path)) as con:
        row = con.execute("SELECT plan, phone FROM plans WHERE user_id=?", (user,)).fetchone()
    plan, phone = row or ("family" if user == "u1" else "free", None)  # u1 is the demo user
    return {"plan": plan, "limit": LIMITS[plan], "phone": phone}

def _save(path, user, **change):
    new = {**get(path, user), **change}
    with closing(_db(path)) as con, con:
        con.execute("INSERT OR REPLACE INTO plans VALUES (?,?,?)", (user, new["plan"], new["phone"]))

def _stripe(method, url, **kw):
    key = os.environ.get("STRIPE_SECRET_KEY", "")
    if not key.startswith("sk_test_"):
        raise ValueError("Set a Stripe TEST key (sk_test_...)")
    r = httpx.request(method, "https://api.stripe.com/v1/" + url, auth=(key, ""), timeout=10, **kw)
    r.raise_for_status()
    return r.json()

def upgrade(path, user, base):
    """Return a Stripe checkout URL, or upgrade at once in the clearly marked demo mode."""
    if os.environ.get("BILLING_DEMO") == "1":
        _save(path, user, plan="family")
        return None
    return _stripe("POST", "checkout/sessions", data={
        "mode": "subscription", "client_reference_id": user,
        "success_url": base + "/?session_id={CHECKOUT_SESSION_ID}", "cancel_url": base,
        "line_items[0][quantity]": 1, "line_items[0][price_data][currency]": "usd",
        "line_items[0][price_data][unit_amount]": 500,
        "line_items[0][price_data][recurring][interval]": "month",
        "line_items[0][price_data][product_data][name]": "BreachAlert Family"})["url"]

def confirm(path, user, session_id):
    """Ask Stripe itself whether this user paid; never trust the browser."""
    if not re.fullmatch(r"cs_test_\w+", session_id):
        return False
    s = _stripe("GET", "checkout/sessions/" + session_id)
    paid = s.get("payment_status") == "paid" and s.get("client_reference_id") == user
    if paid:
        _save(path, user, plan="family")
    return paid

def send_sms(phone, text):
    sid, token, sender = (os.environ.get(k) for k in ("TWILIO_SID", "TWILIO_TOKEN", "TWILIO_FROM"))
    if os.environ.get("SMS_DEMO") == "1":
        log.warning("DEMO SMS to ***%s: %s", phone[-3:], text)
        return True
    if not (sid and token and sender):
        return False
    try:
        r = httpx.post(f"https://api.twilio.com/2010-04-01/Accounts/{sid}/Messages.json",
                       auth=(sid, token), data={"To": phone, "From": sender, "Body": text}, timeout=10)
        r.raise_for_status()
        return True
    except httpx.HTTPError as error:
        log.warning("sms failed: %s", type(error).__name__)
        return False

def _hash(code):
    return hashlib.sha256(code.encode()).hexdigest()

def send_code(path, user, phone):
    """Verify the number first, so alerts can't be aimed at a stranger."""
    if get(path, user)["plan"] != "family" or time.time() - _codes.get(user, (0,) * 5)[4] < 60:
        return False
    code = f"{secrets.randbelow(10**6):06d}"
    _codes[user] = (phone, _hash(code), time.time() + 600, 0, time.time())
    return send_sms(phone, f"BreachAlert code: {code}")

def check_code(path, user, code):
    phone, digest, expiry, tries, sent = _codes.get(user, ("", "", 0, 0, 0))
    if time.time() > expiry or tries >= 5:
        return False
    _codes[user] = (phone, digest, expiry, tries + 1, sent)
    if not secrets.compare_digest(digest, _hash(code)):
        return False
    _save(path, user, phone=phone)
    del _codes[user]
    return True

def alert(path, user, count):
    info = get(path, user)
    if info["plan"] == "family" and info["phone"]:
        send_sms(info["phone"], f"BreachAlert: {count} new breach(es). Log in to see them.")

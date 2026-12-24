"""Core monitoring engine for BreachAlert."""
import json
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

def load_fixture(relative_path):
    """Load JSON or text fixture safely."""
    path = (ROOT / relative_path).resolve()
    if not path.is_relative_to(ROOT):
        raise ValueError("Path outside project")
    if not path.exists():
        return None
    text = path.read_text(encoding="utf-8")
    return json.loads(text) if path.suffix == ".json" else text

class BreachMonitorEngine:
    def __init__(self, watched_emails=None, exposures=None, notifications=None):
        self.watched_emails = watched_emails or []
        self.exposures = exposures or []  # list of {watch_id, breach_name, first_seen_at}
        self.notifications = notifications or []  # list of alert idempotency keys (watch_id, breach_name)
        self.rate_limit_until = {} # email_id -> timestamp until which rate-limited

    def get_watch(self, email_id):
        for w in self.watched_emails:
            if w["id"] == email_id:
                return w
        return None

    def scan(self, email_id, fetch, max_retries=3, sleep=time.sleep):
        """Call fetch() and retry server errors at most max_retries times (waits 1, 2, 4 s)."""
        for attempt in range(max_retries + 1):
            result = self.process_provider_response({**fetch(), "email_id": email_id})
            if result["status"] != "failed" or attempt == max_retries:
                return {**result, "attempts": attempt + 1}
            sleep(2 ** attempt)

    def process_provider_response(self, response_record, current_time=None):
        """
        Process a provider response record following CONTRACT.md and ACCEPTANCE.md:
        - Unverified address not scanned.
        - duplicate provider match sends one alert (idempotency key: watch_id, breach_name).
        - 429 honors supplied retry delay.
        - 503 retries boundedly.
        - 404 interpreted only under adapter contract (no exposure added/cleared incorrectly).
        - failed scans never clear existing exposure state.
        """
        if current_time is None:
            current_time = datetime.now(timezone.utc).isoformat()

        email_id = response_record.get("email_id")
        watch = self.get_watch(email_id)

        # Acceptance: Unverified address not scanned
        if not watch or not watch.get("verified", False):
            return {
                "status": "skipped",
                "reason": "Unverified or non-existent watch address"
            }

        http_status = response_record.get("http_status", 200)
        now = datetime.fromisoformat(current_time.replace("Z", "+00:00"))

        # Provider limits apply to the whole service, so any active delay blocks all scans
        wait = max(((t - now).total_seconds() for t in self.rate_limit_until.values()), default=0)
        if wait > 0:
            return {"status": "rate_limited", "retry_after_seconds": int(wait + 0.999)}

        # Acceptance: 429 honors supplied retry delay
        if http_status == 429:
            retry_after = response_record.get("retry_after_seconds", 60)
            self.rate_limit_until[email_id] = now + timedelta(seconds=retry_after)
            return {
                "status": "rate_limited",
                "retry_after_seconds": retry_after
            }

        # Acceptance: 503 retries boundedly / failed scans
        if http_status >= 500:
            # Failed scan: never clear existing exposure state
            return {
                "status": "failed",
                "http_status": http_status,
                "message": "Service unavailable, retry boundedly. Existing exposure state preserved."
            }

        # Acceptance: 404 interpreted under adapter contract
        if http_status == 404:
            # 404 means no breaches found for this email, but does not clear past exposures unless specified.
            return {
                "status": "ok",
                "breaches_found": 0
            }

        if http_status == 200:
            breaches = response_record.get("breaches", [])
            # Reject the whole response before saving anything if a breach has no name
            for breach in breaches:
                name = breach.get("Name")
                if not isinstance(name, str) or not name.strip():
                    return {"status": "invalid", "reason": "Breach without a name"}

            new_exposures_added = []
            alerts_sent = []

            for breach in breaches:
                breach_name = breach.get("Name")
                alert_key = (email_id, breach_name)

                # Check if exposure already recorded
                existing_exposure = any(
                    e["watch_id"] == email_id and e["breach_name"] == breach_name
                    for e in self.exposures
                )

                if not existing_exposure:
                    self.exposures.append({
                        "watch_id": email_id,
                        "breach_name": breach_name,
                        "first_seen_at": current_time,
                        "data_classes": breach.get("DataClasses", []),
                        "breach_date": breach.get("BreachDate"),
                        "added_date": breach.get("AddedDate")
                    })
                    new_exposures_added.append(breach_name)

                # Acceptance: duplicate provider match sends one alert (idempotency key: watch_id, breach_name)
                if alert_key not in self.notifications:
                    self.notifications.append(alert_key)
                    alerts_sent.append(breach_name)

            return {
                "status": "success",
                "new_exposures": new_exposures_added,
                "alerts_sent": alerts_sent
            }

        return {"status": "unknown", "http_status": http_status}

def process_record(record):
    """Legacy helper function matching starter contract."""
    engine = BreachMonitorEngine()
    return engine.process_provider_response(record)

"""Public breach list from Have I Been Pwned. No API key; data is CC BY 4.0."""
import json
import time
import urllib.request

URL = "https://haveibeenpwned.com/api/v3/breaches"
FIELDS = ("Name", "Title", "BreachDate", "AddedDate", "PwnCount", "DataClasses")
_cache = {"expires": 0, "breaches": []}

def tidy(data):
    """Newest first, without breaches that HIBP marks as sensitive."""
    public = [{f: b.get(f) for f in FIELDS} for b in data if not b.get("IsSensitive")]
    return sorted(public, key=lambda b: b["AddedDate"] or "", reverse=True)

def breaches():
    if time.time() >= _cache["expires"]:
        request = urllib.request.Request(URL, headers={"User-Agent": "BreachAlert-student"})
        with urllib.request.urlopen(request, timeout=20) as response:
            _cache.update(breaches=tidy(json.load(response)), expires=time.time() + 24 * 3600)
    return _cache["breaches"]

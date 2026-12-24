# BreachAlert threat model

## Assets
Email addresses, breach exposures, password hashes, session tokens and verification links.

## Trust boundaries
Browser to FastAPI server; server to SQLite file; server to breach provider (fictional fixtures, or XposedOrNot in live mode) and mail service.

## Threats and controls
| Threat | Control | Remaining risk |
|---|---|---|
| Monitoring someone else's email | One-time link, 24-hour expiry, confirm button; unverified watches are not scanned | Test addresses use a local mailbox; only live mode proves ownership of a real inbox |
| Reading or changing another user's data | Server session and ownership check; random watch IDs | No security audit done |
| Password guessing | PBKDF2 with salt; 5 failures lock the name for 5 minutes | Others can lock a user's name; no sign-up limit |
| Session theft | HttpOnly, SameSite=Strict cookie, 1-hour expiry | No HTTPS, so no Secure flag |
| Provider limits and outages | 429 delay honored; 3 retries on 5xx; history kept | The delay is lost on restart |
| Misuse of the scan simulator | Login and ownership required | A user can add fake breaches to their own watch, or block all scans for up to 24 hours. Remove before real use |
| Theft of the database file | Passwords and verification tokens are checked against hashes | Emails, exposures and unused mailbox links are plain text |

## Retention and deletion
Deleting a watch removes its watch, exposure, alert, cache, verification and mailbox rows. The user account stays. Expired cache rows are not purged automatically.

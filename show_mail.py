"""Local test mailbox. A real app would email these links instead."""
from pathlib import Path
from starter import verify

messages = verify.mailbox(Path(__file__).parent / "breachalert.db")
for email, link in messages:
    print(f"To: {email}\nConfirm your subscription: {link}\n")
if not messages:
    print("No messages.")

from contextlib import closing
import sqlite3

with closing(sqlite3.connect(Path(__file__).parent / "breachalert.db")) as con:
    for email, breach in con.execute(
            "SELECT w.email, o.breach_name FROM outbox o JOIN watches w ON w.id = o.watch_id"):
        print(f"To: {email}\nBreach alert: your address appears in {breach}\n")

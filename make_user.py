"""Create a user or reset a password: python make_user.py u1"""
import sys
from getpass import getpass
from pathlib import Path
from starter import auth

if len(sys.argv) != 2:
    sys.exit("Usage: python make_user.py USERNAME")
password = getpass("New password (it stays hidden while you type): ")
if len(password) < 8:
    sys.exit("Use at least 8 characters.")
auth.set_password(Path(__file__).parent / "breachalert.db", sys.argv[1], password)
print("Saved user", sys.argv[1])

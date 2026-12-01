"""Check your email settings step by step.

Run from the project folder:   python -m scripts.check_email you@example.com
(the address is optional: the test mail goes to SMTP_USER if you leave it out)
"""
import os
import smtplib
import socket
import sys
from email.message import EmailMessage

from dotenv import load_dotenv

load_dotenv(override=True)  # .env wins over any old $env: values in this terminal

host, user = os.getenv("SMTP_HOST"), os.getenv("SMTP_USER")
port = int(os.getenv("SMTP_PORT") or 587)
pw = (os.getenv("SMTP_PASS") or "").replace(" ", "")

print(f"SMTP_HOST = {host!r}")
print(f"SMTP_PORT = {port}")
print(f"SMTP_USER = {user!r}")
print(f"SMTP_PASS = {'set, ' + str(len(pw)) + ' characters (Gmail app passwords have 16)' if pw else 'MISSING'}")
print("Leftover terminal variables:", [k for k in os.environ if k.startswith("SMTP_") and os.environ[k] != os.getenv(k)] or "none")

if not host or "@" in host:
    sys.exit("\nPROBLEM: SMTP_HOST must be a server name like smtp.gmail.com, not an email address.")
if not user or not pw:
    sys.exit("\nPROBLEM: SMTP_USER or SMTP_PASS is empty in .env")

try:
    print("\n1) DNS lookup OK:", socket.gethostbyname(host))
except Exception as e:
    sys.exit(f"\nPROBLEM: your computer cannot look up '{host}' ({e}).\n"
             "Check your internet, turn off VPN/proxy, try another network or a phone hotspot.")

try:
    with smtplib.SMTP(host, port, timeout=15) as s:
        s.starttls()
        print("2) Connected and encrypted OK")
        s.login(user, pw)
        print("3) Login OK")
        msg = EmailMessage()
        msg["From"], msg["To"], msg["Subject"] = user, (sys.argv[1] if len(sys.argv) > 1 else user), "Adaptive login test"
        msg.set_content("If you can read this, your email settings work.")
        s.send_message(msg)
        print("4) Test email sent. Check the inbox (and Spam).")
except smtplib.SMTPAuthenticationError:
    sys.exit("\nPROBLEM: Gmail rejected the login. Use a NEW App Password (not your normal password), "
             "and make sure 2-Step Verification is on.")
except Exception as e:
    sys.exit(f"\nPROBLEM: {type(e).__name__}: {e}\nIf this is a timeout, a firewall or antivirus may be blocking port 587.")

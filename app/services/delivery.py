"""Optional outbound delivery. Do not log requests, bodies or provider responses."""
import base64
import re
import smtplib
import ssl
from email.message import EmailMessage
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, Request, build_opener

from flask import current_app


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def deliver(method, destination, code):
    cfg = current_app.config
    text = f"Secure Cloud Storage verification code: {code}. Valid for up to five minutes. Never share this code."
    if method == "email":
        message = EmailMessage()
        message["From"] = cfg["SMTP_FROM"]
        message["To"] = destination
        message["Subject"] = "Secure Cloud Storage verification"
        message.set_content(text)
        with smtplib.SMTP(cfg["SMTP_HOST"], cfg["SMTP_PORT"], timeout=10) as smtp:
            smtp.starttls(context=ssl.create_default_context())
            smtp.login(cfg["SMTP_USERNAME"], cfg["SMTP_PASSWORD"])
            smtp.send_message(message)
        return

    sid = cfg["TWILIO_ACCOUNT_SID"]
    if method != "sms" or not re.fullmatch(r"AC[0-9a-fA-F]{32}", sid):
        raise ValueError("Invalid SMS configuration")
    auth = base64.b64encode(f"{sid}:{cfg['TWILIO_AUTH_TOKEN']}".encode()).decode()
    body = urlencode({"From": cfg["TWILIO_FROM"], "To": destination, "Body": text}).encode()
    req = Request(f"https://api.twilio.com/2010-04-01/Accounts/{sid}/Messages.json",
                  data=body, headers={"Authorization": "Basic " + auth})
    with build_opener(NoRedirect()).open(req, timeout=10) as response:
        if response.status != 201:
            raise OSError("Message delivery failed")

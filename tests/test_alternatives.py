import re
from unittest.mock import Mock, MagicMock

import pyotp
import pytest

from app.extensions import db
from app.models import MfaOptions, User
from app.services.delivery import deliver


@pytest.fixture
def provider(app, monkeypatch):
    app.config.update(SMTP_HOST="smtp.example.org", SMTP_USERNAME="user",
                      SMTP_PASSWORD="test", SMTP_FROM="sender@example.org",
                      TWILIO_ACCOUNT_SID="AC" + "a" * 32, TWILIO_AUTH_TOKEN="test",
                      TWILIO_FROM="+12025550100")
    outbox = Mock()
    monkeypatch.setattr("app.services.factors.deliver", outbox)
    return outbox


@pytest.mark.parametrize("method", ["email", "sms"])
def test_enrollment_and_repeat_login(app, client, account, clock, post, provider, method):
    post("/login", **account)
    assert post("/mfa", start_method=method, phone="+12025550111").location == "/mfa"
    channel, destination, value = provider.call_args.args
    assert channel == method
    assert destination == ("alice@example.org" if channel == "email" else "+12025550111")
    assert client.get("/dashboard").location == "/login"
    assert b"Save your recovery codes" in post("/mfa", delivery_code=value).data
    assert client.get("/dashboard").status_code == 200
    with app.app_context():
        assert db.session.get(MfaOptions, 1).code_digest is None
        assert db.session.get(User, 1).totp_encrypted is None
    post("/logout")
    clock(61)
    post("/login", **account)
    assert b"data:image" not in client.get("/mfa").data
    post("/mfa", start_method=method, phone="+12025550122")
    assert provider.call_args.args[1] == destination
    fresh = provider.call_args.args[2]
    wrong = f"{(int(fresh) + 1) % 1000000:06d}"
    assert post("/mfa", delivery_code=wrong).location == "/mfa"
    with app.app_context():
        assert db.session.get(User, 1).failed_attempts == 1
    assert post("/mfa", delivery_code=fresh).location == "/dashboard"


def test_manual_key_is_enrollment_only(client, post, account, clock):
    post("/login", **account)
    page = client.get("/mfa?setup=manual")
    key = re.search(rb"<code>([A-Z2-7]+)</code>", page.data)[1].decode()
    assert b"data:image" not in page.data
    assert key.encode() not in client.get("/mfa").data
    assert b"Save your recovery codes" in post("/mfa", code=pyotp.TOTP(key).now()).data
    post("/logout")
    post("/login", **account)
    assert key.encode() not in client.get("/mfa?setup=manual").data


def test_add_totp_after_sms(client, post, account, provider, clock):
    post("/login", **account)
    post("/mfa", start_method="sms", phone="+12025550111")
    post("/mfa", delivery_code=provider.call_args.args[2])
    page = client.get("/dashboard")
    token = re.search(rb'name="csrf_token"[^>]*value="([^"]+)"', page.data)[1].decode()
    result = client.post("/mfa/add", data=dict(csrf_token=token, method="totp",
                                              password=account["password"]))
    assert result.location == "/mfa"
    page = client.get("/mfa?setup=manual")
    key = re.search(rb"<code>([A-Z2-7]+)</code>", page.data)[1].decode()
    assert post("/mfa", code=pyotp.TOTP(key).now()).location == "/dashboard"
    post("/logout")
    post("/login", **account)
    assert b"SMS code" in client.get("/mfa").data
    clock(30)
    assert post("/mfa", code=pyotp.TOTP(key).now()).location == "/dashboard"


def test_unconfigured_method_cannot_be_forced(app, client, post, account, clock):
    app.config.update(SMTP_HOST="", TWILIO_ACCOUNT_SID="")
    post("/login", **account)
    assert b"Delivery not configured" in client.get("/mfa").data
    assert post("/mfa", start_method="sms").location == "/login"
    assert client.get("/dashboard").location == "/login"


def test_no_unregistered_alternative(app, post, client, account, provider, clock, otp):
    post("/login", **account)
    post("/mfa", code=otp())
    post("/logout")
    post("/login", **account)
    assert post("/mfa", start_method="email").location == "/login"
    assert client.get("/dashboard").location == "/login"
    provider.assert_not_called()


def test_add_email_to_existing_account(client, post, account, provider, clock, otp):
    post("/login", **account)
    post("/mfa", code=otp())
    def add(password):
        page = client.get("/dashboard")
        token = re.search(rb'name="csrf_token"[^>]*value="([^"]+)"', page.data)[1].decode()
        return client.post("/mfa/add", data=dict(csrf_token=token, password=password, method="email"))
    assert add("wrong").location == "/dashboard"
    assert add(account["password"]).location == "/mfa"
    post("/mfa", start_method="email")
    assert post("/mfa", delivery_code=provider.call_args.args[2]).location == "/dashboard"
    post("/logout")
    post("/login", **account)
    assert b"Email code" in client.get("/mfa").data
    clock(30)
    assert post("/mfa", code=otp()).location == "/dashboard"


def test_expiry_cooldown_and_delivery_error(client, post, account, clock, provider):
    post("/login", **account)
    post("/mfa", start_method="email")
    post("/mfa", start_method="email")
    assert provider.call_count == 1
    clock(300)
    assert client.get("/mfa").location == "/login"
    provider.side_effect = OSError("private provider error")
    post("/login", **account)
    post("/mfa", start_method="email")
    page = client.get("/mfa")
    assert b"Delivery failed" in page.data and b"private provider error" not in page.data
    assert client.get("/dashboard").location == "/login"


def test_bad_passkey_response_and_origin(app, client, post, account, clock):
    post("/login", **account)
    assert b"Windows Hello" in client.get("/mfa").data
    post("/mfa", start_method="passkey")
    assert b"passkey-options" in client.get("/mfa").data
    assert post("/mfa", credential="{}").location == "/mfa"
    assert client.get("/dashboard").location == "/login"
    with app.app_context():
        assert db.session.get(User, 1).failed_attempts == 1
    app.config["PASSKEY_ORIGIN"] = "https://example.org"
    assert b"Windows Hello" not in client.get("/mfa").data


def test_delivery_adapters_are_mocked(app, provider, monkeypatch):
    smtp = MagicMock()
    http = MagicMock()
    http.return_value.open.return_value.__enter__.return_value.status = 201
    monkeypatch.setattr("app.services.delivery.smtplib.SMTP", smtp)
    monkeypatch.setattr("app.services.delivery.build_opener", http)
    with app.app_context():
        deliver("email", "alice@example.org", "123456")
        deliver("sms", "+12025550111", "123456")
    connection = smtp.return_value.__enter__.return_value
    connection.starttls.assert_called_once()
    connection.send_message.assert_called_once()
    assert b"To=%2B12025550111" in http.return_value.open.call_args.args[0].data

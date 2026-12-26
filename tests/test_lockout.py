import time


def test_fifth_failure_locks_until_deadline(post, account, monkeypatch):
    start = time.time()
    monkeypatch.setattr(time, "time", lambda: start)
    for _ in range(5):
        assert b"Sign-in failed" in post("/login", username="alice", password="wrong").data
    monkeypatch.setattr(time, "time", lambda: start + 899)
    assert b"Sign-in failed" in post("/login", **account).data
    monkeypatch.setattr(time, "time", lambda: start + 900)
    assert post("/login", **account).location == "/mfa"


def test_success_resets_counter(post, account, clock, otp):
    for attempt in range(2):
        for _ in range(4):
            post("/login", username="alice", password="wrong")
        assert post("/login", **account).location == "/mfa"
        response = post("/mfa", code=otp())
        if attempt == 0:
            assert b"Save your recovery codes" in response.data
        else:
            assert response.location == "/dashboard"
        post("/logout")
        clock(30)


def test_shared_limit_across_challenges(app, post, account, otp, clock, client):
    from app.extensions import db
    from app.models import User

    for _ in range(3):
        post("/login", username="alice", password="wrong")
    post("/login", **account)
    wrong = f"{(int(otp()) + 1) % 1000000:06d}"
    post("/mfa", code=wrong)
    post("/login", **account)
    with app.app_context():
        assert db.session.scalar(db.select(User)).failed_attempts == 4
    wrong = f"{(int(otp()) + 1) % 1000000:06d}"
    assert post("/mfa", code=wrong).location == "/login"
    assert client.get("/dashboard").location == "/login"
    assert b"Sign-in failed" in post("/login", **account).data
    clock(900)
    assert post("/login", **account).location == "/mfa"
    assert b"Save your recovery codes" in post("/mfa", code=otp()).data
    with app.app_context():
        assert db.session.scalar(db.select(User)).failed_attempts == 0

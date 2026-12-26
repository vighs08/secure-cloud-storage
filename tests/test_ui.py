import pytest


def test_public_home_and_private_dashboard(client):
    home = client.get("/")
    assert home.status_code == 200
    for text in (b"Login", b"Get Started", b"How it works", b"Technology", b"AES-256-GCM",
                 b"server-side encryption", b"Secure sharing", b"Audit logs", b"Recovery codes"):
        assert text in home.data
    assert b'end-to-end' not in home.data.lower()
    assert b'name="file"' not in home.data
    assert client.get("/dashboard").location == "/login"


def test_home_after_sign_in(client, post, account, otp, clock):
    post("/login", **account)
    assert client.get("/").status_code == 200
    assert client.get("/dashboard").location == "/login"
    post("/mfa", code=otp())
    assert b'href="/dashboard"' in client.get("/").data
    page = client.get("/dashboard")
    assert b'No files yet' in page.data and b'id="drop"' in page.data
    assert b'role="status"' in page.data
    assert client.post("/files/upload").status_code == 400


@pytest.mark.parametrize("method,path,status", [
    ("get", "/missing", 404), ("get", "/logout", 405), ("post", "/login", 400)
])
def test_branded_error(client, method, path, status):
    response = client.open(path, method=method.upper())
    assert response.status_code == status and b'role="alert"' in response.data
    assert b"SecureCloud" in response.data
    if status == 405:
        assert "POST" in response.headers["Allow"]

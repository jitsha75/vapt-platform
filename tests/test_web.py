import re

import pytest
from fastapi.testclient import TestClient

from vapt.auth import hash_password
from vapt.db import session_scope
from vapt.models import Role, User

PASSWORD = "Correct-Horse-42"


@pytest.fixture()
def client(settings):
    from vapt import auth
    from vapt.web.app import app

    auth._attempts.clear()

    with session_scope() as s:
        s.add(User(email="admin@example.com", name="Admin", role=Role.admin.value,
                   password_hash=hash_password(PASSWORD)))
        s.add(User(email="viewer@example.com", name="Client", role=Role.viewer.value,
                   password_hash=hash_password(PASSWORD)))
    with TestClient(app) as c:
        yield c


def csrf(c, url="/login"):
    return re.search(r'name="csrf" value="([^"]+)"', c.get(url).text).group(1)


def login(c, email="admin@example.com"):
    r = c.post("/login", data={"email": email, "password": PASSWORD, "csrf": csrf(c)}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/"


def test_requires_login_and_sets_security_headers(client):
    r = client.get("/", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/login"
    r = client.get("/login")
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
    assert r.headers["x-frame-options"] == "DENY"


def test_csrf_is_enforced(client):
    r = client.post("/login", data={"email": "admin@example.com", "password": PASSWORD, "csrf": "bad"})
    assert r.status_code == 400


def test_bad_password_and_throttle(client):
    for _ in range(5):
        client.post("/login", data={"email": "admin@example.com", "password": "nope", "csrf": csrf(client)})
    r = client.post("/login", data={"email": "admin@example.com", "password": PASSWORD, "csrf": csrf(client)})
    assert "Too many attempts" in r.text


def test_project_target_and_blocked_url(client):
    login(client)
    token = csrf(client, "/")
    r = client.post("/projects", data={"name": "Demo", "csrf": token}, follow_redirects=False)
    pid = r.headers["location"].rsplit("/", 1)[1]
    r = client.post(f"/projects/{pid}/targets", data={"kind": "url", "name": "Gov", "ref": "https://www.india.gov.in",
                                                      "csrf": token})
    assert "permanent block list" in r.text
    r = client.post(f"/projects/{pid}/authorisations", data={"host_pattern": "*.nic.in", "method": "dns-txt",
                                                             "csrf": token})
    assert "permanent block list" in r.text
    r = client.post(f"/projects/{pid}/targets", data={"kind": "url", "name": "Staging",
                                                      "ref": "https://staging.example.com", "csrf": token})
    assert "Added Staging" in r.text
    # No authorisation on file: the active scan is refused.
    r = client.post("/targets/1/scans", data={"profile": "dast-baseline", "csrf": token})
    assert "Scan refused" in r.text
    audit = client.get("/admin/audit").text
    assert "scan.refused" in audit and "target.refused" in audit


def test_code_upload_creates_scan(client, tmp_path):
    from sample_app import build_zip

    login(client)
    token = csrf(client, "/")
    client.post("/projects", data={"name": "Demo", "csrf": token})
    z = build_zip(tmp_path / "s.zip", tmp_path / "src")
    with open(z, "rb") as fh:
        r = client.post("/projects/1/targets", data={"kind": "code", "name": "Repo", "csrf": token},
                        files={"upload": ("s.zip", fh, "application/zip")})
    assert "Added Repo" in r.text
    r = client.post("/targets/1/scans", data={"profile": "code-full", "csrf": token}, follow_redirects=False)
    assert r.headers["location"] == "/scans/1"
    page = client.get("/scans/1").text
    for tool in ("semgrep", "bandit", "gitleaks", "trivy-fs", "checkov", "hadolint"):
        assert tool in page


def test_viewer_cannot_change_things(client):
    login(client, "viewer@example.com")
    token = csrf(client, "/")
    r = client.post("/projects", data={"name": "X", "csrf": token})
    assert r.status_code == 403
    assert client.get("/admin/users").status_code == 403


def test_reports_render(client):
    login(client)
    token = csrf(client, "/")
    client.post("/projects", data={"name": "Demo", "client_name": "Acme", "csrf": token})
    r = client.get("/projects/1/report")
    assert r.status_code == 200 and "Executive summary" in r.text
    assert client.get("/projects/1/report?format=sarif").json()["version"] == "2.1.0"
    assert client.get("/projects/1/report?format=csv").text.startswith("id,priority")

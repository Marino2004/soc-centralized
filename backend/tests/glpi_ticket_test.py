"""
Tests de la création de tickets GLPI.
- client / contenu du ticket : sans base de données (faux serveur GLPI local) ;
- service + endpoint : nécessitent PostgreSQL migré (alembic upgrade head). Lancer avec
  TEST_DATABASE_URL=postgresql+psycopg2://user:pwd@localhost:5432/base pytest tests/glpi_ticket_test.py
"""
import json
import os
import threading
import uuid
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

TEST_DB = os.environ.get("TEST_DATABASE_URL")
os.environ.setdefault("DATABASE_URL", TEST_DB or "postgresql+psycopg2://x:x@localhost/x")
os.environ.setdefault("JWT_SECRET", "test-secret")
for _k, _v in {"WAZUH_INDEXER_HOST": "https://localhost:9200", "WAZUH_MANAGER_HOST": "https://localhost:55000",
               "KEYCLOAK_URL": "http://localhost:8080", "KEYCLOAK_REALM": "soc", "KEYCLOAK_CLIENT_ID": "x",
               "KEYCLOAK_CLIENT_SECRET": "x", "APP_BASE_URL": "http://localhost"}.items():
    os.environ.setdefault(_k, _v)

from src.clients.glpi_client import GlpiClient, GlpiError, GlpiNotConfigured, ticket_url  # noqa: E402
from src.services.glpi_ticket_service import (  # noqa: E402
    GlpiTicketService, TicketAlreadyExists, TicketContext, build_ticket, severity_level,
)


class FakeGlpi:
    """Faux GLPI : enregistre les requêtes reçues."""

    def __init__(self, fail_ticket: bool = False):
        self.requests: list[dict] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _reply(self, code, body):
                data = json.dumps(body).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                outer.requests.append({"method": "GET", "path": self.path, "headers": dict(self.headers)})
                if self.path.startswith("/apirest.php/initSession"):
                    if self.headers.get("App-Token") != "app" or self.headers.get("Authorization") != "user_token usr":
                        return self._reply(401, ["ERROR_WRONG_APP_TOKEN_PARAMETER", "parametre app_token incorrect"])
                    return self._reply(200, {"session_token": "sess-123"})
                self._reply(200, True)

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                outer.requests.append({"method": "POST", "path": self.path, "headers": dict(self.headers), "json": body})
                if fail_ticket:
                    return self._reply(400, ["ERROR_GLPI_ADD", "Droits insuffisants"])
                self._reply(201, {"id": 4242, "message": "Item successfully added: Ticket"})

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def client(self) -> GlpiClient:
        return GlpiClient(self.url, app_token="app", user_token="usr")

    def stop(self):
        self.server.shutdown()

    @property
    def posts(self):
        return [r for r in self.requests if r["method"] == "POST"]


@pytest.fixture
def glpi():
    fake = FakeGlpi()
    yield fake
    fake.stop()


# ---------------------------------------------------------------- client
def test_client_creates_ticket_with_tokens_and_closes_session(glpi, monkeypatch):
    monkeypatch.setenv("GLPI_ASSIGN_USER_ID", "7")
    ticket_id = glpi.client().create_ticket(name="N", content="<p>c</p>", urgency=4, impact=4, priority=4, assign_user_id=7)
    assert ticket_id == 4242

    init, post, kill = glpi.requests
    assert init["path"] == "/apirest.php/initSession"
    assert init["headers"]["App-Token"] == "app" and init["headers"]["Authorization"] == "user_token usr"
    assert post["path"] == "/apirest.php/Ticket"
    assert post["headers"]["Session-Token"] == "sess-123" and post["headers"]["App-Token"] == "app"
    sent = post["json"]["input"]
    assert sent["name"] == "N" and sent["_users_id_assign"] == 7 and sent["urgency"] == 4 and sent["type"] == 1
    assert kill["path"] == "/apirest.php/killSession"


def test_client_raises_readable_error(glpi):
    bad = GlpiClient(glpi.url, app_token="bad", user_token="usr")
    with pytest.raises(GlpiError, match="ERROR_WRONG_APP_TOKEN_PARAMETER"):
        bad.create_ticket(name="N", content="c")


def test_client_unreachable_glpi():
    with pytest.raises(GlpiError, match="injoignable"):
        GlpiClient("http://127.0.0.1:9", "a", "b", timeout=1).create_ticket(name="N", content="c")


def test_not_configured(monkeypatch):
    for k in ("GLPI_URL", "GLPI_APP_TOKEN", "GLPI_USER_TOKEN"):
        monkeypatch.delenv(k, raising=False)
    with pytest.raises(GlpiNotConfigured):
        GlpiClient.from_env()
    assert ticket_url(12) is None


def test_ticket_url(monkeypatch):
    monkeypatch.setenv("GLPI_URL", "https://ninja-glpi.duckdns.org/")
    assert ticket_url(12) == "https://ninja-glpi.duckdns.org/front/ticket.form.php?id=12"
    assert ticket_url(None) is None


# ---------------------------------------------------------------- contenu
class _Row:
    cve_id, agent_name, severity, package = "CVE-2026-1000", "srv-web-01", "Critical", "openssl"
    cvss, fix_version = 9.8, "Package less than 3.0.13"
    first_detected = datetime(2026, 11, 20, tzinfo=timezone.utc)


def test_build_ticket_contains_fix_and_escapes_html():
    ctx = TicketContext(title="RCE <script>alert(1)</script>", agent_id="002", condition="Package less than 3.0.13")
    name, content = build_ticket(_Row, ctx, "admin@x")
    assert "CVE-2026-1000" in name and "openssl" in name and "srv-web-01" in name
    assert "Package less than 3.0.13" in content and "CVSS 9.8" in content and "ID Wazuh 002" in content
    assert "<script>" not in content and "&lt;script&gt;" in content
    assert "nvd.nist.gov/vuln/detail/CVE-2026-1000" in content and "admin@x" in content


def test_severity_levels():
    assert [severity_level(s) for s in ("Critical", "high", "Medium", "Low", None, "???")] == [5, 4, 3, 2, 3, 3]


# ---------------------------------------------------------------- service + base
needs_db = pytest.mark.skipif(not TEST_DB, reason="TEST_DATABASE_URL non défini (PostgreSQL migré requis)")


@pytest.fixture
def tracked():
    from src.db.session import get_session
    from src.models.db.vulnerability_tracking import VulnerabilityTracking

    cve = f"CVE-TEST-{uuid.uuid4().hex[:8]}"
    with get_session() as s:
        s.add(VulnerabilityTracking(cve_id=cve, agent_name="srv-test", severity="High", package="curl", cvss=7.5,
                                    fix_version="Package less than 8.5.0",
                                    first_detected=datetime.now(timezone.utc), last_seen_at=datetime.now(timezone.utc)))
        s.commit()
    yield cve
    with get_session() as s:
        s.query(VulnerabilityTracking).filter_by(cve_id=cve).delete()
        s.commit()


@needs_db
def test_service_creates_one_ticket_and_blocks_duplicates(glpi, tracked, monkeypatch):
    monkeypatch.setenv("GLPI_ASSIGN_USER_ID", "5")
    service = GlpiTicketService(client=glpi.client())

    ticket_id = service.create_ticket(tracked, "srv-test", "admin", TicketContext(title="desc", agent_id="003"))
    assert ticket_id == 4242 and len(glpi.posts) == 1
    assert glpi.posts[0]["json"]["input"]["_users_id_assign"] == 5
    assert glpi.posts[0]["json"]["input"]["urgency"] == 4

    from src.db.session import get_session
    from src.models.db.vulnerability_tracking import VulnerabilityTracking
    with get_session() as s:
        row = s.query(VulnerabilityTracking).filter_by(cve_id=tracked).one()
        assert row.glpi_ticket_id == 4242 and row.glpi_ticket_created_by == "admin" and row.glpi_ticket_created_at

    with pytest.raises(TicketAlreadyExists):
        service.create_ticket(tracked, "srv-test", "admin")
    assert len(glpi.posts) == 1  # pas de second ticket dans GLPI

    with pytest.raises(ValueError):
        service.create_ticket("CVE-INCONNUE", "srv-test", "admin")


@needs_db
def test_service_glpi_failure_stores_nothing(tracked):
    failing = FakeGlpi(fail_ticket=True)
    try:
        with pytest.raises(GlpiError, match="Droits insuffisants"):
            GlpiTicketService(client=failing.client()).create_ticket(tracked, "srv-test", "admin")
    finally:
        failing.stop()
    from src.db.session import get_session
    from src.models.db.vulnerability_tracking import VulnerabilityTracking
    with get_session() as s:
        assert s.query(VulnerabilityTracking).filter_by(cve_id=tracked).one().glpi_ticket_id is None


@needs_db
def test_endpoint_is_admin_only_and_exposes_link(glpi, tracked, monkeypatch):
    from fastapi.testclient import TestClient
    from src.api.main import app
    from src.auth.session import COOKIE_NAME, create_session_token

    monkeypatch.setenv("GLPI_URL", glpi.url)
    monkeypatch.setenv("GLPI_APP_TOKEN", "app")
    monkeypatch.setenv("GLPI_USER_TOKEN", "usr")
    client = TestClient(app)
    url = f"/api/vulnerabilities/{tracked}/srv-test/ticket"
    body = {"title": "desc", "agent_id": "003", "condition": "Package less than 8.5.0", "package": "curl"}

    assert client.post(url, json=body).status_code == 401
    client.cookies.set(COOKIE_NAME, create_session_token("tech", "technicien"))
    assert client.post(url, json=body).status_code == 403
    assert len(glpi.posts) == 0

    client.cookies.set(COOKIE_NAME, create_session_token("boss", "admin_cyber"))
    ok = client.post(url, json=body)
    assert ok.status_code == 200
    assert ok.json() == {"ticket_id": 4242, "ticket_url": f"{glpi.url}/front/ticket.form.php?id=4242"}
    assert client.post(url, json=body).status_code == 409

    # le lien apparaît dans la liste des statuts d'une CVE, y compris pour un technicien
    client.cookies.set(COOKIE_NAME, create_session_token("tech", "technicien"))
    rows = client.get(f"/api/vulnerabilities/by-cve/{tracked}").json()
    assert rows[0]["glpi_ticket_id"] == 4242
    assert rows[0]["glpi_ticket_url"].endswith("/front/ticket.form.php?id=4242")

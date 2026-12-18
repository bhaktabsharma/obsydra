import sqlite3, time
from fastapi.testclient import TestClient
from app import store
from app.main import app

c = TestClient(app)
H = {"Authorization": "Bearer s3cret-token"}


def test_open_without_token_and_health_flag():
    assert c.get("/api/providers").status_code == 200 and c.get("/health").json()["auth"] is False


def test_token_enforced(monkeypatch):
    monkeypatch.setenv("OBSYDRA_API_TOKEN", "s3cret-token")
    assert c.get("/health").status_code == 200 and c.get("/health").json()["auth"] is True
    assert c.get("/api/providers").status_code == 401
    assert c.get("/api/providers", headers={"Authorization": "Bearer wrong"}).status_code == 401
    assert c.get("/api/providers", headers={"Authorization": "s3cret-token"}).status_code == 401
    assert c.get("/api/providers", headers=H).status_code == 200


def test_storage_disabled_without_token():
    assert c.put("/api/investigations/abc123", json={"investigation": {}, "findings": []}).status_code == 403
    assert c.get("/api/investigations").status_code == 403


def test_storage_roundtrip_and_validation(monkeypatch):
    monkeypatch.setenv("OBSYDRA_API_TOKEN", "s3cret-token")
    inv = {"id": "abc123", "input": "example.org", "types": ["domain"], "ts": "2026-12-18T00:00:00Z"}
    assert c.put("/api/investigations/abc123", headers=H, json={"investigation": inv, "findings": [{"id": "1", "type": "dns-A"}]}).status_code == 200
    assert c.get("/api/investigations", headers=H).json()["items"][0]["count"] == 1
    assert c.get("/api/investigations/abc123", headers=H).json()["findings"][0]["type"] == "dns-A"
    assert c.get("/api/investigations/BAD!", headers=H).status_code == 422 and c.get("/api/investigations/zzz999", headers=H).status_code == 404
    assert c.delete("/api/investigations/abc123", headers=H).json() == {"deleted": True}
    assert c.get("/api/investigations/abc123", headers=H).status_code == 404


def test_retention_purges_old(monkeypatch, tmp_path):
    monkeypatch.setenv("RETENTION_DAYS", "1")
    store.save("old001", {"input": "x", "types": []}, [])
    sqlite3.connect(tmp_path / "obsydra.db").execute("UPDATE inv SET saved=?", (time.time() - 3 * 86400,)).connection.commit()
    assert store.items() == []


def test_oversize_json_rejected_and_headers():
    r = c.post("/api/search", content=b"x" * (7 * 2**20), headers={"Content-Type": "application/json"})
    assert r.status_code == 413
    h = c.get("/health").headers
    assert h["x-content-type-options"] == "nosniff" and h["cache-control"] == "no-store" and h["x-frame-options"] == "DENY"


def test_audit_has_no_bodies(monkeypatch):
    monkeypatch.setenv("OBSYDRA_API_TOKEN", "s3cret-token")
    c.post("/api/gaps", headers=H, json={"type": "domain", "value": "secretvalue.example", "providers": {}})
    t = c.get("/api/audit", headers=H).text
    assert "/api/gaps" in t and "secretvalue" not in t and "s3cret" not in t


def test_cors_allowlist():
    ok = c.options("/api/gaps", headers={"Origin": "https://bhaktabsharma.github.io", "Access-Control-Request-Method": "POST", "Access-Control-Request-Headers": "authorization,content-type"})
    assert ok.headers["access-control-allow-origin"] == "https://bhaktabsharma.github.io" and "authorization" in ok.headers["access-control-allow-headers"].lower()
    bad = c.options("/api/gaps", headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "POST"})
    assert "access-control-allow-origin" not in bad.headers

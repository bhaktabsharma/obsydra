import asyncio
import ipaddress
import os
import pytest
from fastapi.testclient import TestClient

import app.core as core
import app.main as main


def test_production_refuses_to_start_without_auth(monkeypatch):
    monkeypatch.delenv("OBSYDRA_API_TOKEN", raising=False)
    monkeypatch.delenv("OBSYDRA_USERS", raising=False)
    monkeypatch.setenv("ENV", "production")
    with pytest.raises(RuntimeError, match="Authentication is required"):
        core.validate_runtime_config()


def test_open_mode_refuses_paid_keys_without_auth(monkeypatch):
    monkeypatch.delenv("OBSYDRA_API_TOKEN", raising=False)
    monkeypatch.delenv("OBSYDRA_USERS", raising=False)
    monkeypatch.setenv("ENV", "development")
    monkeypatch.setenv("SHODAN_API_KEY", "test_paid_key")
    with pytest.raises(RuntimeError, match="Paid provider keys"):
        core.validate_runtime_config()


def test_ssrf_blocks_ipv4_mapped_ipv6_and_metadata(monkeypatch):
    def fake_getaddrinfo(host, port, type=None):
        if host == "mapped-loopback.test":
            return [(0, 0, 0, "", ("::ffff:127.0.0.1", port, 0, 0))]
        if host == "mapped-meta.test":
            return [(0, 0, 0, "", ("::ffff:169.254.169.254", port, 0, 0))]
        return [(0, 0, 0, "", ("93.184.216.34", port))]

    monkeypatch.setattr(core.socket, "getaddrinfo", fake_getaddrinfo)
    assert asyncio.run(core.safe_url("https://mapped-loopback.test/")) is False
    assert asyncio.run(core.safe_url("https://mapped-meta.test/")) is False
    assert asyncio.run(core.safe_url("https://example.com/")) is True


def test_ssrf_pin_detects_dns_rebinding(monkeypatch):
    calls = {"n": 0}

    def rebinding_getaddrinfo(host, port, type=None):
        calls["n"] += 1
        if calls["n"] == 1:
            return [(0, 0, 0, "", ("93.184.216.34", port))]
        return [(0, 0, 0, "", ("127.0.0.1", port))]

    monkeypatch.setattr(core.socket, "getaddrinfo", rebinding_getaddrinfo)
    pinned_ip = core.resolve_public_ip("rebind.test", 443)
    assert pinned_ip == "93.184.216.34"
    # Second resolution would return private IP, which is rejected by resolve_public_ip
    assert core.resolve_public_ip("rebind.test", 443) is None


def test_rate_limit_ignores_xff_unless_trust_proxy(monkeypatch):
    rl = core.RateLimit(2, 60, max_keys=5)

    class DummyClient:
        host = "10.0.0.5"

    class DummyState:
        user_id = None

    class DummyReq:
        client = DummyClient()
        state = DummyState()
        headers = {"x-forwarded-for": "1.2.3.4"}

    monkeypatch.delenv("TRUST_PROXY", raising=False)
    rl(DummyReq())
    DummyReq.headers = {"x-forwarded-for": "5.6.7.8"}
    rl(DummyReq())
    with pytest.raises(core.HTTPException) as exc:
        DummyReq.headers = {"x-forwarded-for": "9.9.9.9"}
        rl(DummyReq())
    assert exc.value.status_code == 429


def test_media_upload_rejects_polyglot_magic_bytes():
    client = TestClient(main.app)
    resp = client.post(
        "/api/media",
        files={"file": ("evil.png", b"<html><script>alert(1)</script></html>", "image/png")},
    )
    assert resp.status_code == 415

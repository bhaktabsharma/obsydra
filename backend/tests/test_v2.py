import asyncio
import httpx
from fastapi.testclient import TestClient
from app.ip_intel import run_ip
from app.domain import run_domain
from app.email_intel import run_email
from app.search import run_search
from app.username import PLATFORM_META
from app.gaps import gaps
from app.media import compare_dhashes
from app.main import app

run = asyncio.run
client = TestClient(app)


def _mock_net(req: httpx.Request) -> httpx.Response:
    host = req.url.host
    path = req.url.path
    if host == "rdap.org" and path.startswith("/ip/"):
        return httpx.Response(200, json={"name": "TEST-NET", "startAddress": "93.184.216.0", "endAddress": "93.184.216.255", "country": "US", "handle": "NET-93"})
    if host == "dns.google":
        t = req.url.params.get("type")
        name = req.url.params.get("name", "")
        if t == "PTR":
            return httpx.Response(200, json={"Answer": [{"type": 12, "data": "edge.example.org."}]})
        if t == "MX":
            return httpx.Response(200, json={"Answer": [{"type": 15, "data": "10 mail.example.org."}]})
        if t == "TXT" and name.startswith("_dmarc."):
            return httpx.Response(200, json={"Answer": [{"type": 16, "data": "v=DMARC1; p=reject"}]})
        if t == "TXT" and name.startswith("_mta-sts."):
            return httpx.Response(200, json={"Answer": [{"type": 16, "data": "v=STSv1; id=2026"}]})
        if t == "TXT" and name.startswith("default._bimi."):
            return httpx.Response(200, json={"Answer": [{"type": 16, "data": "v=BIMI1; l=https://example.org/logo.svg"}]})
        if t == "TXT":
            return httpx.Response(200, json={"Answer": [{"type": 16, "data": "v=spf1 include:_spf.example.org ~all"}]})
        return httpx.Response(200, json={})
    if host == "internetdb.shodan.io":
        return httpx.Response(200, json={"ports": [80, 443], "hostnames": ["edge.example.org"], "vulns": []})
    if host == "api.shodan.io":
        return httpx.Response(200, json={"org": "EdgeCast", "asn": "AS15133", "ports": [80, 443], "data": [{"port": 443, "transport": "tcp", "product": "nginx", "version": "1.24"}]})
    if host == "www.virustotal.com":
        return httpx.Response(200, json={"data": {"attributes": {"last_analysis_stats": {"malicious": 0, "suspicious": 0, "harmless": 60, "undetected": 5}, "asn": 15133, "as_owner": "EdgeCast"}}})
    if host == "search.censys.io":
        return httpx.Response(200, json={"result": {"autonomous_system": {"asn": 15133, "name": "EdgeCast"}, "services": [{"port": 443, "service_name": "HTTP"}], "hits": [{"ip": "93.184.216.34", "autonomous_system": {"asn": 15133}}]}})
    if host == "urlscan.io":
        return httpx.Response(200, json={"results": [{"_id": "u1", "result": "https://urlscan.io/result/u1/", "page": {"url": "https://example.org/", "ip": "93.184.216.34", "status": "200"}}]})
    if host == "dns.projectdiscovery.io":
        return httpx.Response(200, json={"subdomains": ["www", "api"]})
    if host == "api.dnsdumpster.com":
        return httpx.Response(200, json={"a": [{"host": "mail.example.org", "ips": [{"ip": "93.184.216.34"}]}], "mx": [{"host": "mx.example.org"}]})
    if host == "gravatar.com":
        return httpx.Response(200, json={"entry": [{"displayName": "Alice", "profileUrl": "https://gravatar.com/alice"}]})
    if host == "api.gdeltproject.org":
        return httpx.Response(200, json={"articles": [{"title": "Example News", "url": "https://news.example/1", "domain": "news.example", "seendate": "20261218T000000Z"}]})
    if host == "api.search.brave.com":
        return httpx.Response(200, json={"web": {"results": [{"title": "Example", "url": "https://example.org/a?utm_source=x", "description": "example domain"}]}})
    if host == "www.googleapis.com":
        return httpx.Response(503)
    return httpx.Response(404)


def test_ip_intel_with_commercial_adapters():
    env = {
        "SHODAN_API_KEY": "SKEY",
        "VT_API_KEY": "VKEY",
        "CENSYS_API_ID": "CID",
        "CENSYS_API_SECRET": "CSEC",
    }
    res = run(run_ip("93.184.216.34", set(), env, httpx.MockTransport(_mock_net)))
    p = res["providers"]
    assert p["rdap"]["status"] == "ok"
    assert p["dns"]["status"] == "ok"
    assert p["internetdb"]["status"] == "ok"
    assert p["shodan"]["status"] == "ok"
    assert p["vt"]["status"] == "ok"
    assert p["censys"]["status"] == "ok"
    types = {f["type"] for f in res["findings"]}
    assert {"rdap-ip-network", "reverse-dns", "shodan-org", "vt-ip-analysis", "censys-services"} <= types
    assert "SKEY" not in str(res) and "CSEC" not in str(res)


def test_email_intel_and_gravatar():
    res = run(run_email("alice@example.org", set(), {}, httpx.MockTransport(_mock_net)))
    p = res["providers"]
    assert p["mail"]["status"] == "ok"
    assert p["gravatar"]["status"] == "ok"
    types = {f["type"] for f in res["findings"]}
    assert {"email-mx", "email-spf", "email-dmarc", "email-mta-sts", "email-bimi", "gravatar-profile"} <= types


def test_search_fallback_dedup_and_news():
    env = {"BRAVE_API_KEY": "BKEY", "GOOGLE_CSE_KEY": "GKEY", "GOOGLE_CSE_CX": "GCX"}
    res = run(run_search("example", ["google", "news"], env, httpx.MockTransport(_mock_net), fallback=True))
    assert res["providers"]["google"]["status"] == "failed"
    assert res["providers"]["news"]["status"] == "ok"
    assert res["coverage"]["deduped_count"] >= 1
    assert "handoffs" in res and "yandex" in res["handoffs"]
    # When google is the only requested engine and fails, brave_fallback runs automatically
    res_fb = run(run_search("example", ["google"], env, httpx.MockTransport(_mock_net), fallback=True))
    assert res_fb["providers"]["brave_fallback"]["status"] == "ok"
    assert res_fb["coverage"]["deduped_count"] >= 1


def test_username_registry_expanded_and_endpoint():
    assert len(PLATFORM_META) >= 50
    r = client.get("/api/username/platforms")
    assert r.status_code == 200
    assert r.json()["count"] >= 50


def test_media_compare_dhash():
    same = compare_dhashes("ffffffffffffffff", "ffffffffffffffff")
    assert same["hamming_distance"] == 0 and same["assessment"] == "near-identical"
    diff = compare_dhashes("0000000000000000", "ffffffffffffffff")
    assert diff["hamming_distance"] == 64 and diff["assessment"] == "distinct"
    r = client.post("/api/media/compare", json={"hash_a": "0000000000000000", "hash_b": "0000000000000001"})
    assert r.status_code == 200 and r.json()["hamming_distance"] == 1


def test_gaps_ip_and_email():
    g_ip = gaps("ip", "93.184.216.34", {"rdap": "ok"})
    assert any(x["category"] == "Reverse DNS (PTR)" for x in g_ip)
    g_em = gaps("email", "alice@example.org", {"mail": "failed"})
    assert any(x["category"] == "Mail posture (MX/SPF/DMARC)" for x in g_em)


def test_multi_user_isolation(monkeypatch):
    monkeypatch.setenv("OBSYDRA_USERS", '{"tok-alice":"alice","tok-bob":"bob"}')
    h_alice = {"Authorization": "Bearer tok-alice"}
    h_bob = {"Authorization": "Bearer tok-bob"}

    inv = {"id": "iso001", "input": "example.org", "types": ["domain"], "ts": "2026-12-18T00:00:00Z"}
    assert client.put("/api/investigations/iso001", headers=h_alice, json={"investigation": inv, "findings": []}).status_code == 200
    assert len(client.get("/api/investigations", headers=h_alice).json()["items"]) == 1
    assert len(client.get("/api/investigations", headers=h_bob).json()["items"]) == 0
    assert client.get("/api/investigations/iso001", headers=h_bob).status_code == 403
    assert client.delete("/api/investigations/iso001", headers=h_bob).status_code == 403
    assert client.delete("/api/investigations/iso001", headers=h_alice).json() == {"deleted": True}


def test_domain_new_commercial_providers():
    env = {
        "CENSYS_API_TOKEN": "CTOK",
        "URLSCAN_API_KEY": "UKEY",
        "PDCP_API_KEY": "PKEY",
        "DNSDUMPSTER_API_KEY": "DKEY",
    }
    async def ok(_):
        return None
    res = run(run_domain("example.org", False, set(), env, httpx.MockTransport(_mock_net), ok))
    p = res["providers"]
    assert p["censys"]["status"] == "ok"
    assert p["urlscan"]["status"] == "ok"
    assert p["projectdiscovery"]["status"] == "ok"
    assert p["dnsdumpster"]["status"] == "ok"
    assert "CTOK" not in str(res) and "UKEY" not in str(res) and "PKEY" not in str(res) and "DKEY" not in str(res)

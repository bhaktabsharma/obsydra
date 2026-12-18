import asyncio
import httpx
import pytest
from fastapi.testclient import TestClient
from app.core import safe_url
from app.main import app
from app.search import run_search
from app.username import judge, run_username

run = asyncio.run


def test_judge():
    assert judge(404, "https://x/u", "") == "not_found"
    assert judge(403, "https://x/u", "") == "blocked"
    assert judge(503, "https://x/u", "") == "unavailable"
    assert judge(200, "https://x/login?next=/u", "") == "auth_wall"
    assert judge(200, "https://x/u", "Sorry, page not found") == "not_found"
    assert judge(200, "https://x/u", "<h1>profile</h1>") == "found"


@pytest.mark.parametrize("u", ["http://github.com", "https://127.0.0.1", "https://169.254.169.254/latest", "https://10.0.0.5", "https://localhost", "https://[::1]/", "ftp://x.com"])
def test_ssrf_blocked(u):
    assert run(safe_url(u)) is False


def test_username_statuses_and_dedup_of_states():
    def h(req):
        host = req.url.host
        if req.url.path == "/users/sign_in":
            return httpx.Response(200, text="login")
        if host == "github.com":
            return httpx.Response(200, text="profile")
        if host == "x.com":
            return httpx.Response(403)
        if host == "gitlab.com":
            return httpx.Response(302, headers={"location": "https://gitlab.com/users/sign_in"})
        return httpx.Response(404)

    async def ok(_):
        return None
    r = run(run_username("alice", transport=httpx.MockTransport(h), hook=ok))
    by = {f["source"]: f for f in r["findings"]}
    assert by["GitHub"]["type"] == "profile-found" and by["GitHub"]["status"] == "Observed"
    assert by["X"]["status"] == "Unavailable"
    assert by["GitLab"]["type"] == "profile-auth-wall"
    assert r["summary"]["checked"] >= 31 and r["summary"]["not_found"] > 20


def test_search_without_keys():
    r = run(run_search("acme", ["brave", "google"], {}))
    assert r["providers"] == {"brave": {"status": "not_configured"}, "google": {"status": "not_configured"}} and r["findings"] == []


def test_search_brave_and_key_not_leaked():
    def h(req):
        assert req.headers["X-Subscription-Token"] == "SECRET"
        return httpx.Response(200, json={"web": {"results": [{"title": "Acme", "url": "https://acme.example", "description": "d"}]}})
    r = run(run_search("acme", ["brave"], {"BRAVE_API_KEY": "SECRET"}, httpx.MockTransport(h)))
    assert r["providers"]["brave"]["status"] == "ok" and r["findings"][0]["status"] == "Unverified"
    assert "SECRET" not in str(r)
    r = run(run_search("acme", ["google"], {"GOOGLE_CSE_KEY": "SECRET", "GOOGLE_CSE_CX": "c"}, httpx.MockTransport(lambda q: httpx.Response(403))))
    assert r["providers"]["google"] == {"status": "failed", "detail": "HTTP 403"} and "SECRET" not in str(r)


def test_api_validation_and_health():
    c = TestClient(app)
    assert c.get("/health").json()["status"] == "ok"
    assert c.post("/api/username", json={"username": "a b;"}).status_code == 422
    assert c.post("/api/username", json={"username": "alice", "custom": [{"name": "x", "template": "http://x/{u}"}]}).status_code == 422
    assert c.post("/api/search", json={"q": "acme", "engines": ["bing"]}).status_code == 422
    assert c.get("/api/providers").json()["username_platforms"] >= 31


# ---- Phase 3 ----
from app.company import run_company
from app.domain import run_domain
from app.gaps import gaps


def _web(req):
    host, p = req.url.host, req.url.params
    if host == "dns.google":
        ans = {"A": [{"type": 1, "data": "93.184.216.34"}], "MX": [{"type": 15, "data": "10 mail.example.org."}]}.get(p["type"], [])
        return httpx.Response(200, json={"Answer": ans} if ans else {})
    if host == "rdap.org":
        return httpx.Response(200, json={"status": ["active"], "events": [{"eventAction": "last changed", "eventDate": "2024-01-01T00:00:00Z"}],
                                         "nameservers": [{"ldhName": "A.IANA-SERVERS.NET"}], "entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "Example Registrar"]]]}]})
    if host == "crt.sh":
        return httpx.Response(503)
    if host == "archive.org":
        return httpx.Response(200, json={"archived_snapshots": {}})
    if host == "internetdb.shodan.io":
        return httpx.Response(200, json={"ports": [80, 443], "hostnames": ["h.example.org"], "vulns": ["CVE-2020-0001"]})
    if host == "www.virustotal.com":
        assert req.headers["x-apikey"] == "VTSECRET"
        return httpx.Response(200, json={"data": {"attributes": {"last_analysis_stats": {"malicious": 0, "suspicious": 1, "harmless": 70, "undetected": 10}}}})
    if host == "example.org":
        if req.url.path == "/.well-known/security.txt":
            return httpx.Response(200, text="Contact: mailto:sec@example.org\nExpires: 2030-01-01")
        return httpx.Response(200, headers={"Server": "nginx", "Strict-Transport-Security": "max-age=1"}, text="<title> Example  Domain </title><meta name='generator' content='Hugo'>")
    return httpx.Response(404)


async def _ok(_):
    return None


def test_domain_partial_failure_and_statuses():
    r = run(run_domain("example.org", False, set(), {}, httpx.MockTransport(_web), _ok))
    p, t = r["providers"], {f["type"] for f in r["findings"]}
    assert p["dns"]["status"] == "ok" and p["rdap"]["status"] == "ok" and p["internetdb"]["status"] == "ok"
    assert p["crt"] == {"status": "failed", "detail": "HTTP 503"} and p["wayback"]["status"] == "empty"
    assert p["vt"]["status"] == "not_configured" and p["site"]["status"] == "skipped"
    assert {"dns-A", "dns-MX", "rdap-registrar", "internetdb-ports"} <= t and "subdomain" not in t
    assert next(f for f in r["findings"] if f["type"] == "internetdb-vuln")["status"] == "Unverified"


def test_domain_skip_vt_key_and_site_optin():
    r = run(run_domain("example.org", True, {"rdap"}, {"VT_API_KEY": "VTSECRET"}, httpx.MockTransport(_web), _ok))
    assert r["providers"]["rdap"]["status"] == "skipped" and r["providers"]["vt"]["status"] == "ok" and r["providers"]["site"]["status"] == "ok"
    by = {f["type"]: f for f in r["findings"]}
    assert by["site-title"]["value"] == "Example Domain" and by["site-generator"]["value"] == "Hugo" and "security-txt-contact" in by
    assert by["site-title"]["method"].startswith("direct-fetch") and "VTSECRET" not in str(r)
    assert "content-security-policy" in by["site-missing-security-headers"]["value"]


def test_company_entities_not_merged():
    def h(req):
        if req.url.host == "www.wikidata.org":
            if req.url.params["action"] == "wbsearchentities":
                return httpx.Response(200, json={"search": [{"id": "Q1", "label": "Acme", "description": "company"}, {"id": "Q2", "label": "Acme", "description": "film"}]})
            return httpx.Response(200, json={"entities": {"Q1": {"claims": {"P856": [{"mainsnak": {"datavalue": {"value": "https://acme.example/"}}}]}}, "Q2": {"claims": {"P856": [{"mainsnak": {}}]}}}})
        if req.url.host == "api.gdeltproject.org":
            return httpx.Response(200, json={"articles": [{"title": "T", "domain": "d.com", "seendate": "2026", "url": "https://d.com/a"}]})
        return httpx.Response(403)
    r = run(run_company("Acme", set(), {}, httpx.MockTransport(h)))
    assert r["suggested_domains"] == ["acme.example"] and r["providers"]["gho"] == {"status": "failed", "detail": "HTTP 403"}
    assert sum(f["type"] == "company-entity-candidate" for f in r["findings"]) == 2
    assert all(f["status"] == "Unverified" for f in r["findings"])


def test_gaps():
    g = gaps("domain", "example.org", {"dns": "ok", "rdap": "ok", "crt": "failed", "wayback": "empty"})
    cats = {x["category"]: x for x in g}
    assert "Certificate subdomains" in cats and "crt: failed" in cats["Certificate subdomains"]["reason"]
    assert "DNS records" not in cats and "Archived history" not in cats and "Reputation" in cats and "Public documents" in cats
    assert any("site:example.org" in q for q in cats["Public documents"]["queries"])


def test_phase3_api_validation():
    c = TestClient(app)
    assert c.post("/api/domain", json={"domain": "not a domain"}).status_code == 422
    assert c.post("/api/domain", json={"domain": "127.0.0.1"}).status_code == 422
    assert c.post("/api/company", json={"name": "a"}).status_code == 422
    assert c.post("/api/gaps", json={"type": "domain", "value": "example.org", "providers": {}}).json()["gaps"]
    assert "virustotal" in c.get("/api/providers").json()


# ---- Phase 5 ----
import hashlib, io, shutil, subprocess
from PIL import Image, ImageDraw, ImageFont
from app.media import dhash, hamming, MediaError

needs_ff = pytest.mark.skipif(not (shutil.which("ffmpeg") and shutil.which("ffprobe")), reason="ffmpeg not installed")


def _jpeg(gps=True, size=(64, 48), pattern=0):
    im = Image.new("RGB", size)
    px = im.load()
    for x in range(size[0]):
        for y in range(size[1]):
            px[x, y] = ((x * 4 + pattern * 50) % 256, (y * 5) % 256, 90)
    ex = Image.Exif()
    if gps:
        ex[0x010F], ex[0x0110] = "TestMake", "TestModel"
        ex[0x8825] = {1: "N", 2: (40.0, 26.0, 46.0), 3: "W", 4: (79.0, 58.0, 56.0)}
    b = io.BytesIO()
    im.save(b, "JPEG", **({"exif": ex} if gps else {}))
    return b.getvalue()


def _post(data, name="a.jpg", **form):
    return TestClient(app).post("/api/media", files={"file": (name, data, "application/octet-stream")}, data=form)


def test_dhash_similarity():
    a, b = Image.open(io.BytesIO(_jpeg(False))), Image.open(io.BytesIO(_jpeg(False)))
    assert hamming(dhash(a), dhash(b)) == 0
    c = Image.new("L", (64, 48), 0)
    ImageDraw.Draw(c).rectangle((0, 0, 30, 48), fill=255)
    assert hamming(dhash(a), dhash(c)) > 5


def test_image_exif_gps_and_hash():
    data = _jpeg()
    r = _post(data, ocr="false")
    assert r.status_code == 200
    j, by = r.json(), {f["type"]: f for f in r.json()["findings"]}
    assert by["file-sha256"]["value"] == hashlib.sha256(data).hexdigest()
    assert by["exif-gps"]["value"] == "40.446111, -79.982222" and "openstreetmap" in by["exif-gps"]["url"]
    assert by["exif-make"]["value"] == "TestMake" and by["image-dimensions"]["value"] == "64×48"
    assert j["providers"]["exif"]["status"] == "ok" and j["providers"]["ocr"]["status"] == "skipped"


def test_image_without_exif_is_empty_not_failed():
    assert _post(_jpeg(False), ocr="false").json()["providers"]["exif"]["status"] == "empty"


def test_rejects_unsupported_and_oversize(monkeypatch):
    assert _post(b"hello, not media").status_code == 415
    assert _post(b"%!PS-Adobe-3.0 EPSF-3.0\n%%BoundingBox: 0 0 10 10\n", "x.eps").status_code == 415
    assert _post(b"").status_code == 400
    monkeypatch.setenv("MAX_UPLOAD_MB", "0")
    assert _post(_jpeg()).status_code == 413


@pytest.mark.skipif(not shutil.which("tesseract"), reason="tesseract not installed")
def test_ocr_reads_text():
    im = Image.new("RGB", (500, 120), "white")
    ImageDraw.Draw(im).text((10, 20), "HELLO OSINT", fill="black", font=ImageFont.load_default(size=60))
    b = io.BytesIO()
    im.save(b, "PNG")
    r = _post(b.getvalue(), "t.png").json()
    assert r["providers"]["ocr"]["status"] == "ok" and "HELLO" in next(f for f in r["findings"] if f["type"] == "image-ocr")["value"].upper()


@needs_ff
def test_video_probe_keyframes_dedup(tmp_path):
    v = tmp_path / "t.mp4"
    subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-f", "lavfi", "-t", "2", "-i", "testsrc=s=320x240:r=10", "-f", "lavfi", "-t", "2", "-i", "smptebars=s=320x240:r=10",
                    "-f", "lavfi", "-t", "4", "-i", "sine=frequency=440", "-filter_complex", "[0:v][1:v]concat=n=2:v=1:a=0[v]", "-map", "[v]", "-map", "2:a", "-c:v", "mpeg4", "-shortest", str(v)], check=True)
    r = _post(v.read_bytes(), "t.mp4", ocr="false", max_frames="12")
    assert r.status_code == 200
    j, by = r.json(), {f["type"]: f for f in r.json()["findings"]}
    assert j["kind"] == "video" and by["video-resolution"]["value"] == "320×240" and by["video-fps"]["value"] == "10"
    assert abs(float(by["video-duration"]["value"].split()[0]) - 4) < 0.5 and "video-audio" in by
    assert j["providers"]["probe"]["status"] == "ok" and j["providers"]["frames"]["status"] == "ok"
    assert len(j["frames"]) >= 2 and all(f["jpeg_b64"] for f in j["frames"])
    hs = [f["dhash"] for f in j["frames"]]
    assert all(hamming(a, b) > 5 for i, a in enumerate(hs) for b in hs[i + 1:])  # near-duplicates removed


def test_providers_reports_tools():
    assert set(TestClient(app).get("/api/providers").json()["tools"]) == {"ffmpeg", "ffprobe", "tesseract"}


@pytest.fixture(autouse=True)
def _reset_limits():
    import app.main as m
    m.media_limit.hits.clear(); m.limit.hits.clear()


# ---- Phase 6 ----
from types import SimpleNamespace as NS
from app.correlate import canon, correlate
from app.search import run_expand


def _f(i, t, v, url="", prov="p", src="s"):
    return NS(id=i, type=t, value=v, url=url, provider=prov, source=src)


def test_canon():
    assert canon("https://www.Example.org/a/?utm_source=x&id=2#frag") == canon("http://example.org/a?id=2") == "example.org/a?id=2"


def test_correlate_corroboration_and_links():
    fs = [_f("1", "web-result", "T1", "https://www.acme.example/about?utm_x=1", "srch-b", "Brave"),
          _f("2", "web-result", "T2", "https://acme.example/about/", "srch-g", "Google"),
          _f("3", "web-result", "same", "https://dup.example/x", "srch", "Brave"), _f("4", "web-result", "same2", "https://dup.example/x/", "srch", "Brave"),
          _f("5", "subdomain", "mail.acme.example", "https://crt.sh/?q=acme.example", "crt", "crt.sh"),
          _f("6", "official-website-claim", "Q1: https://acme.example/", "https://www.wikidata.org/wiki/Q1", "wd", "Wikidata"),
          _f("7", "profile-found", "GitHub: x", "https://github.com/acme", "users", "GitHub"), _f("8", "web-result", "r", "https://github.com/acme", "srch", "Brave")]
    r = correlate(fs)
    by = {tuple(c["ids"]): c for c in r["clusters"]}
    assert by[("1", "2")]["corroborated"] is True and by[("3", "4")]["corroborated"] is False
    assert by[("7", "8")]["corroborated"] is True  # same profile URL via username check + search index: two collection paths, two sources
    assert by[("3", "4")]["providers"] == ["srch"]  # same provider twice is a duplicate, not corroboration
    assert len(r["links"]) == 1 and set(r["links"][0]["ids"]) == {"1", "2", "5", "6"} and "acme.example" in r["links"][0]["basis"]
    assert not any("github.com" in l["basis"] for l in r["links"])  # service domains never link entities


def test_expand_no_keys_stops_early_and_with_key():
    r = run(run_expand([{"category": "c", "query": "q1"}, {"category": "c", "query": "q2"}], ["brave"], {}, None, 0))
    assert r["providers"]["srch"]["status"] == "not_configured" and r["queries_run"] == 1

    def h(req):
        return httpx.Response(200, json={"web": {"results": [{"title": req.url.params["q"], "url": "https://x.example/" + req.url.params["q"], "description": "d"}]}})
    r = run(run_expand([{"category": "Public documents", "query": "q1"}, {"category": "News", "query": "q2"}], ["brave"], {"BRAVE_API_KEY": "K"}, httpx.MockTransport(h), 0))
    assert r["providers"]["srch"]["status"] == "ok" and len(r["findings"]) == 2 and r["queries_run"] == 2
    assert "Gap query 'Public documents': q1" in r["findings"][0]["why"] and "K" not in str(r["engines"])


def test_phase6_api():
    c = TestClient(app)
    assert c.post("/api/expand", json={"queries": [{"category": "c", "query": "q"}] * 7}).status_code == 422
    assert c.post("/api/expand", json={"queries": [{"category": "c", "query": "q"}], "engines": ["bing"]}).status_code == 422
    r = c.post("/api/correlate", json={"findings": [{"id": "1", "type": "web-result", "value": "a", "url": "https://a.example/x", "provider": "p1", "source": "Brave"},
                                                    {"id": "2", "type": "web-result", "value": "b", "url": "http://www.a.example/x/", "provider": "p2", "source": "Google"}]})
    assert r.status_code == 200 and r.json()["clusters"][0]["corroborated"] is True

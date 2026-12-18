import asyncio, ipaddress, re
from urllib.parse import urlsplit
import httpx
from .commercial import (
    censys_domain,
    dnsdumpster_domain,
    projectdiscovery_domain,
    securitytrails_domain,
    shodan_domain,
    urlscan_search,
    vt_domain,
)
from .core import finding, guard, prov

UA = "Mozilla/5.0 (compatible; OBSYDRA-OSINT/0.3; passive recon)"
TY = {"A": 1, "AAAA": 28, "NS": 2, "MX": 15, "TXT": 16, "CAA": 257, "SOA": 6}
DOMAIN_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9-]{1,63}\.)+[a-z]{2,63}$")


async def _dns(c, d, ips):
    async def one(t):
        r = await c.get("https://dns.google/resolve", params={"name": d, "type": t})
        r.raise_for_status()
        u = f"https://dns.google/resolve?name={d}&type={t}"
        return [finding("dns-CNAME" if a["type"] == 5 else "dns-" + t, a["data"], "Google DoH", u, "dns")
                for a in r.json().get("Answer", []) if a["type"] == TY[t] or (t == "A" and a["type"] == 5)]
    fs = [f for part in await asyncio.gather(*[one(t) for t in TY]) for f in part]
    ips.extend(f["value"] for f in fs if f["type"] == "dns-A")
    return fs


async def _rdap(c, d):
    r = await c.get(f"https://rdap.org/domain/{d}")
    r.raise_for_status()
    j, u, o = r.json(), f"https://rdap.org/domain/{d}", []
    o += [finding("rdap-status", s, "RDAP", u, "rdap") for s in j.get("status", [])]
    o += [finding("rdap-" + str(e["eventAction"]).replace(" ", "-"), e["eventDate"], "RDAP", u, "rdap") for e in j.get("events", [])]
    o += [finding("rdap-ns", n["ldhName"], "RDAP", u, "rdap") for n in j.get("nameservers", [])]
    for e in j.get("entities", []):
        if "registrar" in e.get("roles", []):
            fn = next((v[3] for v in e.get("vcardArray", [0, []])[1] if v[0] == "fn"), None)
            if fn:
                o.append(finding("rdap-registrar", fn, "RDAP", u, "rdap"))
    return o


async def _crt(c, d):
    r = await c.get("https://crt.sh/", params={"q": "%." + d, "output": "json"}, timeout=25)
    r.raise_for_status()
    names = set()
    for row in r.json():
        for n in row.get("name_value", "").split("\n"):
            n = n.strip().lower().removeprefix("*.")
            if n == d or n.endswith("." + d):
                names.add(n)
    return [finding("subdomain", n, "crt.sh (CT logs)", f"https://crt.sh/?q={d}", "crt", "Observed", "Medium",
                    "Name appears in a public certificate; the host may no longer exist") for n in sorted(names)[:500]]


async def _wb(c, d):
    r = await c.get("https://archive.org/wayback/available", params={"url": d})
    r.raise_for_status()
    s = r.json().get("archived_snapshots", {}).get("closest")
    return [finding("wayback-snapshot", f"{s['timestamp']} {s['url']}", "Internet Archive", s["url"], "wayback")] if s else []


async def _idb(c, ips):
    fs = []
    for ip in list(dict.fromkeys(ips))[:5]:
        if not ipaddress.ip_address(ip).is_global:
            continue
        r = await c.get(f"https://internetdb.shodan.io/{ip}")
        if r.status_code == 404:
            continue
        r.raise_for_status()
        j, u = r.json(), f"https://internetdb.shodan.io/{ip}"
        if j.get("ports"):
            fs.append(finding("internetdb-ports", f"{ip}: " + ",".join(map(str, j["ports"])), "Shodan InternetDB", u, "internetdb", "Observed", "Medium", "Passive index of Shodan's crawler; may be stale"))
        fs += [finding("internetdb-hostname", f"{ip} → {h}", "Shodan InternetDB", u, "internetdb", "Observed", "Medium") for h in j.get("hostnames", [])[:20]]
        fs += [finding("internetdb-vuln", f"{ip}: {v}", "Shodan InternetDB", u, "internetdb", "Unverified", "Low", "Possible CVE inferred from banners/versions by a third party; unconfirmed") for v in j.get("vulns", [])[:20]]
    return fs


async def _vt(c, d, key):
    r = await c.get(f"https://www.virustotal.com/api/v3/domains/{d}", headers={"x-apikey": key})
    r.raise_for_status()
    a = r.json()["data"]["attributes"]
    st = a["last_analysis_stats"]
    return [finding("vt-analysis", ", ".join(f"{k} {st.get(k, 0)}" for k in ("malicious", "suspicious", "harmless", "undetected")),
                    "VirusTotal", f"https://www.virustotal.com/gui/domain/{d}", "vt", "Observed", "Medium",
                    "Aggregated third-party engine verdicts; not proof of malicious or benign intent")]


async def _capped(c, url, cap=65536):
    async with c.stream("GET", url) as r:
        body = b""
        async for ch in r.aiter_bytes():
            body += ch
            if len(body) > cap:
                break
        return r, body.decode("utf-8", "ignore")


async def _site(d, transport, hook):
    M, fs = "direct-fetch (2 GET requests)", []
    async with httpx.AsyncClient(timeout=8, follow_redirects=True, max_redirects=3, headers={"User-Agent": UA},
                                 event_hooks={"request": [hook]}, transport=transport) as c:
        r, text = await _capped(c, f"https://{d}/")
        u, h = str(r.url), r.headers
        add = lambda t, v, why="": fs.append(finding(t, v, "Target homepage", u, "site", "Observed", "High", why, M))
        add("site-status", f"HTTP {r.status_code} at {u}")
        for hd in ("server", "x-powered-by"):
            if hd in h:
                add("site-" + hd, h[hd])
        if m := re.search(r"<title[^>]*>(.*?)</title>", text, re.I | re.S):
            add("site-title", " ".join(m.group(1).split())[:200])
        if m := re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', text, re.I):
            add("site-generator", m.group(1))
        miss = [n for n in ("strict-transport-security", "content-security-policy", "x-frame-options", "x-content-type-options") if n not in h]
        add("site-missing-security-headers", ", ".join(miss) or "none missing", "Header presence only; not a vulnerability assessment")
        s, st = await _capped(c, f"https://{d}/.well-known/security.txt", 8192)
        if s.status_code == 200 and "contact:" in st.lower():
            fs += [finding("security-txt-contact", ln.strip(), "security.txt", str(s.url), "site", "Observed", "High", "Published disclosure contact", M)
                   for ln in st.splitlines() if ln.lower().startswith("contact:")][:3]
    return fs


async def run_domain(d, fetch_site, skip, env, transport=None, hook=guard):
    ips = []
    censys_ok = bool(env.get("CENSYS_API_TOKEN") or (env.get("CENSYS_API_ID") and env.get("CENSYS_API_SECRET")))
    async with httpx.AsyncClient(timeout=12, follow_redirects=True, transport=transport, headers={"User-Agent": UA}) as c:
        first = await prov("dns", lambda: _dns(c, d, ips), skip)
        rest = await asyncio.gather(
            prov("rdap", lambda: _rdap(c, d), skip),
            prov("crt", lambda: _crt(c, d), skip),
            prov("wayback", lambda: _wb(c, d), skip),
            prov("internetdb", lambda: _idb(c, ips), skip),
            prov("vt", lambda: vt_domain(c, d, env["VT_API_KEY"]), skip, None if env.get("VT_API_KEY") else "not_configured"),
            prov("shodan", lambda: shodan_domain(c, d, env["SHODAN_API_KEY"]), skip, None if env.get("SHODAN_API_KEY") else "not_configured"),
            prov("censys", lambda: censys_domain(c, d, env.get("CENSYS_API_ID", ""), env.get("CENSYS_API_SECRET", ""), env.get("CENSYS_API_TOKEN", "")), skip, None if censys_ok else "not_configured"),
            prov("securitytrails", lambda: securitytrails_domain(c, d, env["SECURITYTRAILS_API_KEY"]), skip, None if env.get("SECURITYTRAILS_API_KEY") else "not_configured"),
            prov("urlscan", lambda: urlscan_search(c, f"domain:{d}", env["URLSCAN_API_KEY"]), skip, None if env.get("URLSCAN_API_KEY") else "not_configured"),
            prov("projectdiscovery", lambda: projectdiscovery_domain(c, d, env["PDCP_API_KEY"]), skip, None if env.get("PDCP_API_KEY") else "not_configured"),
            prov("dnsdumpster", lambda: dnsdumpster_domain(c, d, env["DNSDUMPSTER_API_KEY"]), skip, None if env.get("DNSDUMPSTER_API_KEY") else "not_configured"),
            prov("site", lambda: _site(d, transport, hook), skip, None if fetch_site else "skipped"),
        )
    rows = [first, *rest]
    return {"findings": [f for _, _, fs in rows for f in fs], "providers": {p: s for p, s, _ in rows}}

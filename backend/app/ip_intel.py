"""Passive IP intelligence: RDAP, Reverse DNS (PTR), Shodan InternetDB, plus optional Shodan/VirusTotal/Censys."""
import asyncio, ipaddress
import httpx
from .commercial import censys_host, shodan_host, urlscan_search, vt_ip
from .core import finding, prov

UA = "Mozilla/5.0 (compatible; OBSYDRA-OSINT/2.0; passive recon)"


async def _rdap_ip(c, ip: str):
    r = await c.get(f"https://rdap.org/ip/{ip}")
    r.raise_for_status()
    j, u = r.json(), f"https://rdap.org/ip/{ip}"
    fields = [
        ("network", j.get("name")),
        ("range", f"{j['startAddress']} - {j['endAddress']}" if j.get("startAddress") and j.get("endAddress") else ""),
        ("country", j.get("country")),
        ("handle", j.get("handle")),
        ("type", j.get("type")),
    ]
    return [finding(f"rdap-ip-{k}", v, "RDAP", u, "rdap") for k, v in fields if v]


async def _ptr(c, ip: str):
    addr = ipaddress.ip_address(ip)
    rev = addr.reverse_pointer
    r = await c.get("https://dns.google/resolve", params={"name": rev, "type": "PTR"})
    r.raise_for_status()
    u = f"https://dns.google/resolve?name={rev}&type=PTR"
    return [finding("reverse-dns", a["data"], "Google DoH", u, "dns")
            for a in r.json().get("Answer", []) if a.get("type") == 12]


async def _internetdb_ip(c, ip: str):
    if not ipaddress.ip_address(ip).is_global:
        return []
    r = await c.get(f"https://internetdb.shodan.io/{ip}")
    if r.status_code == 404:
        return []
    r.raise_for_status()
    j, u = r.json(), f"https://internetdb.shodan.io/{ip}"
    fs = []
    if j.get("ports"):
        fs.append(finding("internetdb-ports", f"{ip}: " + ",".join(map(str, j["ports"])), "Shodan InternetDB", u, "internetdb", "Observed", "Medium", "Passive index of Shodan's crawler; may be stale"))
    fs += [finding("internetdb-hostname", f"{ip} → {h}", "Shodan InternetDB", u, "internetdb", "Observed", "Medium") for h in j.get("hostnames", [])[:20]]
    fs += [finding("internetdb-vuln", f"{ip}: {v}", "Shodan InternetDB", u, "internetdb", "Unverified", "Low", "Possible CVE inferred from banners/versions by a third party; unconfirmed") for v in j.get("vulns", [])[:20]]
    return fs


async def run_ip(ip: str, skip: set, env: dict, transport=None):
    censys_ok = bool(env.get("CENSYS_API_TOKEN") or (env.get("CENSYS_API_ID") and env.get("CENSYS_API_SECRET")))
    async with httpx.AsyncClient(timeout=12, follow_redirects=True, transport=transport, headers={"User-Agent": UA}) as c:
        rows = await asyncio.gather(
            prov("rdap", lambda: _rdap_ip(c, ip), skip),
            prov("dns", lambda: _ptr(c, ip), skip),
            prov("internetdb", lambda: _internetdb_ip(c, ip), skip),
            prov("shodan", lambda: shodan_host(c, ip, env["SHODAN_API_KEY"]), skip, None if env.get("SHODAN_API_KEY") else "not_configured"),
            prov("vt", lambda: vt_ip(c, ip, env["VT_API_KEY"]), skip, None if env.get("VT_API_KEY") else "not_configured"),
            prov("censys", lambda: censys_host(c, ip, env.get("CENSYS_API_ID", ""), env.get("CENSYS_API_SECRET", ""), env.get("CENSYS_API_TOKEN", "")), skip, None if censys_ok else "not_configured"),
            prov("urlscan", lambda: urlscan_search(c, f"ip:{ip}", env["URLSCAN_API_KEY"]), skip, None if env.get("URLSCAN_API_KEY") else "not_configured"),
        )
    return {"findings": [f for _, _, fs in rows for f in fs], "providers": {p: s for p, s, _ in rows}}

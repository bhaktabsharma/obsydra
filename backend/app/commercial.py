"""Optional commercial intelligence provider adapters. API keys stay strictly server-side."""
import base64
from .core import finding


async def vt_domain(c, d: str, key: str):
    r = await c.get(f"https://www.virustotal.com/api/v3/domains/{d}", headers={"x-apikey": key})
    r.raise_for_status()
    a = r.json()["data"]["attributes"]
    st = a.get("last_analysis_stats", {})
    fs = [finding(
        "vt-analysis",
        ", ".join(f"{k} {st.get(k, 0)}" for k in ("malicious", "suspicious", "harmless", "undetected")),
        "VirusTotal",
        f"https://www.virustotal.com/gui/domain/{d}",
        "vt",
        "Observed",
        "Medium",
        "Aggregated third-party engine verdicts; not proof of malicious or benign intent",
    )]
    if rep := a.get("reputation"):
        fs.append(finding("vt-reputation", str(rep), "VirusTotal", f"https://www.virustotal.com/gui/domain/{d}", "vt", "Observed", "Medium"))
    if cats := a.get("categories"):
        fs.append(finding("vt-categories", ", ".join(sorted(set(cats.values())))[:300], "VirusTotal", f"https://www.virustotal.com/gui/domain/{d}", "vt", "Observed", "Low"))
    return fs


async def vt_ip(c, ip: str, key: str):
    r = await c.get(f"https://www.virustotal.com/api/v3/ip_addresses/{ip}", headers={"x-apikey": key})
    r.raise_for_status()
    a = r.json()["data"]["attributes"]
    st = a.get("last_analysis_stats", {})
    fs = [finding(
        "vt-ip-analysis",
        ", ".join(f"{k} {st.get(k, 0)}" for k in ("malicious", "suspicious", "harmless", "undetected")),
        "VirusTotal",
        f"https://www.virustotal.com/gui/ip-address/{ip}",
        "vt",
        "Observed",
        "Medium",
        "Aggregated third-party engine verdicts; not proof of malicious or benign intent",
    )]
    if asn := a.get("asn"):
        as_owner = a.get("as_owner", "")
        fs.append(finding("vt-asn", f"AS{asn} {as_owner}".strip(), "VirusTotal", f"https://www.virustotal.com/gui/ip-address/{ip}", "vt", "Observed", "High"))
    return fs


async def shodan_host(c, ip: str, key: str):
    r = await c.get(f"https://api.shodan.io/shodan/host/{ip}", params={"key": key})
    if r.status_code == 404:
        return []
    r.raise_for_status()
    j = r.json()
    u = f"https://www.shodan.io/host/{ip}"
    fs = []
    if org := j.get("org"):
        fs.append(finding("shodan-org", f"{org} (ASN {j.get('asn', '?')})", "Shodan API", u, "shodan", "Observed", "Medium"))
    if ports := j.get("ports"):
        fs.append(finding("shodan-ports", ", ".join(map(str, sorted(ports)[:40])), "Shodan API", u, "shodan", "Observed", "Medium", "Passive scan index; confirm port state directly if authorized"))
    for svc in j.get("data", [])[:10]:
        prod = " ".join(x for x in (svc.get("product"), svc.get("version")) if x)
        if prod:
            fs.append(finding("shodan-service", f"{svc.get('port')}/{svc.get('transport', 'tcp')}: {prod}", "Shodan API", u, "shodan", "Observed", "Medium"))
    for cve in list(j.get("vulns") or [])[:15]:
        fs.append(finding("shodan-vuln", cve, "Shodan API", u, "shodan", "Unverified", "Low", "Version-inferred CVE from Shodan; requires manual verification"))
    return fs


async def shodan_domain(c, d: str, key: str):
    r = await c.get(f"https://api.shodan.io/dns/domain/{d}", params={"key": key})
    if r.status_code == 404:
        return []
    r.raise_for_status()
    j = r.json()
    u = f"https://www.shodan.io/search?query=hostname:{d}"
    fs = []
    for sub in j.get("subdomains", [])[:100]:
        fqdn = f"{sub}.{d}" if sub else d
        fs.append(finding("subdomain", fqdn, "Shodan DNS", u, "shodan", "Observed", "Medium", "From Shodan passive DNS index"))
    return fs


def _censys_headers(api_id: str = "", secret: str = "", token: str = "") -> dict:
    if token:
        return {"Authorization": f"Bearer {token}"}
    tok = base64.b64encode(f"{api_id}:{secret}".encode()).decode()
    return {"Authorization": f"Basic {tok}"}


async def censys_host(c, ip: str, api_id: str = "", secret: str = "", token: str = ""):
    r = await c.get(f"https://search.censys.io/api/v2/hosts/{ip}", headers=_censys_headers(api_id, secret, token))
    if r.status_code == 404:
        return []
    r.raise_for_status()
    res = r.json().get("result", {})
    u = f"https://search.censys.io/hosts/{ip}"
    fs = []
    if asn := res.get("autonomous_system", {}):
        fs.append(finding("censys-asn", f"AS{asn.get('asn', '?')} {asn.get('name', '')}".strip(), "Censys API", u, "censys", "Observed", "High"))
    svcs = res.get("services", [])
    if svcs:
        ports = ", ".join(f"{s.get('port')}/{s.get('service_name', '?')}" for s in svcs[:25])
        fs.append(finding("censys-services", ports, "Censys API", u, "censys", "Observed", "Medium"))
    return fs


async def censys_domain(c, d: str, api_id: str = "", secret: str = "", token: str = ""):
    r = await c.get("https://search.censys.io/api/v2/hosts/search", params={"q": f"dns.names: {d}", "per_page": 10}, headers=_censys_headers(api_id, secret, token))
    r.raise_for_status()
    hits = r.json().get("result", {}).get("hits", [])
    fs = []
    for h in hits[:10]:
        ip = h.get("ip")
        if ip:
            fs.append(finding("censys-host", f"{ip} (AS{h.get('autonomous_system', {}).get('asn', '?')})", "Censys API", f"https://search.censys.io/hosts/{ip}", "censys", "Observed", "Medium"))
    return fs


async def securitytrails_domain(c, d: str, key: str):
    r = await c.get(f"https://api.securitytrails.com/v1/domain/{d}/subdomains", headers={"APIKEY": key, "Accept": "application/json"})
    if r.status_code == 404:
        return []
    r.raise_for_status()
    subs = r.json().get("subdomains", [])
    u = f"https://securitytrails.com/domain/{d}/dns"
    return [finding("subdomain", f"{s}.{d}", "SecurityTrails", u, "securitytrails", "Observed", "Medium") for s in subs[:100]]


async def urlscan_search(c, query: str, key: str):
    r = await c.get("https://urlscan.io/api/v1/search/", params={"q": query, "size": 15}, headers={"API-Key": key})
    r.raise_for_status()
    fs = []
    for row in r.json().get("results", [])[:15]:
        page = row.get("page", {})
        task = row.get("task", {})
        u = row.get("result") or f"https://urlscan.io/result/{row.get('_id', '')}/"
        val = f"{page.get('url', task.get('url', '?'))} (IP {page.get('ip', '?')}, status {page.get('status', '?')})"
        fs.append(finding("urlscan-result", val, "urlscan.io", u, "urlscan", "Observed", "Medium", "Historical passive web scan in urlscan.io"))
    return fs


async def projectdiscovery_domain(c, d: str, key: str):
    r = await c.get(f"https://dns.projectdiscovery.io/dns/{d}/subdomains", headers={"Authorization": key})
    if r.status_code == 404:
        return []
    r.raise_for_status()
    subs = r.json().get("subdomains", [])
    u = f"https://chaos.projectdiscovery.io/#/domains/{d}"
    return [finding("subdomain", f"{s}.{d}", "ProjectDiscovery Chaos", u, "projectdiscovery", "Observed", "Medium", "From ProjectDiscovery passive subdomain dataset") for s in subs[:200]]


async def dnsdumpster_domain(c, d: str, key: str):
    r = await c.get(f"https://api.dnsdumpster.com/domain/{d}", headers={"X-API-Key": key})
    if r.status_code == 404:
        return []
    r.raise_for_status()
    j = r.json()
    u = f"https://dnsdumpster.com/"
    fs = []
    for rec in j.get("a", [])[:100]:
        host = rec.get("host")
        ips = ", ".join(ip.get("ip", "") for ip in rec.get("ips", []) if ip.get("ip"))
        if host:
            fs.append(finding("subdomain", f"{host} ({ips})" if ips else host, "DNSDumpster API", u, "dnsdumpster", "Observed", "Medium"))
    for rec in j.get("mx", [])[:20]:
        if rec.get("host"):
            fs.append(finding("dns-MX", rec["host"], "DNSDumpster API", u, "dnsdumpster", "Observed", "Medium"))
    return fs
